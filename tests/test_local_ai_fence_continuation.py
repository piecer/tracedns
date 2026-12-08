"""Controlled real-clock schedules, not historical CI CPU/GC attribution."""
import threading
import time

import pytest

from http_api.read_model import BackgroundReadModel
from local_ai import privacy
from security import derived_redaction as d


def owners(config=None):
    return ({} if config is None else config, threading.RLock(),
            BackgroundReadModel(lambda previous: None, lambda value: {}))


def pause_roots(monkeypatch, phase, *, after=None):
    """Let the real atomic roots checkpoint see its original expired slice."""
    original = d.Builder.roots
    calls = {}
    observations = []

    def roots(self, *args, **kwargs):
        key = (id(self), self.status)
        calls[key] = calls.get(key, 0) + 1
        selected = (self.status == 'captured' and calls[key] ==
                    (2 if phase == 'seal-second' else 1)) if phase != 'take' else self.status == 'done'
        if selected and not observations:
            assert self.catalog is not None and self.token is not None
            row = {'owner': self, 'catalog': self.catalog, 'token': self.token,
                   'lease': self._lease, 'deadline': self.budget.deadline,
                   'visits': self.budget.visits, 'slice_end': self.slice_end}
            observations.append(row)
            threading.Event().wait(max(0, self.slice_end - time.monotonic()) + .003)
            assert time.monotonic() >= row['slice_end']
            assert self.budget.deadline - time.monotonic() > 0
            if after is not None:
                after(self)
            try:
                return original(self, *args, **kwargs)
            except d.Reject as exc:
                row['error_type'] = type(exc)
                row['error_args'] = exc.args
                raise
        return original(self, *args, **kwargs)

    monkeypatch.setattr(d.Builder, 'roots', roots)
    return observations


@pytest.mark.parametrize('phase', ['seal-entry', 'seal-second', 'take'])
def test_privacy_continues_one_real_postcapture_clock_pause(phase, monkeypatch):
    observations = pause_roots(monkeypatch, phase)
    builders = []
    registrations = []
    register = privacy._register

    def record(stack, owner, *, operation=False):
        registrations.append((type(owner).__name__, operation))
        return register(stack, owner, operation=operation)

    monkeypatch.setattr(privacy, '_register', record)
    original = privacy.Builder

    def create(*args, **kwargs):
        owner = original(*args, **kwargs)
        builders.append(owner)
        return owner

    monkeypatch.setattr(privacy, 'Builder', create)
    try:
        result = privacy.require_secret_free({'Data': 'clean'}, *owners(), time.monotonic() + 5)
    finally:
        assert len(observations) == 1
        row = observations[0]
        assert issubclass(row['error_type'], d.Reject)
        assert row['error_args'] == ('deadline',)
        assert row['deadline'] - time.monotonic() > 0
        for owner in builders:
            assert owner.config is owner.model is owner.lock is owner._lease is None
            assert not owner._running
        ledger = builders[0].budget.counters()
        assert not ledger['active']
        assert ledger['worker_bytes'] == ledger['metadata_bytes'] == 0
    assert result == b'{"Data":"clean"}'
    assert len(builders) == 2  # initial plan and unchanged strict final authority read
    assert observations[0]['owner'] is builders[0]
    assert registrations == [('RedactionBudget', False), ('_Lease', False),
                             ('OwnedPayload', False), ('Encoding', True),
                             ('OwnedBytes', False), ('Builder', True),
                             ('OwnedPlan', False), ('Projector', True),
                             ('OwnedPayload', False), ('Encoding', True),
                             ('OwnedBytes', False), ('Builder', True)]


def make_builder(config=None, **kwargs):
    budget = d.RedactionBudget(deadline=time.monotonic() + 5)
    owner = d.Builder(*owners(config), budget=budget, **kwargs)
    assert owner.slice() == 'captured'
    return owner


def test_admitted_reentry_cannot_observe_previous_deferred_marker(monkeypatch):
    owner = make_builder(allow_fence_yield=True)
    assert owner.seal_slice() == 'done'
    pause_roots(monkeypatch, 'take')
    assert owner.take() is None and owner._fence_deferred
    original = d.RedactionBudget.enter
    seen = []

    def enter(self, candidate):
        if candidate is owner:
            seen.append((owner._running, owner._fence_deferred, owner.take()))
        return original(self, candidate)

    monkeypatch.setattr(d.RedactionBudget, 'enter', enter)
    handle = None
    try:
        handle = owner.take()
        assert seen == [(True, False, None)]
        assert handle is not None
    finally:
        if handle is not None:
            handle.close()
        owner.discard()


def test_privacy_marker_without_done_does_not_authorize_second_take(monkeypatch):
    from contextlib import ExitStack
    owner = make_builder(allow_fence_yield=True)
    assert owner.seal_slice() == 'done'
    calls = []

    def take(self):
        calls.append(True)
        self.status = 'captured'
        self._fence_deferred = True
        return None

    monkeypatch.setattr(d.Builder, 'take', take)
    with ExitStack() as stack:
        with pytest.raises(privacy.PrivacyError):
            privacy._take(owner, stack, builder=True)
    assert calls == [True]


def retired(owner):
    assert owner.config is owner.model is owner.lock is owner._lease is None
    assert owner.catalog is owner.result is owner.finalize_gen is None
    assert not owner.frames and not owner.found and not owner._running
    assert not owner._fence_deferred and not owner._fence_yield_available
    counts = owner.budget.counters()
    assert counts['worker_bytes'] == counts['metadata_bytes'] == 0
    assert counts['hold_worker_bytes'] == counts['hold_metadata_bytes'] == 0
    assert not counts['active']


def peer_locks_free(lock, condition):
    results = []

    def probe():
        for target in (lock, condition):
            acquired = target.acquire(False)
            results.append(acquired)
            if acquired:
                target.release()

    thread = threading.Thread(target=probe)
    thread.start()
    thread.join(2)
    assert not thread.is_alive() and results == [True, True]


@pytest.mark.parametrize('phase', ['seal-entry', 'seal-second', 'take'])
@pytest.mark.parametrize('opt_in', [None, False, True])
def test_same_owner_charges_catalog_authority_and_hash_survive_only_opt_in(phase, opt_in, monkeypatch):
    owner = make_builder({'api_key': 'synthetic-secret'}, **({} if opt_in is None else {'allow_fence_yield': opt_in}))
    lock, model = owner.lock, owner.model
    if phase == 'take':
        assert owner.seal_slice() == 'done'
    before = owner.budget.counters()
    observations = pause_roots(monkeypatch, phase)
    handle = None
    try:
        outcome = owner.take() if phase == 'take' else owner.seal_slice()
        assert len(observations) == 1
        peer_locks_free(lock, model._condition)
        if not opt_in:
            assert outcome is None if phase == 'take' else outcome == 'deadline'
            assert owner.status == 'deadline'
            retired(owner)
            return
        assert outcome is None if phase == 'take' else outcome == 'more'
        assert owner.status == ('done' if phase == 'take' else 'captured')
        assert owner._fence_deferred and not owner._fence_yield_available
        assert not owner._running and not owner.budget.counters()['active']
        row = observations[0]
        assert owner.catalog is row['catalog'] and owner.token is row['token']
        assert owner._lease is row['lease'] and owner.budget.deadline == row['deadline']
        assert owner.budget.counters()['worker_bytes'] == before['worker_bytes']
        assert owner.budget.counters()['metadata_bytes'] == before['metadata_bytes']
        assert owner.budget.visits >= row['visits']
        hashed = owner.hash_bytes
        if phase == 'seal-second':
            assert owner._prepared and owner.result and owner.finalize_gen is None
        if phase != 'take':
            # Rejected take on captured state neither consumes nor renews marker.
            assert owner.take() is None and owner._fence_deferred
            assert owner.seal_slice() == 'done'
        handle = owner.take()
        assert handle is not None and handle._lease is row['lease']
        assert handle.value.authority is row['token']
        if phase != 'seal-entry':
            assert owner.hash_bytes == hashed
        assert owner.max_slice_visits <= 512 and owner.budget.visits <= d.VISITS
        assert owner.budget.deadline == row['deadline']
        assert owner._lease is None and not owner._fence_deferred
    finally:
        if handle is not None:
            handle.close()
        owner.discard()
    retired(owner)


@pytest.mark.parametrize('value', [0, 1, None, 'yes', [], object()])
def test_opt_in_requires_exact_boolean_before_admission(value):
    budget = d.RedactionBudget(deadline=time.monotonic() + 5)
    with pytest.raises(TypeError, match='allow_fence_yield'):
        d.Builder(*owners(), budget=budget, allow_fence_yield=value)
    assert budget.counters()['worker_peak'] == budget.counters()['metadata_peak'] == 0


@pytest.mark.parametrize('first,second', [('seal-entry', 'seal-entry'), ('seal-entry', 'take'), ('take', 'take')])
def test_one_credit_is_shared_across_entire_builder(first, second, monkeypatch):
    owner = make_builder(allow_fence_yield=True)
    if first == 'take':
        assert owner.seal_slice() == 'done'
    with monkeypatch.context() as patch:
        rows = pause_roots(patch, first)
        owner.take() if first == 'take' else owner.seal_slice()
        assert len(rows) == 1 and owner._fence_deferred
    if second == 'take' and owner.status == 'captured':
        assert owner.seal_slice() == 'done'
    with monkeypatch.context() as patch:
        rows = pause_roots(patch, second)
        owner.take() if second == 'take' else owner.seal_slice()
        assert len(rows) == 1
    assert owner.status == 'deadline'
    retired(owner)


@pytest.mark.parametrize('phase', ['seal-entry', 'take'])
@pytest.mark.parametrize('change', ['reorder', 'replace', 'add', 'invalid-key', 'revision', 'security', 'epoch', 'service-model', 'stopped', 'opaque-value'])
def test_resumed_exact_catalog_and_authority_checks(phase, change, monkeypatch):
    from monitor.config_service import ConfigService
    cfg, lock, model = owners({'_opaque_a': object(), '_opaque_b': object(),
                              '_config_revision': 0, '_security_projection_revision': 0})
    cfg['_config_service'] = ConfigService(cfg, lock, '', read_model=model)
    cfg['_opaque_last'] = object()
    budget = d.RedactionBudget(deadline=time.monotonic() + 5)
    owner = d.Builder(cfg, lock, model, budget=budget, allow_fence_yield=True)
    assert owner.slice() == 'captured'
    if phase == 'take':
        assert owner.seal_slice() == 'done'
    pause_roots(monkeypatch, phase)
    owner.take() if phase == 'take' else owner.seal_slice()
    assert owner._fence_deferred
    token = owner.token
    with lock:
        if change == 'reorder':
            cfg['_opaque_a'] = cfg.pop('_opaque_a')
        elif change == 'replace':
            del cfg['_opaque_a']
            cfg['_opaque_c'] = object()
        elif change == 'add':
            cfg['_opaque_c'] = object()
        elif change == 'invalid-key':
            # Preserve earlier order so the real invalid-key branch is reached.
            del cfg['_opaque_last']
            cfg[False] = object()
        elif change == 'revision':
            cfg['_config_revision'] += 1
        elif change == 'security':
            cfg['_security_projection_revision'] += 1
        elif change == 'epoch':
            model.invalidate(hard=True)
        elif change == 'service-model':
            cfg['_config_service'].read_model = owners()[2]
        elif change == 'stopped':
            model.stop_admission()
        else:
            cfg['_opaque_a'] = object()
    if change in ('reorder', 'replace', 'add', 'invalid-key', 'opaque-value'):
        assert owner.authority() == token
    if phase != 'take':
        owner.seal_slice()
    handle = owner.take()
    if change == 'opaque-value':
        assert handle is not None
        handle.close()
    else:
        assert handle is None
        assert owner.status == ('invalid' if change == 'invalid-key' else 'stopped' if change == 'stopped' else 'mutation')
    owner.discard()
    retired(owner)


@pytest.mark.parametrize('phase', ['seal-entry', 'seal-second', 'take'])
def test_sensitive_bytes_still_refused_after_continuation(phase, monkeypatch):
    rows = pause_roots(monkeypatch, phase)
    with pytest.raises(privacy.PrivacyError, match='sensitive_input'):
        privacy.require_secret_free('synthetic-secret', *owners({'api_key': 'synthetic-secret'}), time.monotonic() + 5)
    assert len(rows) == 1
    retired(rows[0]['owner'])


@pytest.mark.parametrize('phase', ['seal-entry', 'take'])
@pytest.mark.parametrize('action', ['cancel', 'close', 'discard-after', 'memory-epilogue', 'cancel-memory-epilogue', 'memory-reentry', 'whole-deadline'])
def test_pending_epilogue_and_retirement_precedence(phase, action, monkeypatch):
    import sys
    from types import SimpleNamespace
    owner = make_builder(allow_fence_yield=True)
    if phase == 'take':
        assert owner.seal_slice() == 'done'
    real_clock = time.monotonic
    fired = []

    def after(candidate):
        if action == 'cancel':
            candidate.discard()  # reentrant cancellation request
        elif action == 'close':
            candidate.budget.close()
        elif action == 'whole-deadline':
            threading.Event().wait(max(0, candidate.budget.deadline - real_clock()) + .001)

    def clock():
        frame = sys._getframe(1)
        if (action in ('memory-epilogue', 'cancel-memory-epilogue') and not fired and frame.f_code is d.Builder.take.__code__
                and frame.f_locals.get('deferred')):
            fired.append(True)
            if action == 'cancel-memory-epilogue':
                owner.discard()
            raise MemoryError('single pending epilogue allocation')
        return real_clock()

    monkeypatch.setattr(d, 'time', SimpleNamespace(monotonic=clock))
    pause_roots(monkeypatch, phase, after=after)
    owner.take() if phase == 'take' else owner.seal_slice()
    if action in ('discard-after', 'memory-reentry'):
        assert owner._fence_deferred
        if action == 'discard-after':
            owner.discard()
        else:
            original = d.RedactionBudget.enter

            def enter(budget, candidate):
                if candidate is owner and not fired:
                    assert not owner._fence_deferred
                    fired.append(True)
                    raise MemoryError('single admission allocation')
                return original(budget, candidate)

            monkeypatch.setattr(d.RedactionBudget, 'enter', enter)
            owner.take() if phase == 'take' else owner.seal_slice()
    expected = 'stopped' if action in ('cancel', 'discard-after', 'cancel-memory-epilogue') else 'deadline' if action == 'whole-deadline' else 'invalid'
    assert owner.status == expected
    if 'memory' in action:
        assert fired == [True]
    retired(owner)


@pytest.mark.parametrize('kind', ['initial', 'discovery', 'root-quota', 'visits', 'digest-no-progress', 'ordinary-deadline', 'subclass'])
def test_ineligible_failures_never_defer(kind, monkeypatch):
    import sys
    from types import SimpleNamespace
    cfg, lock, model = owners({'_opaque': object()})
    owner = d.Builder(cfg, lock, model, budget=d.RedactionBudget(deadline=time.monotonic() + 5),
                      quantum=1 if kind == 'discovery' else 512, allow_fence_yield=True)
    if kind != 'initial':
        assert owner.slice() == ('more' if kind == 'discovery' else 'captured')
    original = d.Builder.roots
    fired = []

    class OtherReject(d.Reject):
        pass

    def roots(self, *args, **kwargs):
        if self is owner and kind != 'digest-no-progress':
            fired.append(True)
            if kind == 'root-quota':
                self.visit(512)
            elif kind == 'visits':
                self.budget.visit(d.VISITS - self.budget.visits)
            elif kind in ('ordinary-deadline', 'subclass'):
                raise (d.Reject if kind == 'ordinary-deadline' else OtherReject)('deadline')
            else:
                threading.Event().wait(max(0, self.slice_end - time.monotonic()) + .003)
        return original(self, *args, **kwargs)

    real_clock = time.monotonic

    def clock():
        frame = sys._getframe(1)
        if (kind == 'digest-no-progress' and not fired and frame.f_code is d.Builder.seal_slice.__wrapped__.__code__
                and 'end' in frame.f_locals):
            fired.append(True)
            threading.Event().wait(max(0, frame.f_locals['end'] - real_clock()) + .003)
        return real_clock()

    monkeypatch.setattr(d.Builder, 'roots', roots)
    monkeypatch.setattr(d, 'time', SimpleNamespace(monotonic=clock))
    outcome = owner.slice() if kind in ('initial', 'discovery') else owner.seal_slice()
    assert fired == [True]
    assert outcome == ('capacity' if kind == 'visits' else 'invalid' if kind == 'subclass' else 'deadline')
    retired(owner)


def test_final_privacy_capture_remains_strict(monkeypatch):
    original_builder, original_roots = privacy.Builder, d.Builder.roots
    builders, fired = [], []

    def create(*args, **kwargs):
        owner = original_builder(*args, **kwargs)
        builders.append(owner)
        return owner

    def roots(self, *args, **kwargs):
        if len(builders) == 2 and self is builders[1]:
            assert not self._fence_yield_available
            fired.append(True)
            threading.Event().wait(max(0, self.slice_end - time.monotonic()) + .003)
        return original_roots(self, *args, **kwargs)

    monkeypatch.setattr(privacy, 'Builder', create)
    monkeypatch.setattr(d.Builder, 'roots', roots)
    with pytest.raises(privacy.PrivacyError, match='privacy_failed'):
        privacy.require_secret_free({}, *owners(), time.monotonic() + 5)
    assert fired == [True] and len(builders) == 2
    for owner in builders:
        retired(owner)


@pytest.mark.parametrize('target', ['config', 'model'])
def test_busy_fence_lock_remains_terminal(target):
    owner = make_builder(allow_fence_yield=True)
    lock = owner.lock if target == 'config' else owner.model._condition
    ready, release = threading.Event(), threading.Event()

    def hold():
        with lock:
            ready.set()
            assert release.wait(2)

    thread = threading.Thread(target=hold)
    thread.start()
    try:
        assert ready.wait(2)
        assert owner.seal_slice() == 'lock_busy'
        retired(owner)
    finally:
        release.set()
        thread.join(2)
    assert not thread.is_alive()


def test_partial_root_visits_remain_charged_on_continuation(monkeypatch):
    import sys
    owner = make_builder({'a': None, 'b': None}, allow_fence_yield=True)
    before = owner.budget.visits
    original = d.Builder.visit
    fired = []

    def visit(self, n=1):
        original(self, n)
        frame = sys._getframe(1)
        if not fired and frame.f_code is d.Builder.roots.__code__ and frame.f_locals.get('_fence'):
            fired.append(True)
            threading.Event().wait(max(0, self.slice_end - time.monotonic()) + .003)

    monkeypatch.setattr(d.Builder, 'visit', visit)
    assert owner.seal_slice() == 'more'
    assert fired == [True] and owner.budget.visits == before + 1
    assert owner.seal_slice() == 'done'
    handle = owner.take()
    assert handle is not None and handle.value.visits == owner.budget.visits
    assert owner.budget.visits > before + 1 and owner.max_slice_visits <= 512
    handle.close()
    retired(owner)


@pytest.mark.parametrize('marker', [False, True])
def test_privacy_generic_none_and_stale_marker_are_not_retried(marker, monkeypatch):
    from contextlib import ExitStack
    owner = make_builder(allow_fence_yield=True)
    assert owner.seal_slice() == 'done'
    if marker:
        pause_roots(monkeypatch, 'take')
        assert owner.take() is None and owner._fence_deferred
    calls = []

    def take(self):
        calls.append(True)
        return None

    monkeypatch.setattr(d.Builder, 'take', take)
    with ExitStack() as stack:
        with pytest.raises(privacy.PrivacyError):
            privacy._take(owner, stack, builder=True)
    assert calls == [True]
    retired(owner)


@pytest.mark.parametrize('phase', ['seal-entry', 'seal-second', 'take'])
@pytest.mark.parametrize('fail_at', range(7, 13))
def test_existing_cleanup_registration_faults_after_recovery(phase, fail_at, monkeypatch):
    from contextlib import ExitStack
    rows = pause_roots(monkeypatch, phase)
    calls = []

    class FailingStack(ExitStack):
        def callback(self, callback, *args, **kwargs):
            calls.append(True)
            if len(calls) == fail_at:
                raise MemoryError('single cleanup registration')
            return super().callback(callback, *args, **kwargs)

    monkeypatch.setattr(privacy, 'ExitStack', FailingStack)
    with pytest.raises(privacy.PrivacyError, match='privacy_failed'):
        privacy.require_secret_free({}, *owners(), time.monotonic() + 5)
    assert len(calls) == fail_at and len(rows) == 1
    retired(rows[0]['owner'])


def test_opt_in_capacity_refusal_has_no_live_control_or_lease():
    budget = d.RedactionBudget(deadline=time.monotonic() + 5, metadata_capacity=d.HEADER)
    owner = d.Builder(*owners(), budget=budget, allow_fence_yield=True)
    assert owner.status == owner.slice() == 'capacity'
    assert owner._lease is owner.config is None
    assert owner.take() is None
    owner.discard()
    assert budget.counters()['worker_bytes'] == budget.counters()['metadata_bytes'] == 0


def test_real_peer_reentry_sees_no_previous_marker(monkeypatch):
    owner = make_builder(allow_fence_yield=True)
    assert owner.seal_slice() == 'done'
    pause_roots(monkeypatch, 'take')
    assert owner.take() is None and owner._fence_deferred
    original = d.RedactionBudget.enter
    seen = []

    def enter(budget, candidate):
        if candidate is owner:
            def peer():
                result = owner.take()
                seen.append((result, owner._fence_deferred, owner._running))
            thread = threading.Thread(target=peer)
            thread.start()
            thread.join(2)
            assert not thread.is_alive()
        return original(budget, candidate)

    monkeypatch.setattr(d.RedactionBudget, 'enter', enter)
    handle = owner.take()
    assert seen == [(None, False, True)] and handle is not None
    handle.close()
    retired(owner)
