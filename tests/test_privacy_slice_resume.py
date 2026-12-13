"""Real-clock scheduling controls: never a second save or provider call."""
import inspect
import json
from pathlib import Path
import sys
import threading
import time
from types import SimpleNamespace

import pytest

from ai_settings_readiness import SettingsReadiness
from http_api.read_model import BackgroundReadModel
from local_ai import privacy
from security import derived_redaction as d
from test_ai_settings_api import app as app
from test_ai_settings_readiness import peer_locks


@pytest.mark.parametrize('operation', ['load', 'commit', 'response'])
@pytest.mark.parametrize('site', ['initial-root', 'initial-key', 'initial-walk', 'digest',
                                  'final-root', 'final-key', 'final-walk'])
def test_one_wall_pause_recovers_in_the_same_receipt(app, monkeypatch, operation, site):
    # Delays use native elapsed time, including the digest's local (not owner) clock.
    # Observe owner construction rather than starting a new high-level check.
    builders, pauses, commits = [], [], []
    create, commit, clock = privacy.Builder, app.core.service.commit, time.monotonic
    target = (2 if operation == 'response' else 0) + int(site.startswith('final'))

    def created(*args, **kwargs):
        owner = create(*args, **kwargs)
        if owner.config is app.config:
            builders.append(owner)
        return owner

    def saved(*args, **kwargs):
        commits.append(args[0])
        return commit(*args, **kwargs)

    def pause(owner, end):
        deadline = owner.budget.deadline
        threading.Event().wait(max(0, end - clock()) + .002)
        pauses.append((owner, deadline, end, clock()))

    if site == 'digest':
        seal = inspect.unwrap(d.Builder.seal_slice).__code__
        def observed_clock():
            frame = sys._getframe(1)
            if (not pauses and frame.f_code is seal
                    and 'end' in frame.f_locals and len(builders) > target
                    and frame.f_locals['self'] is builders[target]):
                pause(builders[target], frame.f_locals['end'])
            return clock()
        monkeypatch.setattr(d, 'time', SimpleNamespace(monotonic=observed_clock))
    else:
        method = {'root': 'roots', 'key': 'own_key', 'walk': 'walk_locked'}[site.split('-')[1]]
        original = getattr(d.Builder, method)

        def delayed(owner, *args, **kwargs):
            if not pauses and len(builders) > target and owner is builders[target]:
                pause(owner, owner.slice_end)
            return original(owner, *args, **kwargs)
        monkeypatch.setattr(d.Builder, method, delayed)
    monkeypatch.setattr(privacy, 'Builder', created)
    monkeypatch.setattr(app.core.service, 'commit', saved)
    with SettingsReadiness(app) as ready:
        ready.begin()
        try:
            if operation == 'load':
                status, body = app.client.call('GET', '/ai/settings')
            else:
                status, body = app.client.call('POST', '/ai/settings', {'revision': 0, 'settings': app.native})
            assert peer_locks(app) == [True, True, True]
        finally:
            ready.end()
    assert len(pauses) == 1
    owner, deadline, end, now = pauses[0]
    assert end < now < deadline and owner.budget.deadline == deadline
    assert status == 200, (site, operation, status, body.get('code'))
    assert len(builders) == (2 if operation == 'load' else 4)
    assert builders[target - target % 2].budget is builders[target - target % 2 + 1].budget
    assert commits == ([] if operation == 'load' else ['ai_settings'])
    assert body['revision'] == app.config['config_revision'] == int(operation != 'load')
    if operation != 'load':
        assert json.loads(Path(app.core.service.config_path).read_text())['config_revision'] == 1
    assert not app.native_requests and not app.handler.local_ai._jobs
    for builder in builders:
        assert builder.config is builder.model is builder.lock is builder._lease is None
        ledger = builder.budget.counters()
        assert ledger['closed'] and not ledger['active'] and 0 < ledger['visits'] <= d.VISITS
        assert ledger['worker_bytes'] == ledger['metadata_bytes'] == 0
        assert ledger['hold_worker_bytes'] == ledger['hold_metadata_bytes'] == 0


def owners(config=None):
    return ({} if config is None else config, threading.RLock(),
            BackgroundReadModel(lambda previous: None, lambda value: {}))


@pytest.mark.parametrize('kind,ordinal', [(d.Encoding, 1), (d.Projector, 1), (d.Encoding, 2)])
def test_preempted_projection_resumes_without_replacing_generator(kind, ordinal, monkeypatch):
    original = d._Operation._check_dependencies
    seen, delayed = [], []

    def check(owner):
        original(owner)
        if type(owner) is kind and not owner.steps:
            seen.append((owner, owner.gen))
            if len(seen) == ordinal:
                delayed.append(owner)
                threading.Event().wait(d.SLICE * 2)

    monkeypatch.setattr(d._Operation, '_check_dependencies', check)
    assert privacy.require_secret_free({'safe': 42}, *owners(), time.monotonic() + 1,
                                       allow_slice_resume=True) == b'{"safe":42}'
    assert len(delayed) == 1 and seen[ordinal - 1] == seen[ordinal]
    assert delayed[0].budget.counters()['closed'] and delayed[0]._lease is None
    assert delayed[0].slices >= 2 and delayed[0].max_slice_s >= d.SLICE


@pytest.mark.parametrize('stage', ['prompt', 'result'])
@pytest.mark.parametrize('expiries', [1, 2])
def test_prepared_decoder_handles_interruption_without_replaying_provider(monkeypatch, stage, expiries):
    from local_ai.contracts import AIError
    from test_local_ai_contracts import decoder_request
    from test_local_ai_engine import engine, empty_proposal_reply
    from test_local_ai_sources import ACTOR, context

    deadline = time.monotonic() + 15
    task = engine(context()).prepare(decoder_request(), {**ACTOR, 'role': 'admin'}, deadline)
    check = d._Operation._check_dependencies
    calls, pauses = [], []

    def delay(owner):
        check(owner)
        if (type(owner) is d.Projector and not owner.steps and len(pauses) < expiries
                and bool(calls) == (stage == 'result')):
            pauses.append(owner)
            threading.Event().wait(d.SLICE * 2)

    def generate(messages, schema):
        calls.append(True)
        return empty_proposal_reply(messages, schema)

    monkeypatch.setattr(d._Operation, '_check_dependencies', delay)
    try:
        if expiries == 1:
            assert json.loads(task.run(deadline, generate))['model'] is not None
        else:
            with pytest.raises(AIError, match='privacy_unavailable'):
                task.run(deadline, generate)
        assert calls == ([True] if expiries == 1 or stage == 'result' else [])
        assert len(pauses) == expiries and all(p is pauses[0] for p in pauses)
        assert pauses[0].budget.deadline == deadline and pauses[0].budget.counters()['closed']
    finally:
        task.dispose()


def test_pause_credit_is_shared_across_initial_and_final_owner(monkeypatch):
    original = d.Builder.walk_locked
    paused = []

    def delay(owner):
        if owner not in paused:
            paused.append(owner)
            threading.Event().wait(d.SLICE * 2)
        return original(owner)

    monkeypatch.setattr(d.Builder, 'walk_locked', delay)
    with pytest.raises(privacy.PrivacyError, match='privacy_failed'):
        privacy.require_secret_free({}, *owners(), time.monotonic() + 1, allow_slice_resume=True)
    first, final = paused
    assert first.budget is final.budget and first.status == 'taken' and final.status == 'deadline'
    assert first.budget.counters()['metadata_bytes'] == 0


@pytest.mark.parametrize('sites', [('initial', 'seal'), ('seal', 'final'), ('seal',), ('take',)])
def test_existing_seal_or_take_yield_uses_the_same_receipt_credit(monkeypatch, sites):
    roots = d.Builder.roots
    paused, builders = [], []

    def delay(owner, *, _fence=False):
        if owner not in builders:
            builders.append(owner)
        if _fence:
            site = 'take' if owner.status == 'done' else 'seal'
        else:
            site = 'initial' if owner is builders[0] else 'final'
        if site in sites and site not in paused:
            paused.append(site)
            threading.Event().wait(d.SLICE * 2)
        return roots(owner, _fence=_fence)

    monkeypatch.setattr(d.Builder, 'roots', delay)
    def run():
        return privacy.require_secret_free({}, *owners(), time.monotonic() + 1, allow_slice_resume=True)
    if len(sites) == 1:
        assert run() == b'{}'
    else:
        with pytest.raises(privacy.PrivacyError, match='privacy_failed'):
            run()
    assert tuple(paused) == sites
    assert all(b.budget is builders[0].budget and b._lease is None for b in builders)


def test_partial_catalog_releases_only_provisional_storage_and_charges_work(monkeypatch):
    budget = d.RedactionBudget(deadline=time.monotonic() + 1, allow_slice_resume=True)
    owner = d.Builder(*owners({'first': 1, 'second': 2}), budget=budget)
    copy = d.Builder.own_key
    seen = []

    def delay(builder, key):
        seen.append(key)
        if len(seen) == 2:
            threading.Event().wait(d.SLICE * 2)
        return copy(builder, key)

    monkeypatch.setattr(d.Builder, 'own_key', delay)
    try:
        before = budget.counters()['metadata_bytes']
        assert owner.slice() == 'more'
        assert owner.catalog is owner.token is None and not owner._running
        assert budget.counters()['metadata_bytes'] == before
        assert budget.visits == 2 and owner.counters()['slices'] == 1
        assert owner.slice() == 'captured'
        assert seen == ['first', 'second'] * 2 and budget.visits > 4
    finally:
        owner.discard()
        budget.close()
    assert budget.counters()['metadata_bytes'] == 0


@pytest.mark.parametrize('pause', [False, True])
def test_catalog_wall_pause_cannot_bypass_exhausted_visits(monkeypatch, pause):
    budget = d.RedactionBudget(deadline=time.monotonic() + 1, allow_slice_resume=True)
    owner = d.Builder(*owners({'key': 1}), budget=budget)
    copy = owner.own_key

    def last_key(key):
        result = copy(key)
        # Charge the final key's remaining chunks through the native ledger
        # without requiring hundreds of Python calls to fit into two ms.
        owner.visit(511)
        if pause:
            threading.Event().wait(d.SLICE * 2)
        return result

    monkeypatch.setattr(owner, 'own_key', last_key)
    try:
        assert owner.slice() == 'deadline'
        assert budget.visits == owner.visits == 512 and owner._progress == 0
        assert budget._resume_available and not owner._running and owner._lease is None
        assert budget.counters()['metadata_bytes'] == 0
    finally:
        owner.discard()
        budget.close()


@pytest.mark.parametrize('refusal', ['capacity', 'visits', 'whole', 'plain-deadline'])
def test_clock_credit_does_not_override_other_refusals(monkeypatch, refusal):
    budget = d.RedactionBudget(deadline=time.monotonic() + (0.05 if refusal == 'whole' else 2),
                               allow_slice_resume=True)
    config = dict.fromkeys(map(str, range(513))) if refusal == 'visits' else {'key': 1}
    owner = d.Builder(*owners(config), budget=budget)
    roots = d.Builder.roots

    def control(builder):
        if refusal == 'whole':
            threading.Event().wait(max(0, budget.deadline - time.monotonic()) + .002)
        elif refusal == 'plain-deadline':
            raise d.Reject('deadline')
        return roots(builder)

    monkeypatch.setattr(d.Builder, 'roots', control)
    if refusal == 'capacity':
        budget.visit(d.VISITS)
    try:
        assert owner.slice() == ('capacity' if refusal == 'capacity' else 'deadline')
        assert budget._resume_available and not owner._running and owner._lease is None
    finally:
        owner.discard()
        budget.close()


@pytest.mark.parametrize('change', ['epoch', 'stop', 'order', 'security', 'sensitive', 'close', 'cancel'])
def test_resumption_requires_live_unchanged_authority_and_secret_free_output(monkeypatch, change):
    cfg, lock, model = owners({'api_key': 'synthetic-private-value', '_security_projection_revision': 0})
    walk, step = d.Builder.walk_locked, d.Builder.slice
    paused, unlocked = [], []

    def delay(owner):
        if not paused:
            paused.append(owner)
            threading.Event().wait(d.SLICE * 2)
        return walk(owner)

    def peer(owner):
        with lock, model._condition:
            unlocked.append(owner)
            if change == 'order':
                cfg['api_key'] = cfg.pop('api_key')
            elif change == 'security':
                cfg['_security_projection_revision'] += 1
        if change == 'epoch':
            model.invalidate(hard=True)
        elif change == 'stop':
            model.stop_admission()
        elif change == 'close':
            owner.budget.close()
        elif change == 'cancel':
            owner.discard()

    def interrupt(owner):
        result = step(owner)
        if paused and not unlocked and result == 'more':
            thread = threading.Thread(target=peer, args=(owner,), daemon=True)
            thread.start()
            thread.join(2)
            assert not thread.is_alive()
        return result

    monkeypatch.setattr(d.Builder, 'walk_locked', delay)
    monkeypatch.setattr(d.Builder, 'slice', interrupt)
    with pytest.raises(privacy.PrivacyError) as caught:
        privacy.require_secret_free(cfg['api_key'] if change == 'sensitive' else {}, cfg, lock, model,
                                    time.monotonic() + 5, allow_slice_resume=True)
    assert caught.value.code == ('sensitive_input' if change == 'sensitive' else 'privacy_failed')
    assert len(paused) == 1 and unlocked == paused
    assert paused[0]._lease is None and not paused[0]._running
    assert paused[0].budget.counters()['worker_bytes'] == 0
