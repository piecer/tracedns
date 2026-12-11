"""RED contract for the first decoder prepare's native initial-root refusal.

This is not the settings response/final fence or the history lock-busy case.
The browser/HTTP integration is a separate parent-owned gate. These tests use
real engine/service/store/Builder owners; only the proposed helper arranges the
one real-clock pause. Missing implementation fails an assertion, not collection.

Ownership API: InitialAdmissionPrivacyRefusal(config, config_lock, model,
service, store).install() owns its patches. snapshot(), assert_refused(), close()
are the remaining methods. close() never closes/joins product owners and keeps
hooks installed with cleanup=INCOMPLETE until all their producers have retired.
No borrowed MonkeyPatch context may unconditionally undo those live hooks.
"""
import importlib
import importlib.util
import threading
import time
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from local_ai import privacy, sources
from local_ai.contracts import AIError
from local_ai.engine import AssistantEngine
from local_ai.provider import ProviderError
from local_ai.service import LocalAIService
from security import derived_redaction as native
from security.store import SecurityStore
from test_local_ai_contracts import decoder_request
from test_local_ai_service import SETTINGS
from test_local_ai_sources import context


COUNT_FIELDS = frozenset(('fired', 'native_own_key_calls', 'waits', 'lifecycle_calls',
                          'begin_provider_calls', 'generate_calls', 'provider_generate_calls',
                          'jobs', 'queued', 'users', 'preparing', 'retirements'))
BYTE_FIELDS = frozenset(('worker_bytes', 'metadata_bytes', 'hold_worker_bytes', 'hold_metadata_bytes'))
BOOL_FIELDS = frozenset(('armed', 'same_owners', 'preparing_thread', 'deadline_unchanged',
                         'slice_end_unchanged', 'whole_remaining_positive', 'slice_expired',
                         'fence_deferred', 'builder_retired', 'budget_closed', 'budget_active',
                         'active', 'interlock_absent', 'interlock_blocked'))
ENUM_FIELDS = {
    'phase': (None, 'initial_root'),
    'native_code': (None, 'slice_full', 'other'),
    'terminal_status': (None, 'deadline', 'other'),
    'cleanup': ('NOT_FINALIZED', 'INCOMPLETE', 'RESTORED', 'ERROR'),
}
FAILURES = frozenset(('install_failed', 'restore_failed', 'observation_failed', 'peer_probe_failed'))


def refusal_type():
    name = 'local_ai_initial_admission_refusal'
    assert importlib.util.find_spec(name) is not None, 'native initial decoder admission refusal helper is missing'
    helper = getattr(importlib.import_module(name), 'InitialAdmissionPrivacyRefusal', None)
    assert helper is not None, 'InitialAdmissionPrivacyRefusal is missing'
    for method in ('install', 'snapshot', 'assert_refused', 'close'):
        assert callable(getattr(helper, method, None)), 'initial refusal helper API is incomplete'
    return helper


def owners(tmp_path):
    """Inert real owners; no borrowed fake engine, session, clock or provider."""
    store = SecurityStore(tmp_path / 'private/auth.db', create=True)
    store.bootstrap('admin', 'correct horse battery staple')
    token, _ = store.login('admin', 'correct horse battery staple', '127.0.0.1')
    actor = store.authenticate(token, touch=False)
    del token
    ctx = context()
    engine = AssistantEngine(ctx, None)
    service = LocalAIService(SETTINGS, store, engine)
    return SimpleNamespace(ctx=ctx, engine=engine, service=service, store=store, actor=actor)


def make_refusal(kind, system):
    return kind(system.ctx.shared_config, system.ctx.config_lock, system.ctx.read_model,
                system.service, system.store)


@contextmanager
def installed(system, helper, *, start=False):
    # Native retirement precedes helper retirement. No context owns the new
    # patches: an incomplete close must keep them reachable and installed.
    primary_failed = False
    try:
        helper.install()
        if start:
            system.service.start()
        yield helper
    except BaseException:
        primary_failed = True
        raise
    finally:
        try:
            receipt = system.service.close()
            helper.close()
            assert receipt['complete'], 'native producers must retire before observer restoration'
            assert helper.snapshot()['cleanup'] == 'RESTORED'
        except BaseException:
            if not primary_failed:
                raise


def bindings(system):
    slots = ((native.Builder, 'own_key'), (system.engine, 'prepare'),
             (system.store, 'audit_llm_lifecycle'), (system.store, 'begin_llm_provider'),
             (system.service, '_generate'), (system.service._provider, 'generate'))
    return [(owner, name, name in vars(owner), vars(owner).get(name), getattr(owner, name))
            for owner, name in slots]


def assert_bindings(before):
    for owner, name, local, value, resolved in before:
        assert (name in vars(owner)) is local
        if local:
            assert vars(owner)[name] is value
        else:
            assert getattr(owner, name) == resolved


def assert_metadata(record):
    assert type(record) is dict
    assert set(record) == COUNT_FIELDS | BYTE_FIELDS | BOOL_FIELDS | set(ENUM_FIELDS) | {'failures'}
    for key in COUNT_FIELDS:
        assert type(record[key]) is int and 0 <= record[key] <= 65535
    for key in BYTE_FIELDS:
        assert type(record[key]) is int and 0 <= record[key] <= native.WORKER + native.METADATA
    for key in BOOL_FIELDS:
        assert type(record[key]) is bool
    for key, allowed in ENUM_FIELDS.items():
        assert record[key] in allowed and (record[key] is None or type(record[key]) is str)
    assert type(record['failures']) is list and len(record['failures']) <= len(FAILURES)
    assert all(type(code) is str and code in FAILURES for code in record['failures'])


def assert_empty_service(system):
    with system.service._lock:
        assert not system.service._jobs and not system.service._queue
        assert system.service._active is None
        assert not system.service._users and not system.service._preparing
        assert not system.service._retirements
    assert system.store.llm_provider_state() == {'blocked': False, 'job_id': None, 'outcome': 'absent'}
    assert system.store.audit_list(action='llm.lifecycle')['events'] == []


def assert_peer_locks(system):
    acquired = []

    def probe():
        for lock in (system.ctx.config_lock, system.ctx.read_model._condition, system.service._lock):
            ok = lock.acquire(False)
            acquired.append(ok)
            if ok:
                lock.release()

    thread = threading.Thread(target=probe, name='initial-refusal-lock-probe')
    thread.start()
    thread.join(2)
    assert not thread.is_alive() and acquired == [True, True, True]


def assert_refusal_receipt(helper):
    record = helper.snapshot()
    assert_metadata(record)
    assert record['fired'] == record['native_own_key_calls'] == record['waits'] == 1
    assert record['phase'] == 'initial_root'
    assert record['native_code'] == 'slice_full' and record['terminal_status'] == 'deadline'
    for key in ('same_owners', 'preparing_thread', 'deadline_unchanged', 'slice_end_unchanged',
                'whole_remaining_positive', 'slice_expired', 'builder_retired', 'budget_closed',
                'interlock_absent'):
        assert record[key] is True
    for key in ('armed', 'fence_deferred', 'budget_active', 'active', 'interlock_blocked'):
        assert record[key] is False
    for key in ('lifecycle_calls', 'begin_provider_calls', 'generate_calls', 'provider_generate_calls',
                'jobs', 'queued', 'users', 'preparing', 'retirements', *BYTE_FIELDS):
        assert record[key] == 0
    assert record['failures'] == []
    return record


def test_initial_decoder_refusal_uses_native_slice_and_retires_before_admission(tmp_path, monkeypatch):
    kind = refusal_type()
    system = owners(tmp_path)
    helper = make_refusal(kind, system)
    policy = (privacy.Builder, privacy._BUILDER, privacy.require_secret_free,
              native.Builder, native._SliceFull, native.SLICE, time.monotonic)
    root, key, fence = native.Builder.roots, native.Builder.own_key, native.Builder.fence
    selected = {}
    seen = {'roots': 0, 'keys': 0, 'fences': 0, 'slice_full': 0}

    def roots(owner, *args, **kwargs):
        if (owner.config is system.ctx.shared_config and owner.lock is system.ctx.config_lock
                and owner.model is system.ctx.read_model):
            seen['roots'] += 1
            if not selected:
                selected.update(owner=owner, budget=owner.budget)
                deadline, slice_end = owner.budget.deadline, owner.slice_end
                seen['native_owner'] = type(owner) is native.Builder
                seen['initial'] = owner.status == 'more' and owner.catalog is owner.token is None
                try:
                    return root(owner, *args, **kwargs)
                finally:
                    seen['same_budget'] = owner.budget is selected['budget']
                    seen['deadline_unchanged'] = owner.budget.deadline == deadline
                    seen['slice_end_unchanged'] = owner.slice_end == slice_end
        return root(owner, *args, **kwargs)

    def own_key(owner, *args, **kwargs):
        if owner is not selected.get('owner'):
            return key(owner, *args, **kwargs)
        seen['keys'] += 1
        seen['slice_expired'] = time.monotonic() >= owner.slice_end
        seen['whole_remaining'] = time.monotonic() < owner.budget.deadline
        seen['same_thread'] = threading.current_thread() is submitter
        try:
            return key(owner, *args, **kwargs)
        except native._SliceFull:
            seen['slice_full'] += 1
            raise  # The original own_key, not this test, minted the exception.

    def observe_fence(owner):
        if owner is selected.get('owner'):
            seen['fences'] += 1
        return fence(owner)

    monkeypatch.setattr(native.Builder, 'roots', roots)
    monkeypatch.setattr(native.Builder, 'own_key', own_key)
    monkeypatch.setattr(native.Builder, 'fence', observe_fence)
    before = bindings(system)
    submitter = threading.current_thread()
    with installed(system, helper, start=True):
        with pytest.raises(AIError, match='^privacy_unavailable$') as caught:
            system.service.submit(decoder_request(), system.actor)
        assert caught.value.status == 503
        del caught
        # All decisive assertions run after native sanitizer/unwind, not inside it.
        assert seen == {'roots': 1, 'keys': 1, 'fences': 0, 'slice_full': 1,
                        'native_owner': True, 'initial': True, 'same_budget': True,
                        'deadline_unchanged': True, 'slice_end_unchanged': True,
                        'slice_expired': True, 'whole_remaining': True, 'same_thread': True}
        assert policy == (privacy.Builder, privacy._BUILDER, privacy.require_secret_free,
                          native.Builder, native._SliceFull, native.SLICE, time.monotonic)
        owner, budget = selected['owner'], selected['budget']
        assert owner.status == 'deadline' and not owner._running and not owner._fence_deferred
        assert owner.config is owner.lock is owner.model is owner.catalog is owner._lease is None
        assert owner.token is None and not owner.frames and owner.finalize_gen is None
        assert owner.pending is owner.plan is owner.result is None
        counters = budget.counters()
        assert counters['closed'] and not counters['active']
        assert all(counters[field] == 0 for field in BYTE_FIELDS)
        assert 0 < counters['visits'] <= native.VISITS
        assert budget.worker_capacity == native.WORKER and budget.metadata_capacity == native.METADATA
        assert_empty_service(system)
        assert_peer_locks(system)
        helper.assert_refused()
        record = assert_refusal_receipt(helper)
        record['failures'].append('observation_failed')
        record['fired'] = 0
        assert_refusal_receipt(helper)  # snapshot returns detached metadata only.
    assert_bindings(before)
    selected.clear()


@pytest.mark.parametrize('control', ['unarmed', 'foreign-engine', 'foreign-config',
                                     'foreign-lock', 'foreign-model', 'foreign-thread'])
def test_initial_refusal_does_not_consume_foreign_owner_or_thread(tmp_path, monkeypatch, control):
    kind = refusal_type()
    system = owners(tmp_path)
    helper = make_refusal(kind, system)
    original = system.engine.prepare
    foreign = SimpleNamespace(**vars(system.ctx))
    if control == 'foreign-config':
        foreign.shared_config = dict(system.ctx.shared_config)
    elif control == 'foreign-lock':
        foreign.config_lock = threading.RLock()
    elif control == 'foreign-model':
        foreign.read_model = context().read_model
    observed = {'calls': 0, 'passed': False}

    def pass_through(ctx):
        observed['calls'] += 1
        observed['passed'] = sources.secret_free(ctx, {'safe': True}, time.monotonic() + 5) == b'{"safe":true}'

    def previous_prepare(*args, **kwargs):
        if control.startswith('foreign-') and control not in ('foreign-engine', 'foreign-thread'):
            pass_through(foreign)
        elif control == 'foreign-thread':
            def peer():
                try:
                    pass_through(system.ctx)
                except BaseException:
                    observed['passed'] = False  # Never retain a traceback or prose.
            thread = threading.Thread(target=peer, name='initial-refusal-foreign-owner')
            thread.start()
            thread.join(2)
            assert not thread.is_alive()
        assert helper.snapshot()['fired'] == 0
        return original(*args, **kwargs)

    monkeypatch.setattr(system.engine, 'prepare', previous_prepare)
    before = bindings(system)
    with installed(system, helper):
        if control == 'unarmed':
            pass_through(system.ctx)
        elif control == 'foreign-engine':
            other = AssistantEngine(system.ctx, None)
            task = other.prepare(decoder_request(generate=False), system.actor, time.monotonic() + 5)
            try:
                observed.update(calls=1, passed=task.retained_bytes > 0)
            finally:
                task.dispose()
        assert helper.snapshot()['fired'] == 0
        with pytest.raises(AIError, match='^privacy_unavailable$'):
            system.engine.prepare(decoder_request(), system.actor, time.monotonic() + 5)
        assert observed == {'calls': 1, 'passed': True}
        helper.assert_refused()
        assert_refusal_receipt(helper)
        assert_empty_service(system)
    assert_bindings(before)


def test_initial_refusal_is_one_shot_not_a_replacement_privacy_policy(tmp_path):
    kind = refusal_type()
    system = owners(tmp_path)
    helper = make_refusal(kind, system)
    before = bindings(system)
    with installed(system, helper):
        with pytest.raises(AssertionError):
            helper.assert_refused()  # Public refusal alone cannot stand in for a selected event.
        with pytest.raises(AIError, match='^privacy_unavailable$'):
            system.engine.prepare(decoder_request(), system.actor, time.monotonic() + 5)
        helper.assert_refused()
        # A helper specificity control only: no second HTTP Run or service job.
        task = system.engine.prepare(decoder_request(generate=False), system.actor, time.monotonic() + 5)
        try:
            assert task.retained_bytes > 0
        finally:
            task.dispose()
        assert_refusal_receipt(helper)
        assert_empty_service(system)
    assert_bindings(before)


@pytest.mark.parametrize('terminal', ['completed', 'failed', 'cancelled'])
def test_observers_call_through_all_lifecycle_and_provider_entries(tmp_path, terminal):
    kind = refusal_type()
    system = owners(tmp_path)
    helper = make_refusal(kind, system)
    before = bindings(system)
    with installed(system, helper):
        with pytest.raises(AIError, match='^privacy_unavailable$'):
            system.engine.prepare(decoder_request(), system.actor, time.monotonic() + 5)
        helper.assert_refused()
        job = 'b' * 32
        options = {'kind': 'decoder_suggest', 'outcome': terminal}
        if terminal == 'failed':
            options['error'] = 'provider_failed'
        assert system.store.audit_llm_lifecycle(job, system.actor, kind='decoder_suggest', outcome='started') is True
        assert system.store.audit_llm_lifecycle(job, system.actor, **options) is True
        assert system.store.audit_llm_lifecycle(job, system.actor, **options) is False
        assert system.store.begin_llm_provider(job, system.actor) is True
        assert system.store.begin_llm_provider(job, system.actor) is False
        with pytest.raises(AIError, match='^source_revoked$'):
            system.service._generate(SimpleNamespace(generation=-1), [], {})
        with pytest.raises(ProviderError, match='^deadline_exceeded$'):
            system.service._provider.generate([], {}, time.monotonic(), before_send=lambda: pytest.fail('unexpected send'))
        record = helper.snapshot()
        assert_metadata(record)
        assert record['lifecycle_calls'] == 3 and record['begin_provider_calls'] == 2
        assert record['generate_calls'] == record['provider_generate_calls'] == 1
        assert record['interlock_blocked'] and not record['interlock_absent']
        events = system.store.audit_list(action='llm.lifecycle')['events']
        assert [row['outcome'] for row in reversed(events)] == ['started', terminal]
        assert system.store.llm_provider_state()['blocked'] is True
        with pytest.raises(AssertionError):
            helper.assert_refused()  # Must re-read actual effects, not cache a prior PASS.
        foreign = SecurityStore(tmp_path / 'foreign/auth.db', create=True)
        assert foreign.audit_llm_lifecycle('c' * 32, None, kind='delivery', outcome='started')
        assert foreign.begin_llm_provider('c' * 32, None)
        assert helper.snapshot() == record, 'unrelated store instances must not enter this census'
    assert_bindings(before)


@pytest.mark.parametrize('primary_failure', [False, True], ids=['normal', 'primary-failure'])
def test_close_retains_live_hooks_without_closing_or_joining_producers(tmp_path, monkeypatch, primary_failure):
    kind = refusal_type()
    system = owners(tmp_path)
    helper = make_refusal(kind, system)
    native_close = system.service.close
    calls = {'close': 0, 'join': 0}

    def close(*args, **kwargs):
        calls['close'] += 1
        return native_close(*args, **kwargs)

    monkeypatch.setattr(system.service, 'close', close)
    before = bindings(system)
    with installed(system, helper, start=True):
        active_bindings = bindings(system)
        for thread in (system.service._worker, system.service._maintenance_worker):
            original_join = thread.join

            def join(*args, _original=original_join, **kwargs):
                calls['join'] += 1
                return _original(*args, **kwargs)

            monkeypatch.setattr(thread, 'join', join)
        if primary_failure:
            primary = RuntimeError('test primary')
            with pytest.raises(RuntimeError) as caught:
                try:
                    raise primary
                finally:
                    helper.close()
            assert caught.value is primary
            del caught, primary
        else:
            helper.close()
        assert calls == {'close': 0, 'join': 0}
        assert helper.snapshot()['cleanup'] == 'INCOMPLETE'
        assert_bindings(active_bindings)
        assert not system.service._stopped
        assert system.service._worker.is_alive() and system.service._maintenance_worker.is_alive()
        with pytest.raises(AIError, match='^privacy_unavailable$'):
            system.service.submit(decoder_request(), system.actor)
        helper.assert_refused()
    assert calls == {'close': 1, 'join': 2}
    assert_bindings(before)


def test_close_retains_hooks_for_preparing_caller_after_worker_retirement(tmp_path, monkeypatch):
    kind = refusal_type()
    system = owners(tmp_path)
    helper = make_refusal(kind, system)
    entered, release = threading.Event(), threading.Event()
    original = system.engine.prepare
    result = {'code': None, 'gate_failed': False}

    def held_prepare(*args, **kwargs):
        entered.set()
        if not release.wait(5):
            result['gate_failed'] = True
        return original(*args, **kwargs)

    def submit():
        try:
            system.service.submit(decoder_request(), system.actor)
        except AIError as error:
            result['code'] = 'privacy_unavailable' if error.code == 'privacy_unavailable' else 'other'
        except BaseException:
            result['code'] = 'other'
        else:
            result['code'] = 'admitted'

    monkeypatch.setattr(system.engine, 'prepare', held_prepare)
    before = bindings(system)
    thread = threading.Thread(target=submit, name='initial-refusal-inflight-prepare')
    close_called = False
    try:
        helper.install()
        system.service.start()
        thread.start()
        assert entered.wait(2)
        with system.service._lock:
            assert len(system.service._preparing) == len(system.service._users) == 1
        close_called = True
        assert system.service.close()['complete'] is False
        assert not system.service._worker.is_alive() and not system.service._maintenance_worker.is_alive()
        active_bindings = bindings(system)
        helper.close()
        assert helper.snapshot()['cleanup'] == 'INCOMPLETE'
        assert_bindings(active_bindings)
    finally:
        release.set()
        if thread.ident is not None:
            thread.join(2)
        if not close_called:
            assert system.service.close()['complete']
        helper.close()
    assert not thread.is_alive() and result == {'code': 'privacy_unavailable', 'gate_failed': False}
    assert_empty_service(system)
    assert helper.snapshot()['cleanup'] == 'RESTORED'
    assert_bindings(before)


@pytest.mark.parametrize('primary_failure', [False, True], ids=['normal', 'primary-failure'])
def test_application_incomplete_retirement_retains_lifecycle_after_caller_patch_exit(tmp_path, primary_failure):
    from local_ai_app_fixture import application

    native_work, native_close = LocalAIService._work, LocalAIService.close
    original_own_key = native.Builder.own_key
    entered, audit_release, audited, retire = (threading.Event() for _ in range(4))
    selected, close_receipts = {}, []
    tail = {'outcomes': [], 'error': None, 'audit_timeout': False, 'retire_timeout': False}
    prior_threads = set(threading.enumerate())
    owned_threads = ()
    helper = service = store = app = worker = None
    active_bindings = lifecycle_binding = None
    primary = RuntimeError('test application primary')

    def work(owner):
        # Run the real worker until native close makes its idle loop return.
        # Only this invocation's already-started native thread gets a tail;
        # failed fixture setup before yield cannot leave an armed gate.
        result = native_work(owner)
        if owner is not selected.get('service'):
            return result
        entered.set()
        try:
            if not audit_release.wait(15):
                tail['audit_timeout'] = True
                return result
            try:
                for outcome in ('started', 'completed'):
                    tail['outcomes'].append(owner._store.audit_llm_lifecycle(
                        'd' * 32, None, kind='delivery', outcome=outcome))
            except BaseException as error:
                tail['error'] = type(error).__name__
            finally:
                audited.set()
        finally:
            # Stay a live producer through the post-caller-undo assertions.
            # These are test-only deadlock guards, not product close budgets.
            if not retire.wait(15):
                tail['retire_timeout'] = True
        return result

    def close(owner, *args, **kwargs):
        receipt = native_close(owner, *args, **kwargs)
        if owner is selected.get('service'):
            close_receipts.append(dict(receipt))
        return receipt

    # Instrumentation outlives both the actual application and its borrowed
    # patch owner. It never writes the store lifecycle slot or copies teardown.
    with pytest.MonkeyPatch.context() as native_hooks:
        native_hooks.setattr(LocalAIService, '_work', work)
        native_hooks.setattr(LocalAIService, 'close', close)
        try:
            with pytest.raises(RuntimeError if primary_failure else AssertionError) as caught:
                with pytest.MonkeyPatch.context() as caller:
                    try:
                        with application(tmp_path, caller, history_schedule=True,
                                         initial_privacy_refusal=True) as app:
                            helper = app.initial_privacy_refusal
                            service, store = helper._service, helper._store
                            selected['service'] = service
                            owned_threads = tuple(thread for thread in threading.enumerate()
                                                  if thread not in prior_threads)
                            worker = service._worker
                            if primary_failure:
                                raise primary
                    finally:
                        if service is not None and store is not None:
                            # StoreDiagnostics has unwound; capture its exposed
                            # retained hook before caller undo, without masking
                            # the exception still crossing BOTH real contexts.
                            active_bindings = bindings(SimpleNamespace(engine=service._engine,
                                                                       service=service, store=store))
                            lifecycle_binding = store.audit_llm_lifecycle
            assert helper is not None, 'actual application setup must reach its yielded owner'
            assert service is not None and store is not None and app is not None and worker is not None
            assert active_bindings is not None and lifecycle_binding is not None
            if primary_failure:
                assert caught.value is primary
                assert 'secondary application cleanup failure: AssertionError' in getattr(primary, '__notes__', [])
            else:
                assert type(caught.value) is AssertionError
            del caught
            assert entered.is_set() and worker.is_alive()
            assert close_receipts == [{'complete': False, 'retained_workers': 1}]
            assert close_receipts[0] in app.cleanup['background_shutdown']
            assert app.cleanup['error'] == 'AssertionError'
            assert app.cleanup['history_callbacks_resumed'] is True
            assert app.cleanup['remaining_owned_threads'] == [worker.name]
            assert app.cleanup['initial_privacy_refusal']['cleanup'] == 'INCOMPLETE'
            assert app.cleanup['initial_privacy_refusal']['failures'] == []
            assert helper.snapshot()['lifecycle_calls'] == 0
            # Both real contexts have exited; no manual caller.undo() or fake
            # finalizer stands in for pytest.MonkeyPatch.context's own exit.
            binding_unchanged = store.audit_llm_lifecycle is lifecycle_binding
            assert helper.snapshot()['cleanup'] == 'INCOMPLETE'
            assert worker.is_alive() and not audited.is_set()
            audit_release.set()
            assert audited.wait(2), 'retained native worker must reach the actual store'
            assert tail == {'outcomes': [True, True], 'error': None,
                            'audit_timeout': False, 'retire_timeout': False}
            assert worker.is_alive(), 'producer retirement must not precede the retention oracle'
            events = store.audit_list(action='llm.lifecycle')['events']
            assert [event['outcome'] for event in reversed(events)] == ['started', 'completed']
            # Evaluate both oracles even on RED: the real writes must persist,
            # count through the helper, and call through the fixture's audit.
            record = helper.snapshot()
            assert_metadata(record)
            assert record['cleanup'] == 'INCOMPLETE' and record['failures'] == []
            assert (binding_unchanged, record['lifecycle_calls'], app.snapshot()['audit_entered']) == (True, 2, 1), (
                'caller patch exit must not overwrite the retained lifecycle observer or fixture audit')
            assert_bindings(active_bindings)
        finally:
            # Assertion/primary/setup failures all release the test-owned tail.
            # Join EVERY captured fixture thread before asserting, including on
            # RED; a failed join must prevent premature helper rescue/undo.
            audit_release.set()
            retire.set()
            for thread in owned_threads:
                if thread.ident is not None:
                    thread.join(5)
            assert not [thread.name for thread in owned_threads if thread.is_alive()]
            assert not [thread.name for thread in threading.enumerate()
                        if thread not in prior_threads and thread.is_alive()]
            if helper is not None:
                helper.close()  # Observer rescue only; never retry native close.
                assert helper.snapshot()['cleanup'] == 'RESTORED'
                assert close_receipts == [{'complete': False, 'retained_workers': 1}]
            assert native.Builder.own_key is original_own_key


@pytest.mark.parametrize('fail_at', [1, 3])
def test_partial_install_restores_exact_bindings_and_preserves_primary(tmp_path, monkeypatch, fail_at):
    kind = refusal_type()
    system = owners(tmp_path)
    helper = make_refusal(kind, system)
    # The actual application already has instance-level audit/diagnostic
    # wrappers. Restoration must retain those exact bindings, not the class
    # defaults. Other tests separately exercise the inherited-method case.
    for owner, name, _, _, preceding in bindings(system):
        def delegate(*args, _original=preceding, **kwargs):
            return _original(*args, **kwargs)
        monkeypatch.setattr(owner, name, delegate)
    before = bindings(system)
    original = pytest.MonkeyPatch.setattr
    primary = MemoryError('test install primary')
    writes = {'count': 0}
    slots = [(owner, name) for owner, name, *_ in before]

    def fail_after_owned_write(patch, target, name, value, *args, **kwargs):
        result = original(patch, target, name, value, *args, **kwargs)
        if any(target is owner and name == attr for owner, attr in slots):
            writes['count'] += 1
            if writes['count'] == fail_at:
                raise primary
        return result

    monkeypatch.setattr(pytest.MonkeyPatch, 'setattr', fail_after_owned_write)
    try:
        with pytest.raises(MemoryError) as caught:
            helper.install()
        assert caught.value is primary and writes['count'] == fail_at
        del caught
        assert_bindings(before)  # Inspect before close; later rescue is not install atomicity.
        assert_metadata(helper.snapshot())
        assert 'install_failed' in helper.snapshot()['failures']
    finally:
        assert system.service.close()['complete']
        helper.close()
    assert_bindings(before)


def test_prepare_primary_failure_restores_prior_instance_bindings(tmp_path, monkeypatch):
    kind = refusal_type()
    system = owners(tmp_path)
    helper = make_refusal(kind, system)
    primary = RuntimeError('test prepare primary')
    calls = {'prepare': 0}

    def prepare(*args, **kwargs):
        calls['prepare'] += 1
        raise primary  # Outside privacy serialization, not a synthetic refusal.

    monkeypatch.setattr(system.engine, 'prepare', prepare)
    before = bindings(system)
    with pytest.raises(RuntimeError) as caught:
        with installed(system, helper):
            system.engine.prepare(decoder_request(), system.actor, time.monotonic() + 5)
    assert caught.value is primary and calls == {'prepare': 1}
    del caught
    assert helper.snapshot()['fired'] == 0
    assert helper.snapshot()['cleanup'] == 'RESTORED'
    assert_metadata(helper.snapshot())
    assert_bindings(before)


def test_close_restore_failure_preserves_primary_and_reports_finite_error(tmp_path, monkeypatch):
    kind = refusal_type()
    system = owners(tmp_path)
    helper = make_refusal(kind, system)
    before = bindings(system)
    original = pytest.MonkeyPatch.undo
    primary = RuntimeError('test body primary')
    secondary = MemoryError('test restore acknowledgement')
    calls = {'undo': 0}

    def fail_after_restore(patch):
        result = original(patch)
        if patch is not monkeypatch:
            calls['undo'] += 1
            if calls['undo'] == 1:
                raise secondary
        return result

    helper.install()
    # Shutdown is invocation-owned and occurs once. The injected failure is
    # in observer restoration after retirement, never in native privacy.
    assert system.service.close()['complete']
    monkeypatch.setattr(pytest.MonkeyPatch, 'undo', fail_after_restore)
    with pytest.raises(RuntimeError) as caught:
        try:
            raise primary
        finally:
            helper.close()
    assert caught.value is primary and calls == {'undo': 1}
    del caught
    assert_bindings(before)
    record = helper.snapshot()
    assert_metadata(record)
    assert record['cleanup'] == 'ERROR' and 'restore_failed' in record['failures']
