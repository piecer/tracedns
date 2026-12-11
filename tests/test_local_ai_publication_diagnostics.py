"""Finite publication observations and native test-owned schedules."""
import json
import threading
from types import SimpleNamespace

import pytest

import local_ai_publication_diagnostics as diagnostics
from local_ai.contracts import AIError
from test_ai_settings_api import app as app_fixture

app = app_fixture


def test_publication_readiness_resumes_real_callbacks_before_exception_cleanup(app, monkeypatch):
    import test_ai_settings_failure_boundaries as boundaries

    owner, model = app.handler.local_ai, app.core.service.read_model
    assert app.client.call('POST', '/ai/settings', {'revision': 0, 'settings': app.native})[0] == 200
    readiness = getattr(boundaries, 'publication_readiness', None)
    assert readiness is not None, 'publication purpose needs scoped real-reader readiness after enable'
    workers = (model._thread, owner._worker, owner._maintenance_worker)
    conditions = (model._condition, owner._condition)
    capture, prune = model._capture, owner._prune
    authority = model.publication_authority()
    failure = AssertionError('PRIMARY test failure')
    acquired = []

    with pytest.raises(AssertionError) as caught:
        with readiness(app, monkeypatch) as schedule:
            state = schedule.snapshot()
            assert all(state[key] for key in state if key != 'failures')
            assert not state['failures']
            assert model.publication_authority() == authority

            def probe():
                for lock in conditions:
                    ok = lock.acquire(False)
                    acquired.append(ok)
                    if ok:
                        lock.release()

            peer = threading.Thread(target=probe)
            peer.start()
            peer.join(2)
            assert not peer.is_alive() and acquired == [True, True]
            assert model.read()[1]['status'] == 'ready'
            assert owner._prune() is None
            # A real foreground revocation is still authoritative while parked.
            model.invalidate(hard=True)
            assert model.publication_authority() != authority
            raise failure
    assert caught.value is failure
    assert all(event.is_set() for event in schedule._resumed.values())
    assert schedule._release.is_set() and not schedule._failures
    assert (model._thread, owner._worker, owner._maintenance_worker) == workers
    assert all(thread.is_alive() for thread in workers)
    assert not model._stopped and not owner._stopped and not owner._closing
    assert (model._condition, owner._condition) == conditions
    assert model._capture is capture and owner._prune == prune and '_prune' not in vars(owner)


def observer_type():
    cls = getattr(diagnostics, 'PublicationDiagnostics', None)
    assert cls is not None, 'publication boundaries need finite entry/return/error and outcome observations'
    return cls


def test_finishing_check_records_native_exception_identity_and_terminal_outcome():
    error = AIError('source_unavailable')
    calls = []
    job = SimpleNamespace(finishing=True, status='completed', audit_status='success', error=None,
                          retired_error=None, task=object(), provider=object(), result=None)

    class Owner:
        def __init__(self):
            self._lock = threading.RLock()
            self._active = job

        def _check(self, active):
            assert active is job
            calls.append('check')
            raise error

        def _generate(self, *args, **kwargs):
            calls.append('generate')
            return b'PRIVATE provider result'

        def _finish(self, active, status, **kwargs):
            calls.append('finish')
            try:
                self._check(active)
            except AIError as caught:
                assert caught is error
                active.status, active.error = 'failed', caught.code
            active.task = None

    owner = Owner()
    before = dict(vars(owner))
    with observer_type()(owner) as observed:
        assert owner._generate(job) == b'PRIVATE provider result'
        owner._finish(job, 'completed', result=b'PRIVATE result')
        state = observed.snapshot()
    assert vars(owner) == before
    assert calls == ['generate', 'finish', 'check']
    assert state['counts']['final_check_enter'] == state['counts']['final_check_error'] == 1
    assert state['counts']['final_check_return'] == 0
    assert state['counts']['generate_return'] == state['counts']['finish_completed'] == 1
    assert state['errors']['source_unavailable'] == 1
    assert state['outcome'] == {
        'capture': 'OK', 'status': 'failed', 'audit': 'success', 'error': 'source_unavailable',
        'retired_error': 'NONE', 'active': True, 'finishing': True,
        'task_present': False, 'provider_present': True, 'result_present': False,
    }
    assert not state['capture_failed'] and not state['contended'] and not state['saturated']
    assert 'PRIVATE' not in json.dumps(state)


def plain_owner(*, failure=None):
    job = SimpleNamespace(finishing=True, status='completed', audit_status='success', error=None,
                          retired_error=None, task=object(), provider=object(), result=b'PRIVATE')
    owner = SimpleNamespace(_lock=threading.RLock(), _active=job)
    calls = []
    result = object()

    def native(*args, **kwargs):
        calls.append(True)
        if failure is not None:
            raise failure
        return result

    owner._check = owner._generate = owner._finish = native
    return owner, job, calls, result


@pytest.mark.parametrize('operation', ['_check', '_generate', '_finish'])
@pytest.mark.parametrize('fails', [False, True])
def test_observer_fault_cannot_replace_native_result_or_exception(monkeypatch, operation, fails):
    failure = RuntimeError('PRIVATE original error') if fails else None
    owner, job, calls, result = plain_owner(failure=failure)
    before = dict(vars(owner))
    observer = observer_type()(owner)

    def broken(*args, **kwargs):
        raise AssertionError('PRIVATE observer error')

    monkeypatch.setattr(observer, '_record', broken)
    monkeypatch.setattr(observer, '_capture_outcome', broken)
    with observer:
        args = (job, 'completed') if operation == '_finish' else (job,)
        if fails:
            with pytest.raises(RuntimeError) as caught:
                getattr(owner, operation)(*args)
            assert caught.value is failure
        else:
            assert getattr(owner, operation)(*args) is result
    assert calls == [True] and vars(owner) == before
    assert observer.snapshot()['capture_failed']


def test_partial_install_restores_exact_owned_and_inherited_bindings():
    class Owner:
        def _check(self, job):
            return job

        def _generate(self, job):
            return job

        def _finish(self, job, status):
            return job

        def __setattr__(self, name, value):
            object.__setattr__(self, name, value)
            if name == '_generate':
                raise RuntimeError('PRIVATE failed entry after mutation')

    owner = Owner()
    owner._check = lambda job: job
    before = dict(vars(owner))
    with observer_type()(owner) as observer:
        assert vars(owner) == before
        assert owner._check(owner) is owner and owner._generate(owner) is owner
    assert vars(owner) == before and observer.snapshot()['capture_failed']


def test_report_and_restore_failures_never_mask_primary(monkeypatch):
    owner, job, calls, result = plain_owner()
    observer = observer_type()(owner)
    before = dict(vars(owner))
    primary = AssertionError('PRIVATE primary assertion')

    def broken(*args, **kwargs):
        raise RuntimeError('PRIVATE diagnostic failure')

    with pytest.raises(AssertionError) as caught:
        with observer:
            # ExitStack must still attempt every registered native restoration.
            observer._stack.callback(broken)
            monkeypatch.setattr(observer, 'snapshot', broken)
            observer.report(SimpleNamespace(node=SimpleNamespace(add_report_section=broken)), 'call')
            raise primary
    assert caught.value is primary and observer.capture_failed
    assert vars(owner) == before


def test_diagnostic_counts_saturate_without_losing_finite_terminal_slot():
    owner, job, calls, result = plain_owner()
    observer = observer_type()(owner)
    for _ in range(diagnostics._CAP + 1):
        observer._record('final_check_error', RuntimeError('PRIVATE exception prose'))
    job.status = ['PRIVATE payload']
    job.audit_status = object()
    job.error = 'PRIVATE error'
    job.retired_error = {'PRIVATE': True}
    observer._capture_outcome(job)
    state = observer.snapshot()
    assert state['counts']['final_check_error'] == diagnostics._CAP
    assert state['errors']['OTHER'] == diagnostics._CAP and state['saturated']
    assert state['outcome']['capture'] == 'OK'
    assert all(state['outcome'][key] == 'OTHER' for key in ('status', 'audit', 'error', 'retired_error'))
    encoded = json.dumps(state)
    assert 'PRIVATE' not in encoded and len(encoded) < 4096
    assert not any(isinstance(value, BaseException) for value in vars(observer).values())


def test_observation_contention_never_waits_or_skips_native_call():
    owner, job, calls, result = plain_owner()
    observer = observer_type()(owner)
    held, release = threading.Event(), threading.Event()

    def hold():
        with observer._lock:
            held.set()
            assert release.wait(4)

    thread = threading.Thread(target=hold)
    try:
        thread.start()
        assert held.wait(2)
        with observer:
            assert owner._check(job) is result
            assert observer.snapshot()['outcome'] == {'capture': 'BUSY'}
        assert calls == [True]
    finally:
        release.set()
        thread.join(2)
    assert not thread.is_alive() and observer.snapshot()['contended']
    observer._capture_outcome(job)
    assert observer.snapshot()['outcome']['capture'] == 'OK'


def test_diagnostic_success_path_reads_no_clocks(monkeypatch):
    import time

    owner, job, calls, result = plain_owner()

    def forbidden():
        pytest.fail('diagnostic success path must not read a clock')

    with monkeypatch.context() as hooks:
        for name in ('time', 'monotonic', 'perf_counter', 'process_time', 'thread_time'):
            hooks.setattr(time, name, forbidden)
        with observer_type()(owner) as observer:
            assert owner._check(job) is result
            assert owner._generate(job) is result
            assert owner._finish(job, 'completed') is result
            state = observer.snapshot()
    assert calls == [True, True, True]
    assert not state['capture_failed'] and state['counts']['final_check_return'] == 1


@pytest.mark.parametrize('worker_slot,cleanup_complete,report_fails', [
    pytest.param('_worker', False, False, id='incomplete-worker'),
    pytest.param('_maintenance_worker', False, False, id='incomplete-maintenance'),
    pytest.param('_worker', True, False, id='live-worker-overrides-complete-flag'),
    pytest.param('_worker', False, True, id='secondary-report-failure'),
])
def test_publication_fixture_finalizer_retains_hooks_until_owned_thread_retires(
        monkeypatch, worker_slot, cleanup_complete, report_fails):
    """Use the real fixture callback, not a reproduction of its finalizer."""
    import test_ai_settings_failure_boundaries as boundaries

    entered, resume, checked, release = (threading.Event() for _ in range(4))
    failures, results, sections, forbidden_calls = [], [], [], []
    primary = AssertionError('PRIVATE primary body failure')
    result = object()
    job = SimpleNamespace(finishing=True, deadline=object())
    deadline = job.deadline

    class Owner(SimpleNamespace):
        def _check(self, active):
            assert active is job
            return result

        def _generate(self, active):
            entered.set()
            assert resume.wait(4), 'test-owned worker was not released'
            return self._check(active)

        def _finish(self, active, status):
            return result

    owner = Owner()
    # Cover exact restoration of both owned and inherited method bindings.
    owner._check = owner._check
    owner._lock = threading.RLock()
    owner._active = job
    owner._worker = owner._maintenance_worker = None

    def forbidden(*args, **kwargs):
        forbidden_calls.append(True)
        raise AssertionError('finalization must not retry close or extend native joins')

    owner.close = forbidden

    def work():
        try:
            results.append(owner._generate(job))
            checked.set()
            assert release.wait(4), 'test-owned worker retirement was not released'
        except BaseException as error:
            failures.append(error)

    worker = threading.Thread(target=work)
    setattr(owner, worker_slot, worker)
    before = dict(vars(owner))
    app = SimpleNamespace(handler=SimpleNamespace(local_ai=owner), evidence_finalizers=[],
                          cleanup_complete=cleanup_complete)

    def report(phase, name, text):
        sections.append((phase, name, json.loads(text)))
        if report_fails:
            raise RuntimeError('PRIVATE secondary report failure')

    request = SimpleNamespace(node=SimpleNamespace(add_report_section=report))
    fixture = getattr(boundaries.publication_observer, '__wrapped__')(app, request)
    observer = None
    try:
        observer = next(fixture)
        assert len(app.evidence_finalizers) == 1
        finalized = app.evidence_finalizers[0]
        installed = {name: vars(owner)[name] for name in ('_check', '_generate', '_finish')}
        worker.start()
        assert entered.wait(2) and worker.is_alive()

        # Model a primary body failure followed by the registered post-close
        # callback. No retry of native shutdown is allowed at this boundary.
        with monkeypatch.context() as hooks:
            hooks.setattr(worker, 'join', forbidden)
            with pytest.raises(AssertionError) as caught:
                try:
                    fixture.throw(primary)
                finally:
                    finalized()
        assert caught.value is primary
        assert not forbidden_calls and worker.is_alive()
        assert all(vars(owner).get(name) is binding for name, binding in installed.items()), (
            'publication hooks were restored underneath a surviving owned thread'
        )
        assert observer.snapshot()['cleanup'] == 'INCOMPLETE'
        assert sections[-1][0:2] == ('teardown', 'publication')
        assert sections[-1][2]['cleanup'] == 'INCOMPLETE'

        # The still-live worker must actually traverse the retained hook.
        resume.set()
        assert checked.wait(2) and worker.is_alive()
        assert results == [result] and not failures
        assert observer.snapshot()['counts']['final_check_return'] == 1
        assert job.deadline is deadline
        release.set()
        worker.join(2)
        assert not worker.is_alive() and not failures

        # Only verified retirement permits the same registered finalizer to
        # restore; invoking it again does not repeat any native work or close.
        app.cleanup_complete = True
        finalized()
        assert vars(owner) == before
        assert observer.snapshot()['cleanup'] == 'RESTORED'
        assert sections[-1][2]['cleanup'] == 'RESTORED'
        assert observer.snapshot()['capture_failed'] is report_fails
        assert not forbidden_calls and job.deadline is deadline
        for _, name, state in sections:
            encoded = json.dumps(state)
            assert name == 'publication' and 'PRIVATE' not in encoded and len(encoded) < 4096
    finally:
        # The test owns retirement even when the expected RED assertion fires.
        # Rescue restoration is deliberately after the owned thread is joined.
        resume.set()
        release.set()
        try:
            if worker.ident is not None:
                worker.join(2)
            assert not worker.is_alive()
        finally:
            fixture.close()
            if observer is not None and not worker.is_alive():
                observer.__exit__(None, None, None)
