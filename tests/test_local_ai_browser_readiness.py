"""Closed acceptance schedules, not a repair of native admission availability.

RED contract for small extensions of the existing fixture and browser driver:
* driver.CASE_SCHEDULES preserves every original CASES entry and order;
* HistoryReadiness.release_receipt() releases and observes both actual callbacks;
* configure('readiness', 'release') publishes history_readiness_release;
* the runner receives a final `schedule` argument, calls acceptanceReady() before
  the case, and awaits releaseReadiness() at the five original result boundaries.

The native-reader fixture below runs the real model/service workers. Its Events
only delay the already-injected capture callback and call-through native prune;
it does not replace a worker, condition, source check, clock or product budget.
Driver subprocess doubles test dispatch/exception ownership, not browser success.
No initial-admission-refusal helper or optional integration is assumed here.
"""
import ast
import copy
import inspect
import json
import re
import subprocess
import threading
from contextlib import contextmanager
from http.client import RemoteDisconnected
from textwrap import dedent
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

import local_ai_app_fixture as fixture
import test_local_ai_app_browser as driver
from http_api.read_model import BackgroundReadModel
from local_ai.service import LocalAIService
from test_http_auth_integration import Client


# Independent, literal catalogue from the admission review. Never derive this
# oracle from CASES, a case-name prefix, or the implementation's policy table.
EXPECTED_CASE_SCHEDULES = {
    'delivery': 'controlled',
    'decoder': 'accepted-prefix',
    'pair': 'controlled',
    'refusal': 'native',
    'manual-check': 'controlled',
    'result-order': 'controlled',
    'unavailable': 'native',
    'stopped': 'native',
    'unsettled': 'native',
    'disabled': 'native',
    'audit-pending': 'controlled',
    'audit-failed': 'controlled',
    'cancel': 'controlled',
    'auth-retirement': 'accepted-prefix',
    'decoder-fences': 'controlled',
    'decoder-A': 'controlled',
    'decoder-ko': 'controlled',
    'delayed-create': 'controlled',
    'delayed-create-navigation': 'controlled',
    'provider-failed': 'controlled',
    'source-exclusions': 'native',
    'source-retirement-after-success': 'accepted-prefix',
    'failed-rerun-retains-history': 'controlled',
    'privacy-busy-rerun-retains-history': 'controlled',
    'same-source-eviction-create-404': 'accepted-prefix',
    'decoder-max-excerpt': 'controlled',
    'review-manual-preview-save': 'accepted-prefix',
    'review-delivery-missing': 'controlled',
    'review-delivery-wrong-citation': 'controlled',
    'review-decoder-coverage': 'controlled',
    'review-decoder-null-model': 'controlled',
}
NATIVE_CASES = {
    'refusal', 'unavailable', 'stopped', 'unsettled', 'disabled', 'source-exclusions',
}
PREFIX_BOUNDARIES = {
    'decoder': ('const accepted=await completed(page);',
                "const reached=await candidate(page,'generated_1');"),
    'auth-retirement': ('await completed(page);', 'await page.evaluate(()=>{'),
    'source-retirement-after-success': (
        'await completed(page);',
        'await expect.poll(()=>responses.some(r=>JSON.parse(r.body).result?.interpretation)).toBe(true);'),
    'same-source-eviction-create-404': (
        'await completed(page);',
        'await expect.poll(()=>responses.some(r=>JSON.parse(r.body).result?.interpretation)).toBe(true);'),
    'review-manual-preview-save': ('const accepted=await completed(page);',
                                   'const expected=accepted.generated.candidates[0].steps;'),
}
RELEASE_RECEIPT = {
    'released': True,
    'model_resumed': True,
    'maintenance_resumed': True,
    'model_owner_unchanged': True,
    'service_owner_unchanged': True,
    'bindings_unchanged': True,
    'threads_unchanged': True,
    'model_live': True,
    'service_live': True,
    'failures': [],
}


def _release_method(schedule):
    operation = getattr(schedule, 'release_receipt', None)
    assert callable(operation), 'HistoryReadiness needs an actual native-resumption receipt'
    return operation


def _assert_receipt(value):
    assert value == RELEASE_RECEIPT
    # Bounded metadata, not owner objects, payloads, thread names or exceptions.
    assert json.loads(json.dumps(value)) == RELEASE_RECEIPT
    assert 'authority_unchanged' not in value and 'model_ready' not in value


def test_case_schedules_are_closed_and_preserve_original_collection_order():
    assert len(EXPECTED_CASE_SCHEDULES) == 31
    assert driver.CASES == list(EXPECTED_CASE_SCHEDULES)
    schedules = getattr(driver, 'CASE_SCHEDULES', None)
    assert schedules is not None, 'all original cases require an explicit finite schedule policy'
    assert schedules == EXPECTED_CASE_SCHEDULES
    assert list(schedules) == driver.CASES
    assert {case for case, mode in schedules.items() if mode == 'native'} == NATIVE_CASES
    assert {case for case, mode in schedules.items() if mode == 'accepted-prefix'} == set(PREFIX_BOUNDARIES)
    assert set(schedules.values()) == {'controlled', 'accepted-prefix', 'native'}
    collection = [mark for mark in getattr(driver.test_application_browser, 'pytestmark', [])
                  if mark.name == 'parametrize' and mark.args[0] == 'case']
    assert len(collection) == 1 and list(collection[0].args[1]) == list(EXPECTED_CASE_SCHEDULES)


@pytest.mark.parametrize('case,mode', list(EXPECTED_CASE_SCHEDULES.items()),
                         ids=list(EXPECTED_CASE_SCHEDULES))
def test_browser_driver_dispatches_every_original_case_once(tmp_path, monkeypatch, case, mode):
    monkeypatch.delenv('UI_APP_EVIDENCE', raising=False)
    calls = []
    app = SimpleNamespace(origin='http://127.0.0.1:1', control='http://127.0.0.1:2',
                          snapshot=lambda: {}, cleanup={})

    @contextmanager
    def application(root, patches, *, enabled=True, history_schedule=False):
        assert patches is monkeypatch
        assert enabled is (case != 'disabled')
        assert history_schedule is (mode != 'native')
        calls.append('enter')
        try:
            yield app
        finally:
            calls.append('exit')

    def run(command, **kwargs):
        assert calls == ['enter']
        assert command == ['node', str(driver.ROOT / 'tests/local_ai_app_browser.js'),
                           app.origin, app.control, str(tmp_path / 'evidence' / case), case, mode]
        assert kwargs == {'cwd': driver.ROOT, 'capture_output': True, 'text': True, 'timeout': 100}
        calls.append('dispatch')
        return SimpleNamespace(returncode=0, stdout='dispatch-only test double', stderr='')

    monkeypatch.setattr(driver, 'application', application)
    monkeypatch.setattr(driver.subprocess, 'run', run)
    driver.test_application_browser(tmp_path, monkeypatch, case)
    assert calls == ['enter', 'dispatch', 'exit']
    evidence = json.loads((tmp_path / 'evidence' / case / 'execution.json').read_text())
    assert evidence['schedule'] == mode


@pytest.mark.parametrize('case', ['unknown', 'review-manual-preview-save-typo', '', 'disabled-extra'])
def test_unknown_case_fails_before_fixture_or_browser(tmp_path, monkeypatch, case):
    monkeypatch.delenv('UI_APP_EVIDENCE', raising=False)

    def forbidden(*args, **kwargs):
        raise RuntimeError('unclassified selector reached an owned resource')

    monkeypatch.setattr(driver, 'application', forbidden)
    monkeypatch.setattr(driver.subprocess, 'run', forbidden)
    with pytest.raises((KeyError, ValueError, AssertionError)):
        driver.test_application_browser(tmp_path, monkeypatch, case)


@pytest.mark.parametrize('mode', ['CONTROLLED', 'automatic', '', None])
def test_unknown_policy_fails_before_fixture_or_browser(tmp_path, monkeypatch, mode):
    schedules = getattr(driver, 'CASE_SCHEDULES', None)
    assert schedules is not None, 'policy validation requires the closed schedule table'
    monkeypatch.setitem(schedules, 'delivery', mode)
    monkeypatch.delenv('UI_APP_EVIDENCE', raising=False)

    def forbidden(*args, **kwargs):
        raise RuntimeError('unclassified policy reached an owned resource')

    monkeypatch.setattr(driver, 'application', forbidden)
    monkeypatch.setattr(driver.subprocess, 'run', forbidden)
    with pytest.raises((KeyError, ValueError, AssertionError)):
        driver.test_application_browser(tmp_path, monkeypatch, 'delivery')


def _browser_source():
    return (driver.ROOT / 'tests/local_ai_app_browser.js').read_text()


def _compact(text):
    return re.sub(r'\s+', '', text)


def _case_body(source, case):
    selector = r"cases(?:\." + re.escape(case) + r"|\['" + re.escape(case) + r"'\])"
    found = re.search(r'^' + selector + r'\s*=\s*async\s+page\s*=>\s*\{(.*?)^\};',
                      source, re.M | re.S)
    assert found is not None, 'original explicit case body must remain: ' + case
    return found.group(1)


def _function_body(source, name):
    found = re.search(r'^async function ' + re.escape(name) + r'\(\)\s*\{(.*?)^\}',
                      source, re.M | re.S)
    assert found is not None, 'missing small runner readiness hook: ' + name
    return found.group(1)


@pytest.mark.parametrize('case', list(PREFIX_BOUNDARIES))
def test_browser_release_is_immediately_after_original_result_before_suffix(case):
    source = _browser_source()
    body = _compact(_case_body(source, case))
    completed, next_action = PREFIX_BOUNDARIES[case]
    assert body.count('awaitreleaseReadiness();') == 1
    assert _compact(completed + 'await releaseReadiness();' + next_action) in body
    if case == 'decoder':
        assert body.index('assert.equal(writer.status,200);') < body.index('awaitrun(page);')
    if case == 'source-retirement-after-success':
        assert body.index('awaitreleaseReadiness();') < body.index('constwriter=awaitpage.evaluate(')
    if case == 'same-source-eviction-create-404':
        assert body.index('awaitreleaseReadiness();') < body.index('for(leti=0;i<32;i++)')


def test_browser_entry_checks_policy_and_preserves_original_history_calls():
    source = _browser_source()
    compact = _compact(source)
    assert 'const[origin,control,output,selection,schedule]=process.argv.slice(2);' in compact
    assert 'awaitacceptanceReady();awaitcases[selection](page);' in compact
    entry = _function_body(source, 'acceptanceReady')
    entry_compact = _compact(entry)
    assert "['controlled','accepted-prefix','native'].includes(schedule)" in entry_compact
    assert 'Object.hasOwn(cases,selection)' in entry_compact
    assert 'historyReady()' in entry, 'reuse the original live-owner proof for C/P entry'
    assert 'history_readiness' in entry and 'null' in entry and "'native'" in entry
    assert 'controlled acceptance precondition; not native availability repair' in entry
    release = _compact(_function_body(source, 'releaseReadiness'))
    assert "awaitconfigure('readiness','release')" in release
    assert 'history_readiness_release' in release
    assert 'historyReady(' not in release and 'authority_unchanged' not in release
    assert len(re.findall(r'await\s+releaseReadiness\(\)\s*;', source)) == len(PREFIX_BOUNDARIES)
    for case in ('failed-rerun-retains-history', 'privacy-busy-rerun-retains-history'):
        body = _case_body(source, case)
        assert len(re.findall(r'await\s+historyReady\(\)\s*;', body)) == 2
    assert "assert.deepEqual(createResponses.map(r=>r.status),[202,202]" in compact
    assert "assert.deepEqual(createResponses.map(r=>r.status),[202,503]);" in compact
    assert "body.error==='invalid_model_output'&&body.audit_status==='success'&&body.result===null" in compact


def test_fixture_remains_opt_in_and_original_wait_caps_are_unchanged():
    assert inspect.signature(fixture.application).parameters['history_schedule'].default is False
    for method, expected in ((fixture.HistoryReadiness._call, 100),
                             (fixture.HistoryReadiness.wait_ready, 5),
                             (fixture.HistoryReadiness.wait_resumed, 5)):
        tree = ast.parse(dedent(inspect.getsource(method)))
        waits = [node.args[0].value for node in ast.walk(tree)
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                 and node.func.attr == 'wait' and node.args and isinstance(node.args[0], ast.Constant)]
        assert waits == [expected]
    browser = _compact(_browser_source())
    assert 'page.setDefaultTimeout(5000);' in browser
    assert "'Completed;auditedresult.',{timeout:12000}" in browser
    assert 'route.fetch({timeout:15000})' in browser
    assert '{timeout:5000,failOnStatusCode:false}' in browser
    assert 'audit_gate.wait(15)' in inspect.getsource(fixture.application)


def test_source_manifest_binds_readiness_policy_and_runner():
    manifest = driver.source_manifest()
    assert {'tests/local_ai_app_fixture.py', 'tests/local_ai_app_browser.js',
            'tests/test_local_ai_app_browser.py', 'tests/test_local_ai_browser_readiness.py'} <= set(manifest)
    assert all(set(manifest[name]) == {'sha256', 'size', 'mode'} for name in manifest)


def _peer_locks(conditions):
    acquired, failures = [], []

    def probe():
        try:
            for condition in conditions:
                ok = condition.acquire(False)
                acquired.append(ok)
                if ok:
                    condition.release()
        except BaseException as error:
            failures.append(error)

    thread = threading.Thread(target=probe, name='readiness-lock-peer')
    thread.start()
    thread.join(5)
    assert not thread.is_alive(), 'bounded peer-lock probe must retire'
    assert not failures, failures
    return acquired


@pytest.fixture
def native_readers(tmp_path, monkeypatch):
    """Real workers with Events inside the callbacks, after the readiness gate."""
    from security.store import SecurityStore

    entered = {key: threading.Event() for key in ('model', 'maintenance')}
    finish = {key: threading.Event() for key in entered}
    completed = {key: threading.Event() for key in entered}
    callback_threads, failures = {}, []

    def native(key, operation):
        if completed[key].is_set():
            return operation()
        callback_threads[key] = threading.current_thread()
        entered[key].set()
        try:
            assert finish[key].wait(5), 'test must release the actual callback: ' + key
            return operation()
        except BaseException as error:
            failures.append(error)
            raise
        finally:
            completed[key].set()

    def capture(previous):
        if previous is None:
            return (1, {})
        return native('model', lambda: None)

    model = BackgroundReadModel(capture, lambda value: value)
    store = SecurityStore(tmp_path / 'auth.db', create=True)
    service = LocalAIService({'enabled': True, 'origin': 'http://127.0.0.1:1',
                              'model': fixture.MODEL, 'model_digest': fixture.DIGEST}, store, None)
    prune = service._prune
    conditions = (model._condition, service._condition)
    schedule = fixture.HistoryReadiness(model, service)
    assert (model._thread, service._worker, service._maintenance_worker) == (None, None, None)

    def observed_prune():
        if threading.current_thread() is service._maintenance_worker:
            return native('maintenance', prune)
        return prune()

    with monkeypatch.context() as native_hooks, monkeypatch.context() as gate_hooks:
        native_hooks.setattr(service, '_prune', observed_prune)
        schedule.install(gate_hooks)
        ready = False
        try:
            model.start()
            service.start()
            schedule.wait_ready()
            ready = True
            workers = (model._thread, service._worker, service._maintenance_worker)
            assert all(thread is not None and thread.is_alive() for thread in workers)
            assert not any(event.is_set() for event in entered.values())
            yield SimpleNamespace(schedule=schedule, model=model, service=service,
                                  conditions=conditions, workers=workers, entered=entered,
                                  finish=finish, completed=completed, callback_threads=callback_threads)
        finally:
            for event in finish.values():
                event.set()
            schedule.release()
            try:
                if ready:
                    schedule.wait_resumed()
            finally:
                try:
                    assert service.close()['complete']
                finally:
                    assert model.close()['remaining'] == 0
    assert model._capture is capture
    assert service._prune == prune and '_prune' not in vars(service)
    assert all(actual is original for actual, original in
               zip((model._condition, service._condition), conditions))
    assert not failures, failures


def test_peer_lock_probe_distinguishes_held_and_free_original_conditions(native_readers):
    conditions = native_readers.conditions
    assert _peer_locks(conditions) == [True, True]
    for index, condition in enumerate(conditions):
        with condition:
            expected = [True, True]
            expected[index] = False
            assert _peer_locks(conditions) == expected
    assert _peer_locks(conditions) == [True, True]


@pytest.mark.parametrize('first', ['model', 'maintenance'])
def test_release_receipt_waits_for_both_native_callbacks_without_owner_locks(
        native_readers, monkeypatch, first):
    readers = native_readers
    schedule = readers.schedule
    release_receipt = _release_method(schedule)
    waiting, returned = threading.Event(), threading.Event()
    results, errors, probes = [], [], []
    wait_resumed = schedule.wait_resumed

    def observed_wait():
        probes.append(_peer_locks(readers.conditions))
        waiting.set()
        return wait_resumed()

    def release():
        try:
            results.append(release_receipt())
        except BaseException as error:
            errors.append(error)
        finally:
            returned.set()

    # Observe the actual receipt's wait, not a substitute receipt implementation.
    with monkeypatch.context() as hooks:
        hooks.setattr(schedule, 'wait_resumed', observed_wait)
        caller = threading.Thread(target=release, name='readiness-release-caller')
        try:
            caller.start()
            assert waiting.wait(5), 'release_receipt must call the real bounded resumption wait'
            assert all(event.wait(5) for event in readers.entered.values())
            assert schedule._release.is_set()
            assert not any(event.is_set() for event in readers.completed.values())
            assert not returned.is_set(), 'release-set is not callback completion'
            assert probes == [[True, True]], 'neither owner lock may surround the wait'
            second = 'maintenance' if first == 'model' else 'model'
            readers.finish[first].set()
            assert schedule._resumed[first].wait(5)
            assert readers.completed[first].is_set()
            assert not schedule._resumed[second].is_set()
            assert not returned.is_set(), 'one callback is insufficient for native resumption'
            readers.finish[second].set()
            assert returned.wait(5)
        finally:
            for event in readers.finish.values():
                event.set()
            schedule.release()
            caller.join(5)
        assert not caller.is_alive() and not errors, errors
    assert len(results) == 1
    _assert_receipt(results[0])
    assert readers.callback_threads == {'model': readers.workers[0], 'maintenance': readers.workers[2]}
    assert all(thread.is_alive() for thread in readers.workers)
    _assert_receipt(release_receipt())  # Idempotent release, never re-arm or replace workers.
    assert not schedule.snapshot()['model_parked'] and not schedule.snapshot()['maintenance_parked']


@pytest.mark.parametrize('target', ['model-owner', 'service-owner', 'model-condition',
                                  'service-condition', 'model-thread', 'job-thread', 'maintenance-thread'])
def test_release_receipt_rejects_replaced_owner_condition_or_started_thread(native_readers, monkeypatch, target):
    readers = native_readers
    release_receipt = _release_method(readers.schedule)
    stop = threading.Event()
    impostor = None
    for event in readers.finish.values():
        event.set()
    try:
        with monkeypatch.context() as hooks:
            if target.endswith('-owner'):
                name = target.split('-')[0]
                original = getattr(readers.schedule, name)
                hooks.setattr(readers.schedule, name, copy.copy(original))
            elif target.endswith('-condition'):
                original = getattr(readers, target.split('-')[0])
                hooks.setattr(original, '_condition', threading.Condition())
            else:
                owner, name = {'model-thread': (readers.model, '_thread'),
                               'job-thread': (readers.service, '_worker'),
                               'maintenance-thread': (readers.service, '_maintenance_worker')}[target]
                original = getattr(owner, name)
                impostor = threading.Thread(target=stop.wait, args=(5,), name=original.name)
                impostor.start()
                assert impostor.is_alive() and impostor is not original
                hooks.setattr(owner, name, impostor)
            with pytest.raises(AssertionError):
                release_receipt()
    finally:
        stop.set()
        if impostor is not None:
            impostor.join(5)
            assert not impostor.is_alive()
    # A failed check must not refresh the pin to the new object. Restoring the
    # original owners/conditions/started handles makes the same receipt valid.
    _assert_receipt(release_receipt())


def test_release_receipt_propagates_failed_resumption_instead_of_reporting_success(native_readers, monkeypatch):
    release_receipt = _release_method(native_readers.schedule)
    original = native_readers.schedule.wait_resumed
    failure = AssertionError('native resumption proof failed')
    for event in native_readers.finish.values():
        event.set()

    def failed_wait():
        original()
        raise failure

    with monkeypatch.context() as hooks:
        hooks.setattr(native_readers.schedule, 'wait_resumed', failed_wait)
        with pytest.raises(AssertionError) as caught:
            release_receipt()
    assert caught.value is failure
    assert all(event.is_set() for event in native_readers.schedule._resumed.values())
    _assert_receipt(release_receipt())


def _observe_installed_schedule(monkeypatch):
    installed = []
    install = fixture.HistoryReadiness.install

    def observe(schedule, patches):
        installed.append((schedule, schedule.model._capture, schedule.service._prune))
        return install(schedule, patches)

    monkeypatch.setattr(fixture.HistoryReadiness, 'install', observe)
    return installed


def _assert_retired(installed):
    assert len(installed) == 1
    schedule, capture, prune = installed[0]
    assert schedule._release.is_set()
    assert all(event.is_set() for event in schedule._resumed.values())
    assert not schedule._failures
    assert schedule.model._capture is capture
    assert schedule.service._prune == prune and '_prune' not in vars(schedule.service)
    assert all(actual is original for actual, original in
               zip((schedule.model._condition, schedule.service._condition), schedule._conditions))
    assert all(thread is not None and not thread.is_alive() for thread in
               (schedule.model._thread, schedule.service._worker, schedule.service._maintenance_worker))
    from local_ai import decoder
    assert decoder._active_child is None


@pytest.mark.parametrize('controlled,enabled,mode', [
    pytest.param(False, True, 'release', id='native-default-has-no-gate'),
    pytest.param(False, False, 'release', id='disabled-has-no-gate'),
    pytest.param(True, True, 're-arm', id='no-rearming'),
    pytest.param(True, True, 'RELEASE', id='exact-release-mode-only'),
])
def test_readiness_control_rejects_absent_gate_or_unknown_mode(
        tmp_path, monkeypatch, controlled, enabled, mode):
    installed = _observe_installed_schedule(monkeypatch)
    options = {'history_schedule': True} if controlled else {}
    with fixture.application(tmp_path / 'app', monkeypatch, enabled=enabled, **options) as app:
        before = app.snapshot()['history_readiness']
        assert (before is not None) is controlled
        assert len(installed) == int(controlled)
        control = Client(urlsplit(app.control).port)
        try:
            status, _ = control.call('POST', '/', {'action': 'readiness', 'mode': mode})
        except RemoteDisconnected:
            # Existing private controls use assertions for invalid selectors.
            # Either that closed connection or an explicit 4xx is a rejection;
            # a successful snapshot without checking the mode is not.
            status = None
        assert status is None or 400 <= status < 500
        assert app.snapshot()['history_readiness'] == before
        assert app.snapshot()['native'] == []
        if controlled:
            assert not installed[0][0]._release.is_set()
    if controlled:
        _assert_retired(installed)
    assert app.cleanup['remaining_owned_threads'] == []
    assert app.cleanup['native_peer_retired']


def test_release_control_after_real_config_write_does_not_require_old_authority(tmp_path, monkeypatch):
    assert callable(getattr(fixture.HistoryReadiness, 'release_receipt', None))
    installed = _observe_installed_schedule(monkeypatch)
    with fixture.application(tmp_path / 'app', monkeypatch, history_schedule=True) as app:
        schedule = installed[0][0]
        authority = schedule._authority
        workers = (schedule.model._thread, schedule.service._worker, schedule.service._maintenance_worker)
        client = Client(urlsplit(app.origin).port)
        assert client.login('fixture', 'fixture-only-password')[0] == 200
        status, saved = client.call('POST', '/decoders/custom', {
            'revision': 0, 'name': 'readiness_writer', 'decoder_type': 'TXT', 'steps': [{'op': 'ascii'}],
        })
        assert status == 200, saved
        assert app.snapshot()['config']['config_revision'] == 1
        assert schedule._authority == authority, 'never refresh or hide the initial authority'
        assert not schedule.snapshot()['authority_unchanged']
        control = Client(urlsplit(app.control).port)
        status, released = control.call('POST', '/', {'action': 'readiness', 'mode': 'release'})
        assert status == 200
        assert isinstance(released, dict)
        _assert_receipt(released['history_readiness_release'])
        assert schedule._authority == authority
        assert all(actual is original for actual, original in zip(
            (schedule.model._thread, schedule.service._worker, schedule.service._maintenance_worker), workers))
        assert all(event.is_set() for event in schedule._resumed.values())
        assert app.snapshot()['native'] == [], 'a readiness receipt cannot generate a provider request'
    _assert_retired(installed)
    assert app.cleanup['history_callbacks_resumed']
    assert app.cleanup['remaining_owned_threads'] == [] and app.cleanup['native_peer_retired']


@pytest.mark.parametrize('failure_point', ['body', 'ready', 'browser-timeout', 'browser-nonzero'])
def test_application_failure_releases_callbacks_restores_bindings_and_retires_workers(
        tmp_path, monkeypatch, failure_point):
    monkeypatch.delenv('UI_APP_EVIDENCE', raising=False)
    prior_threads = set(threading.enumerate())
    installed = _observe_installed_schedule(monkeypatch)
    primary = (subprocess.TimeoutExpired('owned browser', 100) if failure_point == 'browser-timeout'
               else AssertionError('PRIMARY readiness/browser test failure'))
    if failure_point == 'ready':
        wait_ready = fixture.HistoryReadiness.wait_ready

        def failed_ready(schedule):
            wait_ready(schedule)  # Actual gates reached; fixture has not marked setup successful.
            raise primary

        monkeypatch.setattr(fixture.HistoryReadiness, 'wait_ready', failed_ready)

    def failed_browser(command, **kwargs):
        assert kwargs['timeout'] == 100
        assert len(installed) == 1 and installed[0][0].snapshot()['model_parked']
        if failure_point == 'browser-nonzero':
            return SimpleNamespace(returncode=1, stdout='', stderr=str(primary))
        raise primary

    monkeypatch.setattr(driver.subprocess, 'run', failed_browser)
    with pytest.raises(type(primary)) as caught:
        if failure_point.startswith('browser-'):
            driver.test_application_browser(tmp_path, monkeypatch, 'review-manual-preview-save')
        else:
            with fixture.application(tmp_path / 'app', monkeypatch, history_schedule=True):
                raise primary
    if failure_point == 'browser-nonzero':
        assert str(primary) in str(caught.value)
    else:
        assert caught.value is primary
    _assert_retired(installed)
    assert [thread.name for thread in threading.enumerate()
            if thread not in prior_threads and thread.is_alive()] == []


def test_secondary_cleanup_error_does_not_replace_primary_browser_failure(tmp_path, monkeypatch):
    monkeypatch.delenv('UI_APP_EVIDENCE', raising=False)
    prior_threads = set(threading.enumerate())
    installed = _observe_installed_schedule(monkeypatch)
    primary = subprocess.TimeoutExpired('owned browser', 100)
    secondary = AssertionError('SECONDARY native resumption diagnostic')
    wait_resumed = fixture.HistoryReadiness.wait_resumed

    def failed_browser(*args, **kwargs):
        raise primary

    def failed_cleanup(schedule):
        wait_resumed(schedule)
        raise secondary

    monkeypatch.setattr(driver.subprocess, 'run', failed_browser)
    monkeypatch.setattr(fixture.HistoryReadiness, 'wait_resumed', failed_cleanup)
    with pytest.raises(subprocess.TimeoutExpired) as caught:
        driver.test_application_browser(tmp_path, monkeypatch, 'review-manual-preview-save')
    assert caught.value is primary
    _assert_retired(installed)
    assert [thread.name for thread in threading.enumerate()
            if thread not in prior_threads and thread.is_alive()] == []
