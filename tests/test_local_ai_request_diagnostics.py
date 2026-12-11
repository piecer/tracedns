"""RED contract for passive, body-window request-error evidence only.

The HTTP control injects an auth exception; it is NOT a reproduction or a fix
of the historical GET 503. No SQL experiments, extra native resources, worker
retirement, deadline changes, retries, or altered lifecycle success assertions.
"""
import ast
import importlib
import importlib.util
import inspect
import json
import logging
from contextlib import contextmanager
from pathlib import Path
import re
import threading
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[1]
PRIVATE = 'PRIVATE_SENTINEL'
REQUEST_ID = '0123456789abcdef0123456789abcdef'
TEMPLATE = 'Request failed; request_id=%s'
TARGET_NAME = 'test_rejected_started_fault_recovers_same_user_and_original_error'
TARGET_PATH = ROOT / 'tests/test_ai_settings_round2_lifecycle.py'
REPORT_KEYS = {'stage', 'request_coverage', 'request_tails_retired', 'case', 'outcome',
               'capture_failed', 'sources_unchanged', 'store_capture_failed',
               'request_errors', 'store_diagnostics'}
POOL_KEYS = {'records', 'count', 'truncated', 'capture_failed', 'contended'}
ERROR_KEYS = {'type', 'frames', 'frames_truncated', 'capture_failed',
              'sqlite_errorcode_valid', 'sqlite_errorname_valid'}


def passive_module():
    # Missing implementation is an assertion failure, not a collection error.
    assert importlib.util.find_spec('local_ai_request_diagnostics') is not None, (
        'missing passive request_failure_evidence helper; do not install settings_evidence')
    module = importlib.import_module('local_ai_request_diagnostics')
    assert callable(getattr(module, 'request_failure_evidence', None))
    filename = module.__file__
    assert isinstance(filename, str)
    assert Path(filename).resolve() == ROOT / 'tests/local_ai_request_diagnostics.py'
    return module


def bare_app():
    from local_ai_store_diagnostics import StoreDiagnostics
    from security.store import SecurityStore

    # Construction of the existing recorder, without entering hooks or opening
    # a store. The decorator must only snapshot this already-owned observer.
    store = object.__new__(SecurityStore)
    return SimpleNamespace(store=store, store_diagnostics=StoreDiagnostics(store),
                           store_capture_failed=False, evidence_finalizers=[object()],
                           cleanup_complete=False)


def log_exception(logger, error=None, request_id: object = REQUEST_ID, template=TEMPLATE):
    try:
        raise error if error is not None else RuntimeError(PRIVATE)
    except BaseException:
        logger.error(template, request_id)


def read_report(root):
    paths = list(root.glob('*/request-errors.json'))
    assert len(paths) == 1, 'one invocation must retain its own request-errors.json'
    report = json.loads(paths[0].read_text())
    assert set(report) == REPORT_KEYS
    assert report['stage'] == 'test_body'
    assert report['request_coverage'] == 'body_window_only'
    assert report['request_tails_retired'] is False
    for name in ('request_errors', 'store_diagnostics'):
        assert set(report[name]) == POOL_KEYS
        assert type(report[name]['count']) is int and 0 <= report[name]['count'] <= 1000000000
        assert len(report[name]['records']) <= 16
        for flag in ('truncated', 'capture_failed', 'contended'):
            assert type(report[name][flag]) is bool
    wire = json.dumps(report, allow_nan=False)
    assert PRIVATE not in wire and len(wire) <= 131072
    return paths[0], report


def assert_request_row(row):
    required = ERROR_KEYS | {'request_id', 'request_id_valid'}
    assert required <= set(row) <= required | {'sqlite_errorcode', 'sqlite_errorname'}
    assert row['request_id_valid'] is True
    assert re.fullmatch('[0-9a-f]{32}', row['request_id'])
    assert row['type'] is None or (type(row['type']) is str and len(row['type']) <= 96)
    assert len(row['frames']) <= 16
    for frame in row['frames']:
        assert set(frame) == {'file', 'function', 'line'}
        for name in ('file', 'function'):
            assert frame[name] is None or (type(frame[name]) is str and len(frame[name]) <= 96)
        assert frame['file'] is None or ('/' not in frame['file'] and '\\' not in frame['file'])
        assert frame['line'] is None or (type(frame['line']) is int and 0 < frame['line'] <= 1000000)
    assert PRIVATE not in json.dumps(row)


def test_passive_decorator_preserves_signature_arguments_return_and_exclusive_evidence(tmp_path, monkeypatch):
    diagnostics = passive_module()
    from local_ai_privacy_diagnostics import settings_source_manifest
    from local_ai import privacy
    from security import derived_redaction as native
    from security.http import LOGGER

    monkeypatch.delenv('UI_APP_EVIDENCE', raising=False)
    app, token, calls = bare_app(), object(), []
    before = dict(vars(app))
    store_bindings = dict(vars(app.store))
    finalizers = list(app.evidence_finalizers)
    logger_error, handlers = LOGGER.error, list(LOGGER.handlers)
    native_bindings = (privacy._check, native.Reject.__init__, native.Builder.slice)

    def body(app, monkeypatch, tmp_path, boundary, after):
        calls.append((app, monkeypatch, tmp_path, boundary, after))
        assert LOGGER.error == logger_error, 'never replace the logger method'
        added = [handler for handler in LOGGER.handlers if handler not in handlers]
        assert len(added) == 1 and isinstance(added[0], logging.Handler)
        assert (privacy._check, native.Reject.__init__, native.Builder.slice) == native_bindings
        assert vars(app) == before and app.evidence_finalizers == finalizers
        assert vars(app.store) == store_bindings, 'do not reinstall or borrow the fixture store hooks'
        return token

    observed = diagnostics.request_failure_evidence(body)
    assert observed.__wrapped__ is body
    assert inspect.signature(observed) == inspect.signature(body)
    assert observed(app, monkeypatch, tmp_path, 'finish', False) is token
    first, report = read_report(tmp_path / 'evidence')
    first_bytes = first.read_bytes()
    assert report['outcome'] == 'returned' and report['case'] == {'boundary': 'finish', 'after': False}
    assert report['capture_failed'] is report['store_capture_failed'] is False
    assert report['sources_unchanged'] is True
    assert report['request_errors'] == app.store_diagnostics.snapshot()
    assert report['store_diagnostics'] == app.store_diagnostics.snapshot()
    assert json.loads((first.parent / 'sources.json').read_text()) == settings_source_manifest()
    assert observed(after=True, boundary='task', tmp_path=tmp_path, monkeypatch=monkeypatch, app=app) is token
    reports = list((tmp_path / 'evidence').glob('*/request-errors.json'))
    assert len(reports) == 2 and len({path.parent for path in reports}) == 2
    assert first.read_bytes() == first_bytes, 'a repeated direct control must not overwrite prior evidence'
    assert {json.loads(path.read_text())['case']['boundary'] for path in reports} == {'finish', 'task'}
    assert calls == [(app, monkeypatch, tmp_path, 'finish', False),
                     (app, monkeypatch, tmp_path, 'task', True)]
    assert all(args[0] is app and args[1] is monkeypatch and args[2] is tmp_path for args in calls)
    assert LOGGER.error == logger_error and LOGGER.handlers == handlers and vars(app) == before


def test_exact_request_template_active_exception_and_valid_id_are_required(tmp_path, monkeypatch):
    diagnostics = passive_module()
    from security.http import LOGGER

    monkeypatch.delenv('UI_APP_EVIDENCE', raising=False)
    app = bare_app()

    @diagnostics.request_failure_evidence
    def body(app, monkeypatch, tmp_path, boundary, after):
        # These calls must not become evidence, including an audit error which
        # the older request_id_from_log helper accepts for a different purpose.
        LOGGER.error(TEMPLATE, REQUEST_ID)  # no active exception
        log_exception(LOGGER, template='Audit write failed; request_id=%s')
        log_exception(LOGGER, template='Other request; request_id=%s')
        for invalid in (PRIVATE, 'a' * 31, 'A' * 32, 'a' * 32 + '\n', PRIVATE * 1000, None, {'secret': PRIVATE}):
            log_exception(LOGGER, request_id=invalid)
        stale = RuntimeError(PRIVATE)
        LOGGER.error(TEMPLATE, REQUEST_ID, exc_info=(RuntimeError, stale, None))
        log_exception(LOGGER)

    body(app, monkeypatch, tmp_path, 'finish', False)
    _, report = read_report(tmp_path / 'evidence')
    pool = report['request_errors']
    assert pool['count'] == 1 and not pool['truncated'] and not pool['capture_failed']
    row, = pool['records']
    assert_request_row(row)
    assert row['request_id'] == REQUEST_ID and row['type'] == 'RuntimeError'
    assert any(frame['function'] == 'log_exception' for frame in row['frames'])


def test_error_cap_and_long_unexpected_metadata_cannot_leak(tmp_path, monkeypatch):
    diagnostics = passive_module()
    from security.http import LOGGER

    monkeypatch.delenv('UI_APP_EVIDENCE', raising=False)
    app = bare_app()
    # Python-only metadata control: no SQL, native fault, or subprocess.
    namespace = {'error': type(PRIVATE * 100, (RuntimeError,), {})(PRIVATE)}
    function = PRIVATE * 100
    exec(compile('def ' + function + '():\n    raise error\n',
                 '/ignored/' + PRIVATE * 100 + '.py', 'exec'), namespace)

    @diagnostics.request_failure_evidence
    def body(app, monkeypatch, tmp_path, boundary, after):
        try:
            namespace[function]()
        except RuntimeError:
            LOGGER.error(TEMPLATE, REQUEST_ID)
        for index in range(19):
            log_exception(LOGGER, request_id=f'{index:032x}')

    body(app, monkeypatch, tmp_path, 'finish', False)
    _, report = read_report(tmp_path / 'evidence')
    pool = report['request_errors']
    assert pool['count'] == 20 and len(pool['records']) == 16 and pool['truncated'] is True
    assert pool['records'][0]['request_id'] == REQUEST_ID
    assert [row['request_id'] for row in pool['records'][1:]] == [f'{index:032x}' for index in range(15)]
    for row in pool['records']:
        assert_request_row(row)


def test_owned_handler_is_nonblocking_and_removal_retains_foreign_handlers(tmp_path, monkeypatch):
    diagnostics = passive_module()
    from security.http import LOGGER

    monkeypatch.delenv('UI_APP_EVIDENCE', raising=False)
    app, foreign_records = bare_app(), []

    class Foreign(logging.Handler):
        def emit(self, record):
            foreign_records.append((record.msg, record.args))

    foreign, later = Foreign(), Foreign()
    original = list(LOGGER.handlers)
    logger_state = (LOGGER.error, LOGGER.level, LOGGER.disabled, LOGGER.propagate, list(LOGGER.filters))
    LOGGER.addHandler(foreign)
    entered, done, errors = threading.Event(), threading.Event(), []
    owned_handlers = []

    @diagnostics.request_failure_evidence
    def body(app, monkeypatch, tmp_path, boundary, after):
        owned, = [handler for handler in LOGGER.handlers if handler not in original + [foreign]]
        owned_handlers.append(owned)
        LOGGER.addHandler(later)  # Must survive: it is not this observer's handler.

        def emit():
            entered.set()
            try:
                log_exception(LOGGER)
            except BaseException as error:
                errors.append(error)
            finally:
                done.set()

        # A same-thread RLock probe would falsely pass. Hold the actual Handler
        # lock while a distinct Python logging thread tries the error path.
        owned.acquire()
        worker = threading.Thread(target=emit)
        try:
            worker.start()
            assert entered.wait(2)
            completed_while_held = done.wait(2)
        finally:
            owned.release()
            if worker.ident is not None:
                worker.join(2)
        assert not worker.is_alive() and not errors
        assert completed_while_held, 'diagnostics must not block logging on their own Handler lock'

    try:
        body(app, monkeypatch, tmp_path, 'finish', False)
        assert LOGGER.handlers == original + [foreign, later]
        assert all(handler not in LOGGER.handlers for handler in owned_handlers)
        assert (LOGGER.error, LOGGER.level, LOGGER.disabled, LOGGER.propagate, list(LOGGER.filters)) == logger_state
        _, report = read_report(tmp_path / 'evidence')
        assert report['request_errors']['contended'] is True
        assert report['request_errors']['truncated'] is True
        assert report['request_errors']['records'] == []
        frozen = json.dumps(report, sort_keys=True)
        log_exception(LOGGER)  # Outside the observed body; no tail-retirement claim.
        assert json.dumps(read_report(tmp_path / 'evidence')[1], sort_keys=True) == frozen
        assert foreign_records == [(TEMPLATE, (REQUEST_ID,))] * 4
    finally:
        LOGGER.removeHandler(foreign)
        LOGGER.removeHandler(later)
        for handler in owned_handlers:
            LOGGER.removeHandler(handler)


@pytest.mark.parametrize('fault', ['capture', 'store', 'sources', 'serialize', 'write', 'install'])
@pytest.mark.parametrize('raises', [False, True])
def test_diagnostic_faults_are_marked_without_replacing_primary(tmp_path, monkeypatch, caplog, fault, raises):
    diagnostics = passive_module()
    from security.http import LOGGER

    monkeypatch.delenv('UI_APP_EVIDENCE', raising=False)
    app, token, calls = bare_app(), object(), []
    primary = AssertionError(PRIVATE)
    handlers = list(LOGGER.handlers)

    def broken(*args, **kwargs):
        raise MemoryError(PRIVATE)

    if fault == 'capture':
        monkeypatch.setattr(diagnostics, 'error_record', broken)
    elif fault == 'store':
        monkeypatch.setattr(app.store_diagnostics, 'snapshot', broken)
    elif fault == 'sources':
        monkeypatch.setattr(diagnostics, 'settings_source_manifest', broken)
    elif fault == 'serialize':
        monkeypatch.setattr(diagnostics, 'json', SimpleNamespace(dump=broken, dumps=broken))
    elif fault == 'write':
        original_open = Path.open

        def opened(path, mode='r', *args, **kwargs):
            if path.name == 'request-errors.json' and any(flag in mode for flag in ('x', 'w', 'a')):
                return broken()
            return original_open(path, mode, *args, **kwargs)

        monkeypatch.setattr(Path, 'open', opened)
    else:
        original_add = LOGGER.addHandler

        def added(handler):
            original_add(handler)
            return broken()  # Partial installation still owns rollback.

        monkeypatch.setattr(LOGGER, 'addHandler', added)

    @diagnostics.request_failure_evidence
    def body(app, monkeypatch, tmp_path, boundary, after):
        calls.append(True)
        log_exception(LOGGER)
        if raises:
            raise primary
        return token

    if raises:
        with pytest.raises(AssertionError) as caught:
            body(app, monkeypatch, tmp_path, 'finish', False)
        assert caught.value is primary
    else:
        assert body(app, monkeypatch, tmp_path, 'finish', False) is token
    assert calls == [True] and LOGGER.handlers == handlers
    if fault in ('serialize', 'write'):
        # If the report itself cannot be written, use a fixed, non-secret
        # fallback marker. Never stringify the secondary error or fake success.
        assert any(record.getMessage() == 'request_failure_evidence_incomplete' for record in caplog.records)
    else:
        _, report = read_report(tmp_path / 'evidence')
        assert report['capture_failed'] is True
        assert report['outcome'] == ('assertion_failed' if raises else 'returned')
        if fault == 'capture':
            assert report['request_errors']['capture_failed'] is True
        if fault == 'store':
            assert report['store_diagnostics']['capture_failed'] is True
            assert report['store_capture_failed'] is True
        if fault == 'sources':
            assert report['sources_unchanged'] is False
    assert all(PRIVATE not in record.getMessage() for record in caplog.records)


def test_unknown_case_metadata_is_rejected_without_changing_call(tmp_path, monkeypatch):
    diagnostics = passive_module()
    monkeypatch.delenv('UI_APP_EVIDENCE', raising=False)
    app, boundary, after, token = bare_app(), PRIVATE * 1000, {'secret': PRIVATE}, object()
    expected = (boundary, after)

    @diagnostics.request_failure_evidence
    def body(app, monkeypatch, tmp_path, boundary, after):
        assert boundary is expected[0] and after is expected[1]
        return token

    assert body(app, monkeypatch, tmp_path, boundary, after) is token
    _, report = read_report(tmp_path / 'evidence')
    assert report['case'] == {'boundary': None, 'after': None}
    assert report['capture_failed'] is True and report['outcome'] == 'returned'


def test_actual_http_auth_fallback_retains_store_metadata_and_exact_primary(tmp_path, monkeypatch):
    diagnostics = passive_module()
    from security.http import LOGGER
    from security.store import SecurityStore
    import test_ai_settings_api as fixture

    # Patch the CLASS before the fixture captures its bound method. Replacing
    # app.store.authenticate later would bypass the existing instance observer;
    # replacing the class later would not affect that captured bound method.
    native_authenticate = SecurityStore.authenticate
    request_error, primary = RuntimeError(PRIVATE), AssertionError(PRIVATE)
    armed, calls, response_ids = threading.Event(), [], []

    def authenticate(store, *args, **kwargs):
        if armed.is_set():
            calls.append(kwargs.get('touch'))
            raise request_error
        return native_authenticate(store, *args, **kwargs)

    monkeypatch.setattr(SecurityStore, 'authenticate', authenticate)
    evidence_root = tmp_path / 'explicit-evidence'
    monkeypatch.setenv('UI_APP_EVIDENCE', str(evidence_root))
    logger_error, handlers = LOGGER.error, list(LOGGER.handlers)

    @diagnostics.request_failure_evidence
    def body(app, monkeypatch, tmp_path, boundary, after):
        assert app.store.authenticate.__wrapped__.__func__ is authenticate
        armed.set()
        try:
            status, payload = app.client.call('GET', '/ai/jobs/' + REQUEST_ID,
                                             extra_headers={'X-Observer-Control': PRIVATE})
            assert status == 503 and payload['error'] == 'Service unavailable'
            assert set(payload) == {'error', 'request_id'}
            assert re.fullmatch('[0-9a-f]{32}', payload['request_id'])
            response_ids.append(payload['request_id'])
        finally:
            armed.clear()
        raise primary

    with contextmanager(inspect.unwrap(fixture.app))(tmp_path / 'app', monkeypatch) as app:
        before_bindings = dict(vars(app.store))
        finalizers = list(app.evidence_finalizers)
        with pytest.raises(AssertionError) as caught:
            body(app, monkeypatch, tmp_path, 'finish', False)
        assert caught.value is primary and calls == [False]
        assert LOGGER.error == logger_error and LOGGER.handlers == handlers
        assert vars(app.store) == before_bindings and app.evidence_finalizers == finalizers
        path, report = read_report(evidence_root)
        assert not (tmp_path / 'evidence').exists()
        assert app.cleanup_complete is False, 'this report is before fixture cleanup'
        assert report['outcome'] == 'assertion_failed' and report['capture_failed'] is False
        assert report['request_errors']['count'] == 1
        row, = report['request_errors']['records']
        assert_request_row(row)
        assert row['request_id'] == response_ids[0] and row['type'] == 'RuntimeError'
        assert any(frame['file'] == 'http.py' and frame['function'] == 'dispatch' for frame in row['frames'])
        assert any(frame['function'] == 'authenticate' for frame in row['frames'])
        assert report['store_diagnostics'] == app.store_diagnostics.snapshot()
        stored, = report['store_diagnostics']['records']
        assert report['store_diagnostics']['count'] == 1
        assert stored['operation'] == 'authenticate' and stored['type'] == 'RuntimeError'
        assert stored['sqlite_errorcode_valid'] is stored['sqlite_errorname_valid'] is False
        assert not app.native_requests
        frozen = path.read_bytes()
    assert path.read_bytes() == frozen, 'body evidence must not silently become a retirement receipt'


# Freeze the original body, not a weakened rewrite of the failing case. The only
# GREEN target edit permitted by this contract is the import and one decorator.
ORIGINAL_TARGET = '''def test_rejected_started_fault_recovers_same_user_and_original_error(app, monkeypatch, tmp_path, boundary, after):
    with rejected_preparation(app, monkeypatch, boundary, after=after) as case:
        owner, job = case.owner, case.job
        if boundary != 'drain' or not after:
            assert owner._retirements == {job: True}
            assert owner._users == {job.actor['id']: job}
            assert not owner.runtime()['applied']
        if boundary in ('task', 'lease'):
            assert job.task is case.task
        code, saved = app.client.call('POST', '/ai/settings', {'revision': 2, 'settings': {'enabled': True}})
        assert code == 200 and saved['runtime'] == {'applied': True, 'state': 'ready'}
        assert phases(app, [job]) == [['started', 'failed']]
        assert job.audit_status == 'success' and job.error == 'source_revoked'
        assert job.task is None and case.task._lease is None and case.lease._disposed
        assert not owner._retirements and not owner._users
        assert len(case.calls) == (1 if boundary == 'drain' or (boundary == 'finish' and after) else 2)
        assert not app.native_requests
        # Both the original user and a distinct user can use their own slot.
        for client in (case.client, app.client):
            code, admitted = client.call('POST', '/ai/jobs', REQUEST)
            assert code == 202
            assert wait_job(client, '/ai/jobs/' + admitted['job_id'])['status'] == 'completed'
            wait_for(lambda: owner._active is None)
        assert phases(app, [job]) == [['started', 'failed']]
        case.release_maintenance()
        assert not owner._users and owner.close()['complete']
        record(tmp_path, 'rejected-recovery', {'boundary': boundary, 'after': after,
            'fault_calls': len(case.calls), 'observations': case.observations,
            'original_error': case.response[1]['code'], 'user_id': job.actor['id'],
            'terminal_phases': phases(app, [job]), 'same_and_other_user_completed': True})'''


def test_original_lifecycle_body_and_parameter_rows_remain_unchanged():
    source = TARGET_PATH.read_text()
    node, = [node for node in ast.parse(source).body if isinstance(node, ast.FunctionDef) and node.name == TARGET_NAME]
    assert ast.get_source_segment(source, node) == ORIGINAL_TARGET
    decorators = [node for node in node.decorator_list
                  if not (isinstance(node, ast.Name) and node.id == 'request_failure_evidence')]
    expected = ast.parse("@pytest.mark.parametrize('boundary', ['task', 'lease', 'finish', 'drain'])\n"
                         "@pytest.mark.parametrize('after', [False, True])\n"
                         "def original(): pass\n").body[0]
    assert isinstance(expected, ast.FunctionDef)
    assert [ast.dump(node) for node in decorators] == [ast.dump(node) for node in expected.decorator_list]


def test_original_lifecycle_target_is_wired_only_to_passive_decorator():
    import test_ai_settings_round2_lifecycle as lifecycle

    target = getattr(lifecycle, TARGET_NAME)
    assert hasattr(target, '__wrapped__'), 'original lifecycle case lacks passive request-error evidence'
    assert Path(target.__code__.co_filename).resolve() == ROOT / 'tests/local_ai_request_diagnostics.py'
    assert inspect.signature(target) == inspect.signature(inspect.unwrap(target))
    assert list(inspect.signature(target).parameters) == ['app', 'monkeypatch', 'tmp_path', 'boundary', 'after']
