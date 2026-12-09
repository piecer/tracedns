"""Closed settings-app evidence: observe responses, never alter decisions."""
import json
from types import SimpleNamespace

import pytest

from test_ai_settings_api import app as app


JOB_ID = '0123456789abcdef0123456789abcdef'
PRIVATE = 'PRIVATE_SENTINEL'
FIELDS = {'requestKind', 'httpStatus', 'status', 'audit_status', 'errorCode',
          'resultPresent', 'capture_missing'}


def envelope(status='queued', audit='pending', error=None, result=None):
    return {'job_id': JOB_ID, 'status': status, 'audit_status': audit,
            'error': error, 'result': result, 'request_id': PRIVATE}


def exercise_wires(tmp_path, monkeypatch, exchanges):
    # Import both binding owners before replacing either alias. Otherwise the
    # lazy ai_settings import would adopt this test double as its native _write.
    from http_api import ai_settings, local_ai
    from local_ai_privacy_diagnostics import settings_evidence
    assert callable(ai_settings._write)
    token, calls = object(), []
    class Handler:
        path = ''
        command = ''
        def send_response(self, code, message=None):
            return token
    def write(handler, wire, status):
        calls.append(True)
        handler.send_response(status)
        return token
    monkeypatch.setattr(local_ai, '_write', write)
    monkeypatch.delenv('UI_APP_EVIDENCE', raising=False)
    fake = SimpleNamespace(handler=Handler, core=SimpleNamespace(service=object()), config={})
    @settings_evidence
    def invoke(app, tmp_path, scenario):
        for method, path, status, body in exchanges:
            handler = Handler()
            handler.path, handler.command = path, method
            wire = body if type(body) is bytes else json.dumps(body).encode()
            assert local_ai._write(handler, wire, status) is token
        return token
    original_response = Handler.send_response
    assert invoke(fake, tmp_path, 'return') is token
    assert calls == [True] * len(exchanges)
    assert local_ai._write is write and Handler.send_response is original_response
    document = json.loads(next((tmp_path / 'evidence').glob('*/server.json')).read_text())
    assert PRIVATE not in json.dumps(document) and JOB_ID not in json.dumps(document)
    return document


@pytest.mark.parametrize('alias', ['', '/api/v1'])
def test_job_routes_keep_closed_metadata_and_original_write(tmp_path, monkeypatch, alias):
    paths = [alias + '/ai/jobs', alias + '/ai/jobs/' + JOB_ID,
             alias + '/ai/jobs/' + JOB_ID + '/cancel']
    report = exercise_wires(tmp_path, monkeypatch, [
        ('POST', paths[0], 202, envelope()),
        ('GET', paths[1], 200, envelope('completed', 'success', result={'text': PRIVATE})),
        ('POST', paths[2], 200, envelope('failed', 'success', 'audit_unavailable')),
    ])
    pools = report['job_http']
    for pool, kind, status, audit, error, present in (
            ('routine', 'create', 'queued', 'pending', None, False),
            ('terminal', 'poll', 'completed', 'success', None, True),
            ('failure', 'cancel', 'failed', 'success', 'audit_unavailable', False)):
        snapshot = pools[pool]
        assert snapshot['count'] == 1 and len(snapshot['records']) == 1
        assert snapshot['capture_failed'] is False
        row = snapshot['records'][0]
        assert set(row) == FIELDS
        assert row == dict(requestKind=kind, httpStatus=202 if kind == 'create' else 200,
                           status=status, audit_status=audit, errorCode=error,
                           resultPresent=present, capture_missing=False)


def test_queued_polls_cannot_evict_terminal_or_failure_evidence(tmp_path, monkeypatch):
    path = '/ai/jobs/' + JOB_ID
    report = exercise_wires(tmp_path, monkeypatch,
        [('GET', path, 200, envelope())] * 40 +
        [('GET', path, 200, envelope('completed', 'success', result={}))] * 40 +
        [('GET', path, 503, {'error': PRIVATE, 'code': 'audit_unavailable'})] * 40)
    for name in ('routine', 'terminal', 'failure'):
        snapshot = report['job_http'][name]
        assert snapshot['count'] == 40 and len(snapshot['records']) == 16
        assert snapshot['truncated'] is True
    row = report['job_http']['failure']['records'][0]
    assert row['httpStatus'] == 503 and row['errorCode'] == 'audit_unavailable'
    assert row['capture_missing'] is False and row['resultPresent'] is None


@pytest.mark.parametrize('size,missing', [(16385, False), (32768, False), (32769, True)])
def test_job_wire_cap_is_native_32k_not_settings_16k(tmp_path, monkeypatch, size, missing):
    wire = json.dumps(envelope('failed', 'success', 'audit_unavailable')).encode()
    wire += b' ' * (size - len(wire))
    report = exercise_wires(tmp_path, monkeypatch, [('GET', '/ai/jobs/' + JOB_ID, 200, wire)])
    pools = report['job_http']
    rows = [row for pool in pools.values() for row in pool['records']]
    assert len(rows) == 1 and rows[0]['capture_missing'] is missing
    assert rows[0]['errorCode'] == (None if missing else 'audit_unavailable')
    assert rows[0]['httpStatus'] == 200


def test_invalid_job_routes_and_nonjob_requests_are_not_retained(tmp_path, monkeypatch):
    report = exercise_wires(tmp_path, monkeypatch, [
        ('GET', '/ai/jobs/' + PRIVATE, 404, envelope()),
        ('GET', '/ai/jobs/' + 'A' * 32, 404, envelope()),
        ('GET', '/ai/jobs/' + JOB_ID + '?private=' + PRIVATE, 400, envelope()),
        ('POST', '/ai/status', 404, envelope()),
        ('GET', '/ai/jobs', 404, envelope()),
        ('DELETE', '/ai/jobs/' + JOB_ID, 404, envelope()),
    ])
    assert all(pool['count'] == 0 for pool in report['job_http'].values())


@pytest.mark.parametrize('body', [b'PRIVATE_SENTINEL', b'[]',
    {'status': PRIVATE, 'audit_status': PRIVATE, 'error': PRIVATE, 'result': PRIVATE}])
def test_unknown_or_malformed_job_metadata_is_explicitly_missing(tmp_path, monkeypatch, body):
    report = exercise_wires(tmp_path, monkeypatch, [('GET', '/ai/jobs/' + JOB_ID, 200, body)])
    rows = [row for pool in report['job_http'].values() for row in pool['records']]
    assert len(rows) == 1
    assert rows[0] == dict(requestKind='poll', httpStatus=200, status=None, audit_status=None,
                           errorCode=None, resultPresent=None, capture_missing=True)


@pytest.mark.parametrize('alias', ['', '/api/v1'])
def test_real_security_fallback_keeps_job_headers_without_inventing_payload(app, tmp_path, monkeypatch, alias):
    from local_ai_privacy_diagnostics import settings_evidence
    primary = RuntimeError(PRIVATE)
    calls = []
    def fail(*args, **kwargs):
        calls.append(True)
        raise primary
    monkeypatch.setattr(app.store, 'authenticate', fail)
    monkeypatch.delenv('UI_APP_EVIDENCE', raising=False)
    @settings_evidence
    def invoke(app, tmp_path, scenario):
        status, payload = app.client.call('GET', alias + '/ai/jobs/' + JOB_ID)
        assert status == 503 and payload['error'] == 'Service unavailable'
        raise primary
    with pytest.raises(RuntimeError) as caught:
        invoke(app, tmp_path, 'fail')
    assert caught.value is primary and calls == [True]
    report = json.loads(next((tmp_path / 'evidence').glob('*/server.json')).read_text())
    assert report['job_http']['failure']['records'] == [
        dict(requestKind='poll', httpStatus=503, status=None, audit_status=None,
             errorCode=None, resultPresent=None, capture_missing=True)]
    assert PRIVATE not in json.dumps(report) and JOB_ID not in json.dumps(report)


@pytest.mark.parametrize('body_raises,cleanup_raises', [(False, False), (True, False),
                                                       (False, True), (True, True)])
def test_fixture_store_evidence_outlives_workers_and_preserves_primary(
        tmp_path, monkeypatch, body_raises, cleanup_raises):
    from contextlib import contextmanager
    import http_server
    import test_ai_settings_api as fixture
    from security.store import SecurityStore
    from local_ai_store_diagnostics import _OPERATIONS
    from local_ai_privacy_diagnostics import settings_evidence
    primary, secondary, store_error = (RuntimeError(PRIVATE) for _ in range(3))
    created, calls, stops, installed = [], [], [], []
    original_make, original_factory = http_server.make_handler, fixture.app_factory
    def fail_authorization(*args, **kwargs):
        calls.append(True)
        raise store_error
    monkeypatch.setattr(SecurityStore, 'authorize_session', fail_authorization)
    def make(*args, **kwargs):
        store = kwargs['security_store']
        created.append(store)
        installed.append(all(name in vars(store) for name in _OPERATIONS))
        return original_make(*args, **kwargs)
    def factory(*args, **kwargs):
        core = original_factory(*args, **kwargs)
        stop = core.delivery.stop
        def stopped():
            stop()
            stops.append(True)
            # This tail must still use the instance observer, after AI workers stop.
            owner = core.service.local_ai
            assert all(worker is None or not worker.is_alive()
                       for worker in (owner._worker, owner._maintenance_worker))
            assert all(name in vars(created[0]) for name in _OPERATIONS)
            with pytest.raises(RuntimeError) as caught:
                created[0].authorize_session(None, None)
            assert caught.value is store_error
            if cleanup_raises:
                raise secondary
        monkeypatch.setattr(core.delivery, 'stop', stopped)
        return core
    monkeypatch.setattr(http_server, 'make_handler', make)
    monkeypatch.setattr(fixture, 'app_factory', factory)
    monkeypatch.delenv('UI_APP_EVIDENCE', raising=False)
    @settings_evidence
    def invoke(app, tmp_path, scenario):
        assert installed == [True], 'install before make_handler'
        assert app.store_diagnostics is not None
        assert app.client.call('POST', '/ai/settings', {'revision': 0, 'settings': app.native})[0] == 200
        assert app.handler.local_ai._worker.is_alive()
        with pytest.raises(RuntimeError) as caught:
            app.store.authorize_session(None, None)
        assert caught.value is store_error
        if body_raises:
            raise primary
    def exercise():
        with contextmanager(fixture.app.__wrapped__)(tmp_path / 'app', monkeypatch) as owner:
            invoke(owner, tmp_path, 'fail' if body_raises else 'return')
    if body_raises or cleanup_raises:
        with pytest.raises(RuntimeError) as caught:
            exercise()
        assert caught.value is (primary if body_raises else secondary)
    else:
        exercise()
    assert calls == [True, True] and stops == [True]
    assert not any(name in vars(created[0]) for name in _OPERATIONS)
    output = next((tmp_path / 'evidence').iterdir())
    immediate = json.loads((output / 'server.json').read_text())
    final = json.loads((output / 'store-final.json').read_text())
    assert immediate['store_diagnostics']['count'] == 1
    assert final['store_diagnostics']['count'] == 2
    assert final['stage'] == 'after_workers'
    assert final['cleanup_complete'] is (not cleanup_raises)
    assert final['sources_unchanged'] is True
    assert all(row['operation'] == 'authorize_session' for row in final['store_diagnostics']['records'])
    assert PRIVATE not in json.dumps([immediate, final])


@pytest.mark.parametrize('stage', ['bootstrap', 'make_handler', 'thread_start'])
def test_fixture_setup_failure_stops_core_and_restores_store(tmp_path, monkeypatch, stage):
    from contextlib import contextmanager
    import http_server
    import test_ai_settings_api as fixture
    from security.store import SecurityStore
    from local_ai_store_diagnostics import _OPERATIONS
    primary = RuntimeError(PRIVATE)
    created, stopped = [], []
    original_factory, bootstrap = fixture.app_factory, SecurityStore.bootstrap
    def factory(*args, **kwargs):
        core = original_factory(*args, **kwargs)
        stop = core.delivery.stop
        def shutdown():
            stop()
            stopped.append(True)
        monkeypatch.setattr(core.delivery, 'stop', shutdown)
        return core
    def boot(store, *args, **kwargs):
        created.append(store)
        if stage == 'bootstrap':
            raise primary
        return bootstrap(store, *args, **kwargs)
    def fail(*args, **kwargs):
        assert all(name in vars(created[0]) for name in _OPERATIONS)
        raise primary
    monkeypatch.setattr(fixture, 'app_factory', factory)
    monkeypatch.setattr(SecurityStore, 'bootstrap', boot)
    if stage == 'make_handler':
        monkeypatch.setattr(http_server, 'make_handler', fail)
    elif stage == 'thread_start':
        def unsafe_shutdown(server):
            pytest.fail('shutdown must not wait on an unstarted serve_forever')
        monkeypatch.setattr(http_server.ThreadingHTTPServer, 'shutdown', unsafe_shutdown)
        original_start = fixture.threading.Thread.start
        def start(thread):
            target = getattr(thread, '_target', None)
            if isinstance(getattr(target, '__self__', None), http_server.ThreadingHTTPServer):
                return fail()
            return original_start(thread)
        monkeypatch.setattr(fixture.threading.Thread, 'start', start)
    with pytest.raises(RuntimeError) as caught:
        with contextmanager(fixture.app.__wrapped__)(tmp_path / 'app', monkeypatch):
            pytest.fail('must not yield after setup failure')
    assert caught.value is primary and stopped == [True]
    assert len(created) == 1 and not any(name in vars(created[0]) for name in _OPERATIONS)


def test_fixture_skips_failed_store_observer_but_still_yields_once(tmp_path, monkeypatch):
    from contextlib import contextmanager
    import test_ai_settings_api as fixture
    from local_ai_store_diagnostics import StoreDiagnostics, _OPERATIONS
    entered, yielded = [], []
    def failed(observer):
        entered.append(True)
        raise MemoryError(PRIVATE)
    monkeypatch.setattr(StoreDiagnostics, '__enter__', failed)
    with contextmanager(fixture.app.__wrapped__)(tmp_path / 'app', monkeypatch) as owner:
        yielded.append(True)
        assert owner.store_capture_failed is True
        assert not any(name in vars(owner.store) for name in _OPERATIONS)
        assert owner.client.call('GET', '/ai/settings')[0] == 200
    assert entered == [True] and yielded == [True]


def test_settings_sources_bind_actual_fixture_helpers_scripts_and_survive_failure(tmp_path, monkeypatch):
    import hashlib
    from pathlib import Path
    import local_ai_privacy_diagnostics as diagnostics
    assert hasattr(diagnostics, 'settings_source_manifest')
    root = Path(diagnostics.__file__).resolve().parents[1]
    manifest = diagnostics.settings_source_manifest()
    required = ('tests/test_ai_settings_api.py', 'tests/test_ai_settings_application_browser.py',
                'tests/test_ai_settings_catalog_readiness.py',
                'tests/ai_settings_catalog_readiness_browser.cjs',
                'tests/ai_settings_application_browser.js', 'tests/test_http_auth_integration.py',
                'tests/test_local_ai_application.py', 'tests/test_local_ai_provider.py',
                'tests/test_local_ai_openai_provider.py', 'tests/test_stage3_core_runtime.py',
                'tests/local_ai_store_diagnostics.py', 'tests/local_ai_error_diagnostics.py',
                'tests/local_ai_privacy_diagnostics.py', 'http_api/local_ai.py',
                'http_api/ai_settings.py', 'security/http.py', 'security/store.py',
                'config_manager.py', 'ai_settings.js', 'local_ai_frontend.js')
    for name in required:
        assert name in manifest
        assert manifest[name]['sha256'] == hashlib.sha256((root / name).read_bytes()).hexdigest()
    primary = RuntimeError(PRIVATE)
    fake = SimpleNamespace(core=SimpleNamespace(service=object()), config={})
    monkeypatch.delenv('UI_APP_EVIDENCE', raising=False)
    @diagnostics.settings_evidence
    def invoke(app, tmp_path, scenario):
        raise primary
    with pytest.raises(RuntimeError) as caught:
        invoke(fake, tmp_path, 'fail')
    assert caught.value is primary
    output = next((tmp_path / 'evidence').iterdir())
    assert json.loads((output / 'sources.json').read_text()) == manifest
    assert json.loads((output / 'server.json').read_text())['sources_unchanged'] is True


def test_store_snapshot_fault_keeps_other_failure_evidence(tmp_path, monkeypatch):
    import local_ai_privacy_diagnostics as diagnostics
    primary = RuntimeError(PRIVATE)
    calls = []
    def broken_snapshot():
        raise MemoryError(PRIVATE)
    fake = SimpleNamespace(core=SimpleNamespace(service=object()), config={},
                           store_diagnostics=SimpleNamespace(snapshot=broken_snapshot),
                           store_capture_failed=False)
    monkeypatch.delenv('UI_APP_EVIDENCE', raising=False)
    @diagnostics.settings_evidence
    def invoke(app, tmp_path, scenario):
        calls.append(True)
        raise primary
    with pytest.raises(RuntimeError) as caught:
        invoke(fake, tmp_path, 'fail')
    assert caught.value is primary and calls == [True]
    reports = list((tmp_path / 'evidence').glob('*/server.json'))
    assert len(reports) == 1, 'one failed observer must not erase every other diagnostic'
    report = json.loads(reports[0].read_text())
    assert report['outcome'] == 'raised' and report['store_diagnostics']['capture_failed'] is True
    assert report['job_http']['failure']['count'] == 0
    assert PRIVATE not in json.dumps(report)


def test_browser_cleanup_fault_does_not_mask_timeout_or_skip_join(app, tmp_path, monkeypatch):
    import subprocess
    import test_ai_settings_application_browser as browser
    primary = subprocess.TimeoutExpired(PRIVATE, 100)
    secondary = RuntimeError(PRIVATE)
    servers, joined, closed = [], [], []
    native_server, native_join = browser.ThreadingHTTPServer, browser.threading.Thread.join
    class Server(native_server):
        def serve_forever(self, *args, **kwargs):
            self.owned_thread = browser.threading.current_thread()
            return super().serve_forever(*args, **kwargs)
        def server_close(self):
            super().server_close()
            closed.append(True)
            raise secondary
    def server(*args, **kwargs):
        value = Server(*args, **kwargs)
        servers.append(value)
        return value
    def join(thread, *args, **kwargs):
        result = native_join(thread, *args, **kwargs)
        if servers and thread is getattr(servers[0], 'owned_thread', None):
            joined.append(True)
        return result
    def run(*args, **kwargs):
        assert kwargs['timeout'] == 100
        raise primary
    monkeypatch.setattr(browser, 'ThreadingHTTPServer', server)
    monkeypatch.setattr(browser.threading.Thread, 'join', join)
    monkeypatch.setattr(browser.subprocess, 'run', run)
    monkeypatch.delenv('UI_APP_EVIDENCE', raising=False)
    with pytest.raises(subprocess.TimeoutExpired) as caught:
        browser.test_actual_ai_settings_application_browser(app, tmp_path, 'reconfigure')
    assert caught.value is primary and closed == [True] and joined == [True]
    assert not servers[0].owned_thread.is_alive()


@pytest.mark.parametrize('raises', [False, True])
def test_job_observer_construction_fault_still_executes_original_once(tmp_path, monkeypatch, raises):
    import local_ai_privacy_diagnostics as diagnostics
    primary, secondary, token = RuntimeError(PRIVATE), MemoryError(PRIVATE), object()
    calls = []
    def broken():
        raise secondary
    monkeypatch.setattr(diagnostics, '_JobRecords', broken)
    @diagnostics.settings_evidence
    def invoke(app, tmp_path, scenario):
        calls.append(True)
        if raises:
            raise primary
        return token
    fake = SimpleNamespace(core=SimpleNamespace(service=object()), config={})
    if raises:
        with pytest.raises(RuntimeError) as caught:
            invoke(fake, tmp_path, 'fail')
        assert caught.value is primary
    else:
        assert invoke(fake, tmp_path, 'return') is token
    assert calls == [True]


def test_write_alias_hooks_delegate_each_exact_original_once_even_when_observer_fails(tmp_path, monkeypatch):
    import local_ai_privacy_diagnostics as diagnostics
    from http_api import ai_settings, local_ai
    primary, token = RuntimeError(PRIVATE), object()
    calls = []
    def native_write(*args):
        calls.append('job')
        raise primary
    def settings_write(*args):
        calls.append('settings')
        return token
    def fail_record(*args, **kwargs):
        raise MemoryError(PRIVATE)
    monkeypatch.setattr(local_ai, '_write', native_write)
    monkeypatch.setattr(ai_settings, '_write', settings_write)
    monkeypatch.setattr(diagnostics._JobRecords, 'record', fail_record)
    monkeypatch.delenv('UI_APP_EVIDENCE', raising=False)
    @diagnostics.settings_evidence
    def invoke(app, tmp_path, scenario):
        handler = SimpleNamespace(path='/ai/jobs/' + JOB_ID, command='GET')
        with pytest.raises(RuntimeError) as caught:
            local_ai._write(handler, b'{}', 503)
        assert caught.value is primary
        handler.path = '/ai/settings'
        assert ai_settings._write(handler, b'{}', 200) is token
    fake = SimpleNamespace(core=SimpleNamespace(service=object()), config={})
    invoke(fake, tmp_path, 'return')
    assert calls == ['job', 'settings']
    assert local_ai._write is native_write and ai_settings._write is settings_write
    report = json.loads(next((tmp_path / 'evidence').glob('*/server.json')).read_text())
    assert all(pool['capture_failed'] for pool in report['job_http'].values())
    assert PRIVATE not in json.dumps(report)


@pytest.mark.parametrize('changed', ['origin', 'limit'])
def test_job_source_validation_skips_hooks_without_changing_test(tmp_path, monkeypatch, changed):
    import local_ai_privacy_diagnostics as diagnostics
    from http_api import ai_settings, local_ai
    native, settings = local_ai._write, ai_settings._write
    if changed == 'origin':
        monkeypatch.setattr(local_ai, '__file__', '/not-the-frozen-checkout/local_ai.py')
    else:
        monkeypatch.setattr(local_ai, 'MAX_RESPONSE_BYTES', 32769)
    token, calls = object(), []
    monkeypatch.delenv('UI_APP_EVIDENCE', raising=False)
    @diagnostics.settings_evidence
    def invoke(app, tmp_path, scenario):
        calls.append(True)
        assert local_ai._write is native and ai_settings._write is settings
        return token
    fake = SimpleNamespace(core=SimpleNamespace(service=object()), config={})
    assert invoke(fake, tmp_path, 'return') is token and calls == [True]
    report = json.loads(next((tmp_path / 'evidence').glob('*/server.json')).read_text())
    assert report['capture_failed'] is True


def test_settings_wire_cap_remains_16k(tmp_path, monkeypatch):
    wire = b'{"error":"private","code":"privacy_unavailable"}'
    wire += b' ' * (16385 - len(wire))
    report = exercise_wires(tmp_path, monkeypatch, [('GET', '/ai/settings', 503, wire)])
    row = report['settings_http']['records'][0]
    assert row['shape'] == 'unavailable' and row['capture_missing'] is True
    assert row['code'] is None and row['status'] == 503
