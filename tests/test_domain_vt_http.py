"""Real authenticated Domain Verify VT admission, ownership and cancellation."""
import json
import socket
import threading
import time
from types import SimpleNamespace

import pytest

from test_http_auth_integration import Client


@pytest.fixture
def vt_app(tmp_path, monkeypatch):
    import http_api_handlers as legacy
    from http_server import ThreadingHTTPServer, make_handler
    from security.store import SecurityStore

    entered, release, returned = threading.Event(), threading.Event(), threading.Event()
    calls = []

    def lookup(ip, *, deadline=None, diagnostics=None):
        calls.append(ip)
        entered.set()
        assert release.wait(30), 'test-owned provider gate watchdog; teardown always releases it'
        returned.set()
        return {'malicious': 0, 'suspicious': 0, 'asn': 1, 'country': 'ZZ'}

    monkeypatch.setattr(legacy, 'get_ip_report', lookup)
    monkeypatch.setattr(legacy, 'query_dns', lambda *_a, **_k: {'status': 'ok', 'values': ['8.8.8.8']})
    store = SecurityStore(tmp_path / 'private' / 'auth.sqlite', create=True)
    store.bootstrap('root', 'test-password-123')
    config = {'domains': [], 'servers': ['fixture'], 'interval': 60}
    config_path = tmp_path / 'config.json'
    from config_manager import write_config
    write_config(str(config_path), config)
    handler = make_handler(config, threading.RLock(), str(config_path), str(tmp_path), {}, {},
                           security_store=store, insecure_http=True)
    server = ThreadingHTTPServer(('127.0.0.1', 0), handler)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    app = SimpleNamespace(store=store, client=Client(server.server_port), handler=handler,
                          entered=entered, release=release, returned=returned, calls=calls,
                          config=config, config_path=config_path)
    try:
        yield app
    finally:
        release.set()
        server.shutdown()
        server.server_close()
        thread.join(5)
        assert not thread.is_alive()
        for item in server.background_shutdown:
            if 'remaining' in item:
                assert item['remaining'] == 0
            elif 'closed' in item:
                assert item['closed'] is True and item['surviving_workers'] == 0
            else:
                assert item['complete'] is True and item['retained_workers'] == 0


@pytest.mark.parametrize('prefix', ['', '/api/v1'])
def test_real_job_ack_does_not_wait_for_provider_and_cancel_retains_physical_custody(vt_app, prefix):
    app = vt_app
    assert app.client.login()[0] == 200
    path = prefix + '/domain-precheck/vt-jobs'
    code, job = app.client.call('POST', path,
                                {'ips': ['8.8.8.8', '8.8.8.8'], 'budget': 1, 'workers': 8})
    assert code == 202, job
    assert app.entered.wait(2) and app.calls == ['8.8.8.8']
    identifier = job['job_id']
    code, progress = app.client.call('GET', path + '/' + identifier)
    assert code == 200 and progress['status'] == 'running'
    assert progress['counts']['running'] == 1 and progress['reports'] == {}
    code, cancelled = app.client.call('POST', path + '/' + identifier + '/cancel', {})
    assert code == 200 and cancelled['status'] == 'cancelled'
    assert cancelled['cancellation_requested'] is True
    assert cancelled['cancellation_complete'] is False
    app.release.set()
    assert app.returned.wait(2)
    end = time.monotonic() + 2
    final = cancelled
    while time.monotonic() < end:
        code, final = app.client.call('GET', path + '/' + identifier)
        if final['cancellation_complete']:
            break
        time.sleep(.01)
    assert code == 200 and final['status'] == 'cancelled' and final['reports'] == {}
    assert final['cancellation_complete'] is True
    assert app.calls == ['8.8.8.8']


@pytest.mark.parametrize('prefix', ['', '/api/v1'])
def test_auth_csrf_and_exact_session_ownership_precede_vt_access(vt_app, prefix):
    app = vt_app
    path = prefix + '/domain-precheck/vt-jobs'
    body = {'ips': ['8.8.8.8'], 'budget': 1, 'workers': 1}
    assert app.client.call('POST', path, body)[0] == 401
    assert app.client.login()[0] == 200
    other = Client(app.client.port)
    assert other.login()[0] == 200
    assert app.client.call('POST', path, body, csrf=False)[0] == 403
    assert app.calls == []
    code, job = app.client.call('POST', path, body)
    assert code == 202 and app.entered.wait(2)
    detail = path + '/' + job['job_id']
    assert other.call('GET', detail)[0] == 404, 'admin must not inspect a different session owner'
    assert other.call('POST', detail + '/cancel', {})[0] == 404
    assert app.client.call('GET', detail)[1]['status'] == 'running'
    assert app.calls == ['8.8.8.8']


@pytest.mark.parametrize('prefix', ['', '/api/v1'])
@pytest.mark.parametrize('role,expected', [('viewer', 403), ('operator', 202)])
def test_actual_role_policy_for_vt_jobs(vt_app, prefix, role, expected):
    app = vt_app
    assert app.client.login()[0] == 200
    password, changed = 'fixture-password-123', 'fixture-changed-123'
    assert app.client.call('POST', '/admin/users', {'username': role, 'password': password, 'role': role})[0] == 201
    client = Client(app.client.port)
    assert client.login(role, password)[0] == 200
    assert client.call('POST', '/auth/password', {'current_password': password, 'new_password': changed})[0] == 200
    assert client.login(role, changed)[0] == 200
    path = prefix + '/domain-precheck/vt-jobs'
    code, job = client.call('POST', path, {'ips': ['8.8.8.8'], 'budget': 1, 'workers': 1})
    assert code == expected
    if role == 'viewer':
        assert client.call('GET', path + '/' + 'a' * 32)[0] == 403
        assert client.call('POST', path + '/' + 'a' * 32 + '/cancel', {})[0] == 403
        assert app.calls == []
    else:
        assert app.entered.wait(2) and app.calls == ['8.8.8.8']


@pytest.mark.parametrize('prefix', ['', '/api/v1'])
def test_oversized_framing_is_refused_before_waiting_for_the_declared_body(vt_app, prefix):
    app = vt_app
    assert app.client.login()[0] == 200
    code, _ = app.client.call('POST', prefix + '/domain-precheck/vt-jobs', {},
                              extra_headers={'Content-Length': str(128 * 1024 + 1)})
    assert code == 413 and app.calls == []


def raw_vt_request(app, path, body, lengths, extra=()):
    headers = [f'POST {path} HTTP/1.1', f'Host: 127.0.0.1:{app.client.port}',
               f'Origin: http://127.0.0.1:{app.client.port}',
               'Cookie: ' + '; '.join(f'{key}={value}' for key, value in app.client.cookies.items()),
               'X-CSRF-Token: ' + app.client.csrf, 'Content-Type: application/json',
               'Connection: close', *[f'Content-Length: {length}' for length in lengths], *extra]
    with socket.create_connection(('127.0.0.1', app.client.port), timeout=5) as sock:
        sock.sendall(('\r\n'.join(headers) + '\r\n\r\n').encode() + body)
        sock.shutdown(socket.SHUT_WR)
        chunks, size = [], 0
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
            assert size < 262144, 'bounded loopback response'
    head, raw = b''.join(chunks).split(b'\r\n\r\n', 1)
    status = int(head.split(b' ', 2)[1])
    try:
        result = json.loads(raw)
    except ValueError:
        result = raw.decode()
    return status, result


@pytest.mark.parametrize('prefix', ['', '/api/v1'])
@pytest.mark.parametrize('operation', ['create', 'cancel'])
@pytest.mark.parametrize('framing', [
    'truncated', 'duplicate-length', 'duplicate-length-reversed', 'duplicate-equal',
    'transfer-chunked', 'transfer-identity', 'transfer-empty', 'duplicate-transfer', 'oversize',
])
def test_malformed_vt_framing_precedes_audit_and_mutation(vt_app, monkeypatch, prefix, operation, framing):
    from security import http as security_http
    app = vt_app
    assert app.client.login()[0] == 200
    base = prefix + '/domain-precheck/vt-jobs'
    path = base
    raw = b'{"ips":["8.8.8.8"],"budget":1,"workers":1}'
    service = app.handler.domain_vt_jobs
    if operation == 'cancel':
        code, job = app.client.call('POST', base, json.loads(raw))
        assert code == 202 and app.entered.wait(2)
        path += '/' + job['job_id'] + '/cancel'
        raw = b'{}'
    jobs_before, calls_before = set(service._jobs), list(app.calls)
    audits, mutations, reads = [], [], []
    original_audit, original_mutation = app.store.audit, getattr(service, operation)
    original_reader = security_http.get_request_body

    def audit(actor, action, **kwargs):
        if '/domain-precheck/vt-jobs' in action and kwargs.get('outcome') == 'started':
            audits.append(action)
        return original_audit(actor, action, **kwargs)

    def mutate(*args, **kwargs):
        mutations.append(operation)
        return original_mutation(*args, **kwargs)

    def read_body(handler, **kwargs):
        stream = handler.rfile
        handler.rfile = SimpleNamespace(read=lambda size: reads.append(size) or stream.read(size))
        try:
            return original_reader(handler, **kwargs)
        finally:
            handler.rfile = stream

    monkeypatch.setattr(app.store, 'audit', audit)
    monkeypatch.setattr(service, operation, mutate)
    monkeypatch.setattr(security_http, 'get_request_body', read_body)
    lengths, extra = [len(raw)], []
    if framing == 'truncated':
        lengths = [len(raw) + 10]
    elif framing == 'duplicate-length':
        lengths.append(128 * 1024 + 1)
    elif framing == 'duplicate-length-reversed':
        lengths.insert(0, 128 * 1024 + 1)
    elif framing == 'duplicate-equal':
        lengths *= 2
    elif framing == 'duplicate-transfer':
        extra = ['Transfer-Encoding: identity', 'Transfer-Encoding: chunked']
    elif framing.startswith('transfer-'):
        encoding = framing.removeprefix('transfer-')
        extra = ['Transfer-Encoding: ' + ('' if encoding == 'empty' else encoding)]
    else:
        assert framing == 'oversize'
        lengths = [128 * 1024 + 1]
    code, _ = raw_vt_request(app, path, raw, lengths, extra)
    assert code == (413 if framing == 'oversize' else 400), 'bad framing must not admit a create or cancel'
    assert reads == (lengths if framing == 'truncated' else []), 'reject bad headers before socket reads'
    assert audits == [] and mutations == [], 'reject before durable intent and service entry'
    assert set(service._jobs) == jobs_before and app.calls == calls_before
    if operation == 'cancel':
        code, current = app.client.call('GET', path.removesuffix('/cancel'))
        assert code == 200 and current['status'] == 'running'
        assert current['cancellation_requested'] is False and current['counts']['running'] == 1


@pytest.mark.parametrize('prefix', ['', '/api/v1'])
def test_vt_framing_hardening_preserves_single_ai_identity_encoding(vt_app, prefix):
    app = vt_app
    assert app.client.login()[0] == 200
    body = b'{"kind":"delivery","language":"ko"}'
    code, error = raw_vt_request(app, prefix + '/ai/jobs', body, [len(body)],
                                 ['Transfer-Encoding: identity'])
    assert code == 503 and error['code'] == 'disabled', 'AI framing still reaches the disabled service'
    code, _ = raw_vt_request(app, prefix + '/ai/jobs', body, [len(body) + 1],
                             ['Transfer-Encoding: identity'])
    assert code == 400, 'AI still rejects short reads'
    assert app.calls == [] and not app.handler.domain_vt_jobs._jobs


def test_audit_intent_failure_causes_zero_vt_admission(vt_app, monkeypatch):
    app = vt_app
    assert app.client.login()[0] == 200
    original = app.store.audit

    def audit(actor, action, **kwargs):
        if action == 'post:/domain-precheck/vt-jobs':
            raise OSError('SYNTHETIC-PRIVATE-DETAIL')
        return original(actor, action, **kwargs)

    monkeypatch.setattr(app.store, 'audit', audit)
    code, error = app.client.call('POST', '/domain-precheck/vt-jobs', {'ips': ['8.8.8.8'], 'budget': 1, 'workers': 1})
    assert code == 503 and 'SYNTHETIC-PRIVATE-DETAIL' not in str(error)
    assert app.calls == []


def test_preparation_observes_once_and_never_submits_vt(vt_app):
    app = vt_app
    assert app.client.login()[0] == 200
    code, result = app.client.call('POST', '/domain-precheck',
                                   {'domain': 'fixture.test', 'type': 'A', 'include_vt': True,
                                    'vt_mode': 'prepare', 'vt_lookup_budget': 1, 'vt_workers': 1})
    assert code == 200 and result['can_add'] and result['resolved_ips'] == ['8.8.8.8']
    assert result['vt_plan']['ips'] == ['8.8.8.8'] and app.calls == []
    assert result['ip_rows'][0]['vt'] is None


def test_openapi_describes_prepared_mode_and_closed_vt_job_lifecycle():
    from http_api.openapi import openapi_document
    try:
        paths = openapi_document()['paths']
    except KeyError as error:
        pytest.fail('VT routes must have complete OpenAPI descriptions: ' + str(error))
    mode = paths['/domain-precheck']['post']['requestBody']['content']['application/json']['schema']['properties']['vt_mode']
    assert mode['enum'] == ['inline', 'prepare'] and mode['default'] == 'inline'
    create = paths['/domain-precheck/vt-jobs']['post']
    body = create['requestBody']['content']['application/json']['schema']
    assert body['additionalProperties'] is False and body['properties']['ips']['maxItems'] == 5000
    assert set(body['required']) == {'ips', 'budget', 'workers'}
    assert '202' in create['responses'] and create['x-max-body-bytes'] == 128 * 1024
    result = create['responses']['202']['content']['application/json']['schema']
    assert result['additionalProperties'] is False
    assert result['properties']['status']['enum'] == ['queued', 'running', 'completed', 'partial', 'cancelled']
    assert result['properties']['reports']['maxProperties'] == 5000
    for path, method in [('/domain-precheck/vt-jobs', 'post'),
                         ('/domain-precheck/vt-jobs/{job_id}', 'get'),
                         ('/domain-precheck/vt-jobs/{job_id}/cancel', 'post')]:
        assert paths[path][method]['x-roles'] == ['operator', 'admin']
