"""Versioned API traverses the same real HTTP security boundary as the UI."""
import json
import re
import time
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from test_http_auth_integration import Client, app as http_app

app = http_app


@pytest.mark.parametrize('prefix', ['', '/api/v1'])
def test_history_scope_and_search_are_authorized_together(app, prefix):
    _, client, _ = app
    assert client.call('GET', prefix + '/history-search?q=x&scope=test')[0] == 401
    assert client.login()[0] == 200
    code, doc = client.call('GET', '/api/v1/openapi.json')
    assert code == 200 and '/history-search' in doc['paths']
    viewer = account(app, 'viewer')
    status, listing = viewer.call('GET', prefix + '/results?aggregate=1&history_scope=1')
    assert status == 200
    path = prefix + '/history-search?q=absent&scope=' + listing['history_scope']
    status, body = viewer.call('GET', path)
    assert status == 200 and not body['matches'] and body['next_cursor'] is None
    assert viewer.call('GET', path + 'old')[0] == 409
    operation = doc['paths']['/history-search']['get']
    Draft202012Validator(operation['responses']['200']['content']['application/json']['schema']).validate(body)


def test_versioned_login_read_and_mutation_share_legacy_state(app):
    _, client, config = app
    assert client.call('GET', '/api/v1/config')[0] == 401
    code, csrf = client.call('GET', '/api/v1/auth/csrf')
    assert code == 200
    client.csrf = csrf['csrf_token']
    code, login = client.call('POST', '/api/v1/auth/login', {
        'username': 'root', 'password': 'test-password-123',
    })
    assert code == 200
    client.csrf = login['csrf_token']
    code, before = client.call('GET', '/api/v1/config')
    assert code == 200
    code, saved = client.call('PATCH', '/api/v1/config', {
        'revision': before['revision'], 'domains': [{'name': 'example.org', 'type': 'A'}],
    })
    assert code == 200
    assert config['domains'][0]['name'] == 'example.org'
    code, legacy = client.call('GET', '/config')
    assert code == 200
    assert legacy['domains'] == saved['config']['domains']
    assert legacy['revision'] == saved['revision']
    assert client.call('PATCH', '/api/v1/config', {
        'revision': before['revision'], 'domains': [],
    })[0] == 409
    assert client.call('POST', '/api/v1/auth/logout', {})[0] == 200
    assert client.call('GET', '/api/v1/results')[0] == 401


@pytest.mark.parametrize('kind', ['ENS', 'SNS', 'A'])
def test_force_schema_allows_empty_dns_subset_only_when_runtime_has_chain_provider(app, kind):
    _, client, _ = app
    assert client.login()[0] == 200
    _, config = client.call('GET', '/api/v1/config')
    domain = {'name': 'chain.eth' if kind == 'ENS' else 'chain.sol' if kind == 'SNS' else 'dns.test',
              'type': kind}
    code, saved = client.call('POST', '/api/v1/config', {
        'revision': config['revision'], 'domains': [domain], 'servers': [],
        'ens_rpc_url': 'http://127.0.0.1:1', 'DEFAULT_SNS_PROXY_HOSTS': ['http://127.0.0.1:1'],
    })
    assert code == 200, saved
    code, admitted = client.call('POST', '/api/v1/resolve', {'domains': [domain], 'servers': []})
    if kind == 'A':
        assert code == 400, admitted
    else:
        assert code == 200, admitted
        _, document = client.call('GET', '/api/v1/openapi.json')
        schema = document['paths']['/resolve']['post']['requestBody']['content']['application/json']['schema']
        assert schema['properties']['servers'].get('minItems', 0) == 0


def test_discovery_is_authenticated_and_describes_only_mounted_routes(app):
    _, client, _ = app
    assert client.call('GET', '/api/v1/openapi.json')[0] == 401
    assert client.login()[0] == 200
    code, info = client.call('GET', '/api/v1')
    assert code == 200
    assert info['openapi'] == '/api/v1/openapi.json'
    code, schema = client.call('GET', info['openapi'])
    assert code == 200
    assert schema['openapi'] == '3.1.0'
    assert schema['servers'] == [{'url': '/api/v1'}]
    assert '/ip-relationship-jobs/{job_id}' in schema['paths']
    assert '/admin/users/{user_id}/update' in schema['paths']
    assert '/settings' in schema['paths']
    assert '/verify' not in schema['paths']  # existing endpoint is a 501 stub
    assert schema['paths']['/config']['patch']['requestBody']['required']
    assert schema['components']['securitySchemes']['session']['name'] == 'td_session'
    assert schema['security'] == [{'session': []}]
    csrf = schema['paths']['/auth/csrf']['get']
    login = schema['paths']['/auth/login']['post']
    assert csrf['security'] == [] and login['security'] == [{'prelogin': [], 'csrf': []}]
    assert 'x-roles' not in csrf and 'x-roles' not in login  # No authenticated role yet.
    from http_api.rest import ROUTES, resolve_route
    assert {path: set(methods) for path, methods in schema['paths'].items()} == {
        path: {method.lower() for method in methods} for path, methods in ROUTES.items()
    }
    ids = []
    for path, methods in schema['paths'].items():
        concrete = path.replace('{job_id}', 'a' * 32).replace('{user_id}', 'test-user')
        for method, operation in methods.items():
            resolve_route('/api/v1' + concrete, method.upper())
            ids.append(operation['operationId'])
    assert len(ids) == len(set(ids))


def test_agent_operations_describe_success_and_session_scope():
    from http_api.openapi import openapi_document

    paths = openapi_document()['paths']
    for path, methods in paths.items():
        for method, op in methods.items():
            if 'requestBody' in op:
                media = op['requestBody']['content']['application/json']
                if 'example' in media:
                    Draft202012Validator(media['schema']).validate(media['example'])
            for code, response in op['responses'].items():
                if code.startswith('2') and 'application/json' in response['content']:
                    schema = response['content']['application/json']['schema']
                    assert any(schema.get(key) for key in ('properties', 'anyOf', 'oneOf')), (path, method, code)
    for family, scope in [('/ai/jobs', 'user_and_session'), ('/domain-precheck/vt-jobs', 'user_and_session'),
                          ('/ip-relationship-jobs', 'user_or_admin')]:
        for suffix, method in [('', 'post'), ('/{job_id}', 'get'), ('/{job_id}/cancel', 'post')]:
            assert paths[family + suffix][method]['x-job-access'] == scope


@pytest.mark.parametrize('revoke_all', [{'session_id': None}, {}])
def test_agent_session_revocation_scopes(app, revoke_all):
    from http_api.openapi import openapi_document

    path = '/auth/sessions/revoke'
    op = openapi_document()['paths'][path]['post']
    validator = Draft202012Validator(op['requestBody']['content']['application/json']['schema'])
    _, client, _ = app
    other = Client(client.port)
    assert client.login()[0] == other.login()[0] == 200
    sessions = client.call('GET', '/api/v1/auth/sessions')[1]['sessions']
    body = {'session_id': next(row['id'] for row in sessions if not row['current'])}
    validator.validate(body)
    assert client.call('POST', '/api/v1' + path, body)[0] == 200
    assert other.call('GET', '/api/v1/auth/me')[0] == 401
    assert client.call('GET', '/api/v1/auth/me')[0] == 200
    assert other.login()[0] == 200
    assert client.call('POST', '/api/v1' + path, revoke_all)[0] == 200
    assert other.call('GET', '/api/v1/auth/me')[0] == client.call('GET', '/api/v1/auth/me')[0] == 401
    validator.validate(revoke_all)


def test_agent_watch_schema_uses_the_wire_name_and_rejects_overrides(app):
    from http_api.openapi import openapi_document

    paths = openapi_document()['paths']
    _, client, _ = app
    assert client.login()[0] == 200
    watch = {'type': 'ENS', 'ens_decode': 'hex_xor32_ipv4', 'ens_text_key': 'Status'}
    for path, key in [('/domain-precheck', 'domain'), ('/config', 'name')]:
        schema = paths[path]['post']['requestBody']['content']['application/json']['schema']
        validator = Draft202012Validator(schema)
        for changes in ({}, {key: 'bad..eth'}, {'ens_options': {'suffix_is_port': False}}):
            target = {**watch, key: 'example.eth', **changes}
            body = target if key == 'domain' else {'revision': 0, 'domains': [target]}
            if not changes:
                validator.validate(body)
                continue
            assert client.call('POST', '/api/v1' + path, body)[0] == 400
            assert not validator.is_valid(body), (path, changes)


def test_agent_requests_match_http_admission_and_access(app, monkeypatch):
    from http_api.openapi import openapi_document

    paths = openapi_document()['paths']

    def accepts(path, body):
        schema = paths[path]['post']['requestBody']['content']['application/json']['schema']
        return Draft202012Validator(schema).is_valid(body)

    _, client, _ = app
    assert client.login()[0] == 200
    monkeypatch.setattr('http_api_handlers.query_dns', lambda *a, **kw: {'status': 'ok', 'values': ['192.0.2.1']})
    cases = [
        ('/ip-list-analysis', {'attributes': [{'value': '192.0.2.1'}], 'include_vt': False}, 400),
        ('/ip-list-analysis', {'ips': ['192.0.2.1'], 'include_vt': False}, 200),
        ('/domain-precheck', {'domain': 'example.test', 'type': 'A', 'vt_mode': 'prepare'}, 200),
        ('/domain-precheck', {'domain': 'label', 'type': 'DHT'}, 400),
        ('/domain-precheck', {'domain': 'example.eth', 'type': 'ENS', 'ens_decode': 'hex_xor32_ipv4',
                              'ens_text_key': 'Status', 'ens_rpc_url': 'https://unused.invalid'}, 400),
        ('/resolve', {'domains': []}, 400),
        ('/admin/users/unused/update', {}, 400),
    ]
    for path, body, expected in cases:
        code, result = client.call('POST', '/api/v1' + path, body)
        assert code == expected, path
        assert accepts(path.replace('/unused/', '/{user_id}/'), body) == (code == 200), path
        if code == 200:
            schema = paths[path]['post']['responses']['200']['content']['application/json']['schema']
            validator = Draft202012Validator(schema)
            validator.validate(result)
            if path == '/domain-precheck':
                assert result['vt_plan']['status'] == 'ready'
                assert not validator.is_valid({**result, 'vt_plan': {'status': 'ready'}})
            else:
                assert not validator.is_valid({**result, 'ips_truncated': 'false'})

    assert 'q' not in {param['name'] for param in paths['/ips']['get']['parameters']}
    for path, default in [('/ips', '0'), ('/domain-analysis', '1')]:
        op = paths[path]['get']
        param = next(p for p in op['parameters'] if p['name'] == 'include_vt')
        assert param['schema']['default'] == default
        assert op['x-include-vt-access'] == {'roles': ['operator', 'admin'], 'security': [{'session': [], 'csrf': []}]}
        assert client.call('GET', '/api/v1' + path + '?include_vt=0', csrf=False)[0] == 200
        assert client.call('GET', '/api/v1' + path + '?include_vt=1', csrf=False)[0] == 403


def test_versioned_security_and_fail_closed_routes(app):
    store, client, config = app
    assert client.login()[0] == 200
    assert client.call('PATCH', '/api/v1/config', {'domains': [], 'revision': 0}, csrf=False)[0] == 403
    assert client.call('PATCH', '/api/v1/config', {'domains': [], 'revision': 0},
                       extra_headers={'Origin': 'https://wrong.invalid'})[0] == 403
    assert client.call('GET', '/api/v1/config', extra_headers={'Host': 'wrong.invalid'})[0] == 403
    for path in ('/api/v1/unknown', '/api/v2/config', '/api/v1/dns_config.json',
                 '/api/v1/login.html', '/api/v1/../config', '/api/v1/%63onfig', '/api/v1/verify'):
        assert client.call('GET', path)[0] == 404
    assert client.call('DELETE', '/api/v1/config', {})[0] == 405
    events = store.audit_list(limit=100)['events']
    assert any(e['action'] == 'access.denied' for e in events)


def account(app, role):
    store, admin, _ = app
    if admin.call('GET', '/auth/me')[0] != 200:
        assert admin.login()[0] == 200
    actor = admin.call('GET', '/auth/me')[1]['user']
    user = store.create_user(role, 'initial-password-123', role, actor=actor)
    store.change_password(user['id'], 'initial-password-123', 'changed-password-123', actor=user)
    client = Client(admin.port)
    assert client.login(role, 'changed-password-123')[0] == 200
    return client


@pytest.mark.parametrize('role', ['viewer', 'operator'])
def test_versioned_role_checks_cannot_be_bypassed_by_patch(app, role):
    client = account(app, role)
    assert client.call('GET', '/api/v1/openapi.json')[0] == 200
    assert client.call('GET', '/api/v1/domain-analysis?include_vt=0')[0] == 200
    assert client.call('GET', '/api/v1/settings')[0] == 403
    assert client.call('PATCH', '/api/v1/settings', {'revision': 0, 'alerts': {}})[0] == 403
    assert client.call('PATCH', '/api/v1/config', {'revision': 0, 'domains': [], 'interval': 120})[0] == 403
    assert client.call('PATCH', '/api/v1/config', {'revision': 0, 'domains': []})[0] == (200 if role == 'operator' else 403)
    if role == 'viewer':
        assert client.call('GET', '/api/v1/domain-analysis')[0] == 403
        assert client.call('GET', '/api/v1/ips?include_vt=1')[0] == 403
        assert client.call('POST', '/api/v1/ip-relationship-jobs', {'ips': ['192.0.2.1'], 'include_vt': False})[0] == 403


def test_versioned_mutation_stops_when_audit_fails(app, monkeypatch):
    store, client, config = app
    assert client.login()[0] == 200

    def fail(*args, **kwargs):
        raise OSError('private storage detail')

    monkeypatch.setattr(store, 'audit', fail)
    code, body = client.call('PATCH', '/api/v1/config', {'revision': 0, 'domains': ['example.org']})
    assert code == 503
    assert config['domains'] == []
    assert 'private storage detail' not in json.dumps(body)


def test_auth_body_limit_survives_version_prefix(app):
    _, client, _ = app
    assert client.login()[0] == 200
    code, body = client.call('POST', '/api/v1/auth/password', {'new_password': 'x' * 17000})
    assert code == 413
    assert isinstance(body, str)  # framing/body-limit errors remain text/plain


@pytest.mark.parametrize('delay_terminal_audit', [False, True])
def test_actual_async_worker_via_versioned_http(app, monkeypatch, delay_terminal_audit):
    import threading
    import http_api.relationship_handlers as jobs
    release_audit = threading.Event()
    original_audit = jobs._audit_job_terminal
    if delay_terminal_audit:
        def delayed_audit(job):
            assert release_audit.wait(10), 'test must release terminal audit'
            original_audit(job)
        monkeypatch.setattr(jobs, '_audit_job_terminal', delayed_audit)
    monkeypatch.setattr(jobs, '_IP_REL_JOBS', {})
    monkeypatch.setattr(jobs, '_IP_REL_JOB_EXECUTOR', None)
    _, client, _ = app
    assert client.login()[0] == 200
    try:
        code, accepted = client.call('POST', '/api/v1/ip-relationship-jobs', {
            'ips': ['192.0.2.1', '192.0.2.2'], 'include_vt': False,
        })
        assert code == 202
        deadline = time.monotonic() + 15
        while True:
            code, job = client.call('GET', '/api/v1/ip-relationship-jobs/' + accepted['job_id'] + '?result=1')
            assert code == 200
            if job['status'] not in ('queued', 'running'):
                if delay_terminal_audit and not release_audit.is_set():
                    assert job['audit_status'] == 'pending'
                    release_audit.set()
                # Result publication precedes the unlocked terminal audit.
                # Keep the same deadline until both outcomes are observable.
                if job['audit_status'] != 'pending':
                    break
            assert time.monotonic() < deadline, job
            time.sleep(0.05)
        assert job['status'] == 'completed', job
        assert isinstance(job['result'], dict)
        assert job['audit_status'] == 'recorded'
        _, document = client.call('GET', '/api/v1/openapi.json')
        operation = document['paths']['/ip-relationship-jobs/{job_id}']['get']
        validator = Draft202012Validator(operation['responses']['200']['content']['application/json']['schema'])
        validator.validate(job)
        assert not validator.is_valid({**job, 'audit_status': 'success'})  # AI and relationship audits differ.
        assert not validator.is_valid({**job, 'result': {'status': 'ok'}})
        other = account(app, 'operator')
        assert other.call('GET', '/api/v1/ip-relationship-jobs/' + accepted['job_id'])[0] == 404
        assert other.call('POST', '/api/v1/ip-relationship-jobs/' + accepted['job_id'] + '/cancel', {})[0] == 404
        code, refusal = client.call('POST', '/api/v1/ip-relationship-jobs/' + accepted['job_id'] + '/cancel', {})
        assert code == 409 and refusal['cancelled'] is False
        cancel = document['paths']['/ip-relationship-jobs/{job_id}/cancel']['post']
        Draft202012Validator(cancel['responses']['409']['content']['application/json']['schema']).validate(refusal)
    finally:
        release_audit.set()
        jobs.shutdown_ip_relationship_jobs(wait=True)


def test_static_openapi_matches_live_producer():
    from http_api.openapi import openapi_document
    path = Path(__file__).resolve().parents[1] / 'docs' / 'openapi.json'
    assert path.exists(), 'Ship the offline contract alongside SKILL.md'
    assert json.loads(path.read_text()) == openapi_document()


@pytest.mark.parametrize('prefix', ['', '/api/v1'])
def test_misp_search_post_consumes_json_value_like_get(app, monkeypatch, prefix):
    from unittest.mock import Mock
    import requests
    _, client, config = app
    config['alerts'] = {'misp_url': 'https://misp.invalid', 'api_key': 'synthetic-test-key'}
    upstream = Mock()
    upstream.return_value.ok = True
    upstream.return_value.status_code = 200
    upstream.return_value.content = b'{}'
    upstream.return_value.json.return_value = {'response': {'Attribute': []}}
    monkeypatch.setattr(requests, 'post', upstream)
    assert client.login()[0] == 200
    code, result = client.call('POST', prefix + '/misp/search', {'value': '192.0.2.1'})
    assert code == 200, result
    assert result['query'] == '192.0.2.1'
    assert upstream.call_count == 1
    assert upstream.call_args.kwargs['json']['value'] == '192.0.2.1'
    code, get_result = client.call('GET', prefix + '/misp/search?value=192.0.2.1')
    assert code == 200 and get_result == result
    from http_api.openapi import openapi_document
    for method in ('get', 'post'):
        operation = openapi_document()['paths']['/misp/search'][method]
        schema = operation['responses']['200']['content']['application/json']['schema']
        Draft202012Validator(schema).validate(result)


def test_read_responses_match_documented_schemas(app):
    from jsonschema import Draft7Validator
    from http_api.openapi import READ_RESPONSES
    _, client, _ = app
    assert client.login()[0] == 200
    for path, schema in READ_RESPONSES.items():
        if '{job_id}' in path or path == '/misp/search':
            continue  # dedicated worker and MISP HTTP tests exercise these with owned inputs
        query = '?domain=example.org' if path == '/history' else '?ip=192.0.2.1' if path == '/ip' else ''

        if path == '/history-search':
            _, listing = client.call('GET', '/api/v1/results?aggregate=1&history_scope=1')
            query = '?q=missing&scope=' + listing['history_scope']
        status, body = client.call('GET', '/api/v1' + path + query)
        if path in ('/delivery-health', '/delivery-diagnostics'):
            # This fixture intentionally has no delivery owner. Healthy and
            # degraded cache schemas are exercised by the dedicated HTTP tests.
            assert status == 503 and 'missed_total' not in body and 'version' not in body
            continue
        assert status == 200, (path, status, body)
        Draft7Validator.check_schema(schema)
        Draft7Validator(schema).validate(body)


def test_versioned_force_resolve_preserves_actor_and_acceptance_audit(app):
    store, client, config = app
    assert client.login()[0] == 200
    saved = client.call('PATCH', '/api/v1/config', {
        'revision': 0, 'domains': [{'name': 'example.org', 'type': 'A'}], 'servers': ['127.0.0.1'],
    })
    assert saved[0] == 200
    code, queued = client.call('POST', '/api/v1/resolve', {'domains': saved[1]['config']['domains']})
    assert code == 200 and queued['requested'] is True
    pending = config['_force_resolve_queue'][0]
    assert pending['job_id'] == queued['job_id']
    assert pending['actor']['username'] == 'root'
    events = store.audit_list(action='force.resolve', target=queued['job_id'])['events']
    assert [e['outcome'] for e in events] == ['started']  # no monitor worker here; never claim completion


@pytest.mark.parametrize('filename', ['SKILL.md', 'docs/API.md'])
def test_agent_endpoint_tables_match_versioned_routes(filename):
    from http_api.rest import ROUTES

    text = (Path(__file__).resolve().parents[1] / filename).read_text()
    # The second column in the endpoint tables uses METHOD[/METHOD] `/relative/path`.
    documented = set()
    for line in text.splitlines():
        if not line.startswith('| ') or line.count('|') < 3:
            continue
        for methods, path in re.findall(r'([A-Z/]+) `(/[^`?]*)`', line.split('|')[2]):
            documented.update((method, path) for method in methods.split('/'))
    assert documented == {(method, path) for path, methods in ROUTES.items() for method in methods}


def test_skill_bundle_has_portable_frontmatter_and_verified_references():
    root = Path(__file__).resolve().parents[1]
    text = (root / 'SKILL.md').read_text()
    assert text.startswith('---\n')
    header, body = text[4:].split('\n---\n', 1)
    fields = dict(line.split(': ', 1) for line in header.splitlines() if ': ' in line and not line.startswith(' '))
    assert fields['name'] == 'tracedns'
    assert len(fields['description']) <= 60
    assert fields['description'].endswith('.')
    assert fields['platforms'] == '[linux, macos, windows]'
    for section in ('When to Use', 'Prerequisites', 'Procedure', 'Pitfalls', 'Verification'):
        assert '## ' + section in body
    for path in ('scripts/tracedns_api.py', 'docs/API.md', 'docs/openapi.json', 'docs/security/deployment.md'):
        assert path in body
        assert (root / path).is_file()
    assert '/home/' not in text
