"""Executable architecture contracts, independent of private function text."""
import importlib.util
import http.client
import json
from pathlib import Path
import subprocess
import sys

import pytest

from test_http_auth_integration import Client, app as auth_app


app = auth_app


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts' / 'check_maintainability.py'
FEATURE_ASSETS = ('delivery_health.js', 'ai_settings.js', 'static/history_view.js', 'static/domain_verify_view.js',
                  'static/research_evidence.js', 'ui_target_identity.js', 'ui_query_results.js',
                  'static/relationship_map.js', 'static/relationship_graph.js')


def checker():
    assert SCRIPT.is_file(), 'the maintainability checker is not implemented'
    spec = importlib.util.spec_from_file_location('tracedns_maintainability_check', SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def inspect(tmp_path, source, rule, name='feature.py'):
    target = tmp_path / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(source, encoding='utf-8')
    return checker().check_sources(tmp_path, {name: rule})


def test_physical_line_budget_accepts_boundary_and_rejects_growth(tmp_path):
    assert inspect(tmp_path, 'first = 1\nsecond = 2\n', {'max_lines': 2})[0] == []
    errors, measured = inspect(tmp_path, 'first = 1\nsecond = 2\nthird = 3\n', {'max_lines': 2})
    assert measured['feature.py']['lines'] == 3
    assert any('feature.py' in error and '3 > 2' in error for error in errors)


def test_named_function_budget_and_missing_function_fail_closed(tmp_path):
    source = 'def public():\n    value = 1\n    return value\n'
    assert inspect(tmp_path, source, {'functions': {'public': 3}})[0] == []
    assert inspect(tmp_path, source, {'functions': {'public': 2}})[0]
    assert inspect(tmp_path, source, {'functions': {'absent': 3}})[0]


def test_nested_function_counts_towards_owner_budget(tmp_path):
    source = 'def owner():\n    def inner():\n        return 1\n    return inner()\n'
    assert inspect(tmp_path, source, {'max_function_lines': 4})[0] == []
    errors, _ = inspect(tmp_path, source, {'max_function_lines': 3})
    assert any('owner' in error and '4 > 3' in error for error in errors)


def test_pure_module_rejects_eager_and_deferred_io_imports(tmp_path):
    rule = {'allowed_imports': ['re', 'typing', '__future__']}
    assert inspect(tmp_path, 'import re\nfrom typing import Any\n', rule)[0] == []
    for source in ('import socket\n', 'from vt_lookup import get_ip_report\n',
                   'def calculate():\n    import http_api.relationship_handlers\n',
                   'from . import relationship_handlers\n'):
        assert inspect(tmp_path, source, rule)[0], source


def test_feature_module_cannot_import_its_http_facade(tmp_path):
    rule = {'forbidden_imports': ['http_api_handlers', 'http_server']}
    assert inspect(tmp_path, 'from http_api.rpc_handlers import precheck_rpc\n', rule)[0] == []
    assert inspect(tmp_path, 'import http_api_handlers as legacy\n', rule)[0]
    assert inspect(tmp_path, 'from http_server import make_handler\n', rule)[0]


def test_invalid_python_and_missing_file_are_reported(tmp_path):
    assert inspect(tmp_path, 'def broken(:\n', {'max_lines': 10})[0]
    errors, _ = checker().check_sources(tmp_path, {'missing.py': {'max_lines': 10}})
    assert any('missing.py' in error for error in errors)


def test_explicit_inventory_does_not_scan_unrelated_files(tmp_path):
    (tmp_path / 'unrelated.py').write_text('not valid Python at all!\n')
    assert inspect(tmp_path, 'value = 1\n', {'max_lines': 1})[0] == []


def test_contract_rejects_paths_outside_selected_root(tmp_path):
    errors, _ = checker().check_sources(tmp_path, {'../outside.py': {'max_lines': 10}})
    assert errors


def test_script_dependencies_are_unique_and_precede_main(tmp_path):
    def check(html):
        (tmp_path / 'page.html').write_text(html)
        return checker().check_script_order(tmp_path / 'page.html', ['health.js', 'settings.js'], 'main.js')

    assert check('<script src="health.js"></script><script src="settings.js"></script><script src="main.js"></script>') == []
    for kind in ('application/javascript', 'TEXT/JAVASCRIPT', ' text/javascript ', '', 'text/ecmascript'):
        assert check(''.join(f'<script type="{kind}" src="{name}"></script>'
                             for name in ('health.js', 'settings.js', 'main.js'))) == [], kind
    for kind in (' ', 'data/javascript', 'text/javascript; charset=utf-8'):
        assert check(f'<script type="{kind}" src="health.js"></script>'
                     '<script src="settings.js"></script><script src="main.js"></script>'), kind
    assert check('<script language="other" src="health.js"></script>'
                 '<script src="settings.js"></script><script src="main.js"></script>')
    assert check('<script type language="other" src="health.js"></script>'
                 '<script language="JavaScript" src="settings.js"></script><script src="main.js"></script>') == []
    assert check('<script src="main.js"></script><script src="health.js"></script><script src="settings.js"></script>')
    assert check('<script src="health.js"></script><script src="main.js"></script>')
    assert check('<script src="health.js"></script><script src="health.js"></script><script src="settings.js"></script><script src="main.js"></script>')
    assert check('<script async src="health.js"></script><script src="settings.js"></script><script src="main.js"></script>')


@pytest.mark.parametrize('attribute', ['nomodule', 'type="application/json"', 'type="module"', 'defer'])
def test_script_guard_requires_executable_classic_scripts(tmp_path, attribute):
    page = tmp_path / 'page.html'
    for target in ('view.js', 'main.js'):
        page.write_text(''.join(
            f'<script src="{name}" {attribute if name == target else ""}></script>'
            for name in ('view.js', 'main.js')
        ))
        errors = checker().check_script_order(page, ['view.js'], 'main.js')
        assert any(target in error and 'synchronous classic' in error for error in errors)


def test_cli_fails_on_incomplete_source_root(tmp_path):
    assert SCRIPT.is_file(), 'the maintainability checker is not implemented'
    result = subprocess.run([sys.executable, '-B', str(SCRIPT), '--root', str(tmp_path), '--json'],
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == 1
    assert json.loads(result.stdout)['violations']


@pytest.mark.parametrize('ruff_status,guard_status', [(0, 19), (17, 0), (0, 0)])
def test_canonical_lint_executes_both_gates_and_propagates_failure(tmp_path, ruff_status, guard_status):
    (tmp_path / 'Makefile').write_text((ROOT / 'Makefile').read_text())
    scripts = tmp_path / 'scripts'
    scripts.mkdir()
    (scripts / 'check_maintainability.py').write_text(
        f'print("guard-ran")\nraise SystemExit({guard_status})\n'
    )
    ruff = tmp_path / 'ruff'
    ruff.write_text(f'#!/bin/sh\nprintf "ruff-ran\\n"\nexit {ruff_status}\n')
    ruff.chmod(0o700)
    result = subprocess.run(['make', 'lint', f'PYTHON={sys.executable}', f'RUFF={ruff}'],
                            cwd=tmp_path, capture_output=True, text=True, timeout=10)
    assert 'ruff-ran' in result.stdout
    if ruff_status:
        assert result.returncode != 0
        assert 'guard-ran' not in result.stdout
    else:
        assert 'guard-ran' in result.stdout
        assert (result.returncode == 0) == (guard_status == 0)


def test_canonical_coverage_keeps_extracted_scoring_in_the_same_floor():
    result = subprocess.run(['make', '-n', 'botnet-coverage', f'PYTHON={sys.executable}'],
                            cwd=ROOT, capture_output=True, text=True, timeout=10)
    assert result.returncode == 0
    assert '--source=http_api.relationship_handlers,http_api.relationship_scoring' in result.stdout
    assert '--fail-under=80 http_api/relationship_handlers.py http_api/relationship_scoring.py' in result.stdout


def test_script_order_accepts_same_origin_root_paths_and_versions(tmp_path):
    page = tmp_path / 'page.html'
    page.write_text('<script src="/health.js?v=1"></script><script src="./settings.js"></script>'
                    '<script src="/main.js"></script>')
    assert checker().check_script_order(page, ['health.js', 'settings.js'], 'main.js') == []
    page.write_text('<script src="https://external.invalid/health.js"></script>'
                    '<script src="/settings.js"></script><script src="/main.js"></script>')
    assert checker().check_script_order(page, ['health.js', 'settings.js'], 'main.js')


def test_repository_satisfies_maintainability_contract():
    assert SCRIPT.is_file(), 'the maintainability checker is not implemented'
    result = subprocess.run([sys.executable, '-B', str(SCRIPT), '--json'],
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stdout + result.stderr
    report = json.loads(result.stdout)
    assert report['violations'] == []
    measurements = report['measurements']
    assert measurements['http_api_handlers.py']['lines'] <= 1080
    assert measurements['http_api_handlers.py']['functions']['attach_api_handlers'] <= 950
    assert measurements['http_api_handlers.py']['functions']['_handle_domain_analysis'] <= 25
    assert measurements['http_api/domain_analysis.py']['lines'] <= 220
    assert max(measurements['http_api/domain_analysis.py']['functions'].values()) <= 55
    assert measurements['tracedns/ip_list.py']['lines'] <= 800
    assert measurements['http_api/relationship_handlers.py']['functions']['handle_ip_relationship_analysis'] <= 550
    assert measurements['http_api/relationship_handlers.py']['lines'] <= 1730
    assert measurements['tracedns/relationship_presentation.py']['lines'] <= 240
    assert measurements['http_api/relationship_topology.py']['lines'] <= 330
    assert measurements['dns_frontend.js']['lines'] <= 6220
    assert measurements['static/relationship_map.js']['lines'] <= 320
    assert measurements['static/relationship_graph.js']['lines'] <= 300
    assert measurements['ui_target_identity.js']['lines'] <= 90
    assert measurements['ui_query_results.js']['lines'] <= 55
    assert measurements['static/history_view.js']['lines'] <= 150
    assert measurements['static/domain_verify_view.js']['lines'] <= 340
    assert measurements['static/research_evidence.js']['lines'] <= 400
    assert measurements['tracedns/research_evidence.py']['lines'] <= 420
    assert measurements['tracedns/research_iocs.py']['lines'] <= 250
    assert checker().check_script_order(ROOT / 'dns_frontend.html', FEATURE_ASSETS, 'dns_frontend.js') == []


@pytest.mark.parametrize('dependency', ['http_api_handlers', 'http_server', 'vt_lookup'])
def test_domain_analysis_uses_injected_providers_not_facade_imports(tmp_path, dependency):
    rule = checker().RULES['http_api/domain_analysis.py']
    errors, _ = inspect(tmp_path, f'def lookup():\n    import {dependency}\n', rule)
    assert any(f'forbidden dependency {dependency}' in error for error in errors)


@pytest.mark.parametrize('role', ['admin', 'operator', 'viewer'])
def test_feature_assets_have_exact_authenticated_get_permissions(role):
    from security.policy import allowed

    for name in FEATURE_ASSETS:
        assert allowed(role, 'GET', '/' + name)
        assert not allowed(None, 'GET', '/' + name)
        assert not allowed(role, 'POST', '/' + name)
        assert not allowed(role, 'GET', '/nested/' + name)
    assert not allowed(role, 'GET', '/unregistered_feature.js')


def test_root_feature_assets_are_included_in_docker_context():
    rules = (ROOT / '.dockerignore').read_text().splitlines()
    assert '!static/*.js' in rules
    for name in FEATURE_ASSETS:
        if '/' not in name:
            assert '!' + name in rules


def raw_get(client, path):
    connection = http.client.HTTPConnection('127.0.0.1', client.port, timeout=5)
    try:
        connection.request('GET', path, headers={
            'Cookie': '; '.join(f'{key}={value}' for key, value in client.cookies.items())
        })
        response = connection.getresponse()
        return response.status, response.getheader('Content-Type', ''), response.read()
    finally:
        connection.close()


@pytest.mark.parametrize('role', ['admin', 'operator', 'viewer'])
def test_feature_assets_are_served_by_real_authenticated_handler(app, role):
    _, administrator, _ = app
    for name in FEATURE_ASSETS:
        assert raw_get(administrator, '/' + name)[0] == 401
    assert administrator.login()[0] == 200
    client = administrator
    if role != 'admin':
        username = 'asset-' + role
        password = 'fixture-asset-password-123'
        assert administrator.call('POST', '/admin/users', {
            'username': username, 'password': password, 'role': role,
        })[0] == 201
        client = Client(administrator.port)
        assert client.login(username, password)[0] == 200
        for name in FEATURE_ASSETS:
            assert raw_get(client, '/' + name)[0] == 403
        replacement = 'rotated-fixture-asset-123'
        assert client.call('POST', '/auth/password', {
            'current_password': password, 'new_password': replacement,
        })[0] == 200
        assert client.login(username, replacement)[0] == 200
    for name in FEATURE_ASSETS:
        status, content_type, body = raw_get(client, '/' + name)
        assert status == 200
        assert content_type.split(';')[0] in ('application/javascript', 'text/javascript')
        assert body == (ROOT / name).read_bytes()
        assert raw_get(client, '/nested/' + name)[0] == 403
    assert raw_get(client, '/unregistered_feature.js')[0] == 403
