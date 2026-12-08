"""Closed, test-only error evidence; no exception prose or request secrets."""
import importlib.util
import inspect
import json
import sqlite3

import pytest


def test_native_sqlite_error_keeps_only_matching_numeric_metadata():
    assert importlib.util.find_spec('local_ai_error_diagnostics') is not None
    from local_ai_error_diagnostics import error_record

    with sqlite3.connect(':memory:') as db:
        db.execute('PRAGMA query_only=ON')
        with pytest.raises(sqlite3.OperationalError) as caught:
            db.execute('CREATE TABLE private_fixture_table (value)')
    error = caught.value
    record = error_record(error)
    assert record['type'] == 'OperationalError'
    assert record['sqlite_errorcode'] == error.sqlite_errorcode == sqlite3.SQLITE_READONLY
    assert record['sqlite_errorname'] == error.sqlite_errorname == 'SQLITE_READONLY'
    assert record['sqlite_errorcode_valid'] is True
    assert record['sqlite_errorname_valid'] is True
    assert record['capture_failed'] is False
    assert record['frames_truncated'] is False
    assert record['frames'][-1]['file'] == 'test_local_ai_error_diagnostics.py'
    assert record['frames'][-1]['function'] == 'test_native_sqlite_error_keeps_only_matching_numeric_metadata'
    assert type(record['frames'][-1]['line']) is int
    assert set(record['frames'][-1]) == {'file', 'function', 'line'}
    assert str(error) not in json.dumps(record)
    assert 'private_fixture_table' not in json.dumps(record)


@pytest.mark.parametrize('code, valid', [
    (8, True), (0, True), (65535, True), (True, False), (-1, False),
    (65536, False), ('8', False), (8.0, False), (None, False), ({}, False),
])
def test_sqlite_attributes_are_typed_bounded_and_name_value_matched(code, valid):
    from local_ai_error_diagnostics import error_record

    error = sqlite3.OperationalError('PRIVATE_SENTINEL')
    error.sqlite_errorcode = code
    error.sqlite_errorname = 'SQLITE_READONLY'
    record = error_record(error)
    assert record['sqlite_errorcode_valid'] is valid
    assert ('sqlite_errorcode' in record) is valid
    if valid:
        assert record['sqlite_errorcode'] == code
    assert record['sqlite_errorname_valid'] is (type(code) is int and code == 8)
    assert ('sqlite_errorname' in record) is record['sqlite_errorname_valid']
    assert 'PRIVATE_SENTINEL' not in json.dumps(record)


@pytest.mark.parametrize('name', ['PRIVATE_SENTINEL', 'SQLITE_PRIVATE_SENTINEL',
                                  'SQLITE_BUSY', 8, None, {}, 'SQLITE_READONLY' * 100])
def test_error_names_use_captured_native_constants_not_arbitrary_attributes(monkeypatch, name):
    from local_ai_error_diagnostics import error_record

    monkeypatch.setattr(sqlite3, 'SQLITE_PRIVATE_SENTINEL', 8, raising=False)
    error = sqlite3.OperationalError('PRIVATE_SENTINEL')
    error.sqlite_errorcode = 8
    error.sqlite_errorname = name
    record = error_record(error)
    assert record['sqlite_errorcode'] == 8
    assert record['sqlite_errorname_valid'] is False
    assert 'sqlite_errorname' not in record
    assert 'PRIVATE_SENTINEL' not in json.dumps(record)


def test_attribute_read_failures_do_not_replace_original_exception():
    from local_ai_error_diagnostics import error_record

    class BrokenAttributes(sqlite3.OperationalError):
        def __getattribute__(self, name):
            if name in {'sqlite_errorcode', 'sqlite_errorname', '__traceback__'}:
                raise RuntimeError('PRIVATE_SENTINEL')
            return super().__getattribute__(name)

        def __str__(self):
            pytest.fail('diagnostics must never format the exception')

    original = BrokenAttributes('PRIVATE_SENTINEL')
    record = None
    capture_raised = False
    try:
        raise original
    except BrokenAttributes:
        try:
            record = error_record(original)
        except Exception:
            capture_raised = True
        with pytest.raises(BrokenAttributes) as propagated:
            raise
    assert not capture_raised, 'diagnostic attribute failures must not escape'
    assert record['capture_failed'] is True
    assert record['sqlite_errorcode_valid'] is False
    assert record['sqlite_errorname_valid'] is False
    assert record['frames'] == []
    assert 'PRIVATE_SENTINEL' not in json.dumps(record)
    assert propagated.value is original


def test_frames_are_bounded_metadata_without_paths_prose_locals_or_environment(monkeypatch):
    from local_ai_error_diagnostics import error_record

    sentinel = 'PRIVATE_SENTINEL'
    monkeypatch.setenv('LOCAL_AI_DIAGNOSTIC_SECRET', sentinel)
    namespace = {'secret': sentinel}
    exec(compile('def nested(depth):\n'
                 '    headers = cookies = tokens = secret\n'
                 '    if depth: return nested(depth - 1)\n'
                 '    raise ValueError(secret)\n',
                 '/PRIVATE_SENTINEL/fixture.py', 'exec'), namespace)
    with pytest.raises(ValueError) as caught:
        namespace['nested'](40)
    record = error_record(caught.value)
    assert len(record['frames']) == 16
    assert record['frames_truncated'] is True
    assert all(set(frame) == {'file', 'function', 'line'} for frame in record['frames'])
    assert all('/' not in frame['file'] for frame in record['frames'])
    assert all(type(frame['line']) is int for frame in record['frames'])
    assert record['sqlite_errorcode_valid'] is False
    assert record['sqlite_errorname_valid'] is False
    assert record['capture_failed'] is False
    assert sentinel not in json.dumps(record)


@pytest.mark.parametrize('args, expected', [
    (('Request failed; request_id=%s', 'a' * 32), 'a' * 32),
    (('Audit write failed; request_id=%s', '0' * 32), '0' * 32),
    (('PRIVATE_SENTINEL', 'a' * 32), None),
    (('Request failed; request_id=%s', 'PRIVATE_SENTINEL'), None),
    (('Request failed; request_id=%s', 'a' * 31), None),
    (('Request failed; request_id=%s', 'A' * 32), None),
    (('Request failed; request_id=%s', 'a' * 32 + '\n'), None),
    (('Request failed; request_id=%s', {}), None),
    (('Request failed; request_id=%s', 'a' * 32, 'PRIVATE_SENTINEL'), None),
    ((), None),
])
def test_request_association_requires_exact_log_shape_and_generated_id(args, expected):
    import local_ai_error_diagnostics as diagnostics

    assert hasattr(diagnostics, 'request_id_from_log')
    assert diagnostics.request_id_from_log(args) == expected


def test_browser_fixture_bounds_error_records_without_changing_http_failure(tmp_path, monkeypatch):
    import http.client
    from urllib.parse import urlsplit
    from local_ai_app_fixture import application
    from security.store import SecurityStore

    calls = []
    def native_failure(*args, **kwargs):
        calls.append(True)
        with sqlite3.connect(':memory:') as db:
            db.execute('SELECT * FROM PRIVATE_SENTINEL')

    monkeypatch.setattr(SecurityStore, 'authenticate', native_failure)
    with application(tmp_path / 'app', monkeypatch) as app:
        before = app.snapshot()
        assert before.get('unexpected_error_count') == 0
        assert before.get('unexpected_errors') == []
        address = urlsplit(app.origin)
        request_ids = []
        for _ in range(18):
            connection = http.client.HTTPConnection(address.hostname, address.port, timeout=5)
            try:
                connection.request('GET', '/ai/status', headers={'Cookie': 'PRIVATE_SENTINEL'})
                response = connection.getresponse()
                payload = json.loads(response.read())
                assert response.status == 503
                assert payload['error'] == 'Service unavailable'
                assert response.getheader('X-TraceDNS-Security-Error') == 'security_unavailable'
                assert response.getheader('X-Request-ID') == payload['request_id']
                request_ids.append(payload['request_id'])
            finally:
                connection.close()
        snapshot = app.snapshot()
        assert len(calls) == snapshot['unexpected_error_count'] == 18
        assert len(snapshot['unexpected_errors']) == 16
        assert [row['request_id'] for row in snapshot['unexpected_errors']] == request_ids[:16]
        assert all(row['sqlite_errorcode'] == sqlite3.SQLITE_ERROR and
                   row['sqlite_errorname'] == 'SQLITE_ERROR' and
                   row['request_id_valid'] is True and row['capture_failed'] is False
                   for row in snapshot['unexpected_errors'])
        assert snapshot['native'] == []
        assert [row['status'] for row in snapshot['http']] == [503] * 18
        assert 'PRIVATE_SENTINEL' not in json.dumps(snapshot)
        snapshot['unexpected_errors'].clear()
        assert len(app.snapshot()['unexpected_errors']) == 16


def test_http_application_observer_keeps_native_code_and_original_failure_assertion(tmp_path, monkeypatch):
    from security.store import SecurityStore
    from test_local_ai_application import application

    fixture = inspect.unwrap(application)(tmp_path, monkeypatch)
    app = next(fixture)
    def native_failure(*args, **kwargs):
        with sqlite3.connect(':memory:') as db:
            db.execute('PRAGMA query_only=ON')
            db.execute('CREATE TABLE PRIVATE_SENTINEL (value)')

    monkeypatch.setattr(SecurityStore, 'authenticate', native_failure)
    try:
        code, payload = app.client.call('GET', '/ai/status')
        assert code == 503 and payload['error'] == 'Service unavailable'
        with pytest.raises(AssertionError) as caught:
            next(fixture)
        diagnostic = str(caught.value)
        assert "'sqlite_errorcode': 8" in diagnostic
        assert "'sqlite_errorname': 'SQLITE_READONLY'" in diagnostic
        assert 'PRIVATE_SENTINEL' not in diagnostic
    finally:
        fixture.close()


def test_ci_local_ai_evidence_crosses_environment_guard_and_remains_exclusive(tmp_path):
    import os
    from pathlib import Path
    import subprocess
    import sys
    import yaml

    root = Path(__file__).resolve().parents[1]
    jobs = yaml.safe_load((root / '.github/workflows/ci.yml').read_text())['jobs']
    assert 'relationship-coverage' in jobs
    steps = jobs['unit']['steps'] + jobs['relationship-coverage']['steps']
    expected = {'Canonical unit tests (loopback only)': 'artifacts/unit-local-ai-app',
                'Relationship coverage floor (loopback only)': 'artifacts/coverage-local-ai-app'}
    selected = [step for step in steps if step.get('name') in expected]
    assert len(selected) == 2
    assert {step['env'].get('UI_APP_EVIDENCE') for step in selected} == set(expected.values())
    for name in ('unit', 'relationship-coverage'):
        upload = next(step for step in jobs[name]['steps']
                      if step.get('uses', '').startswith('actions/upload-artifact@'))
        assert upload['if'] == 'always()' and upload['with']['path'] == 'artifacts/'
    # Exercise the YAML shell, actual environment-allowlist prefix and GNU make.
    # The outer test launcher owns the kernel netns: nested sudo/unshare is not
    # available on every runner after the ordinary wrapper drops privileges.
    wrapper = (root / 'scripts/ci/loopback_only.sh').read_text()
    prefix, boundary, _ = wrapper.partition('\nif /usr/bin/unshare')
    assert boundary
    (tmp_path / 'scripts/ci').mkdir(parents=True)
    (tmp_path / 'scripts/ci/loopback_only.sh').write_text(
        prefix + '\nexec /usr/bin/env -i "${clean_env[@]}" "$@"\n')
    (tmp_path / 'artifacts').mkdir()
    (tmp_path / 'home').mkdir()
    (tmp_path / 'tmp').mkdir()
    (tmp_path / 'Makefile').write_text('test botnet-coverage:\n\t@$(PYTHON) emit.py\n')
    (tmp_path / 'emit.py').write_text(
        'import json, os\nfrom pathlib import Path\n'
        'output = Path(os.environ["UI_APP_EVIDENCE"]) / "fixture"\n'
        'output.mkdir(parents=True, exist_ok=False)\n'
        '(output / "server.json").write_text(json.dumps({\n'
        '    "evidence": os.environ["UI_APP_EVIDENCE"],\n'
        '    "secret_present": "LOCAL_AI_DIAGNOSTIC_SECRET" in os.environ}))\n')
    for step in selected:
        env = {'PATH': os.defpath, 'HOME': str(tmp_path / 'home'), 'LANG': 'C.UTF-8',
               'TMPDIR': str(tmp_path / 'tmp'), 'PYTHON': sys.executable,
               'LOCAL_AI_DIAGNOSTIC_SECRET': 'PRIVATE_SENTINEL', **step['env']}
        command = ['bash', '-e', '-o', 'pipefail', '-c', step['run']]
        result = subprocess.run(command, cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30)
        assert result.returncode == 0, result.stdout + result.stderr
        output = tmp_path / expected[step['name']] / 'fixture' / 'server.json'
        before = output.read_bytes()
        assert json.loads(before) == {'evidence': expected[step['name']], 'secret_present': False}
        stale = subprocess.run(command, cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30)
        assert stale.returncode != 0 and 'FileExistsError' in stale.stdout + stale.stderr
        assert output.read_bytes() == before
