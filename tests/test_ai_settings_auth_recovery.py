"""Real auth recovery must restore explicit Load, not load or save a draft."""
import importlib
import json
from pathlib import Path
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from ai_settings_readiness import SettingsReadiness
from ai_settings_ui_fixture import produce
from test_ai_settings_api import app as app

ROOT = Path(__file__).resolve().parents[1]
BROWSER = Path(__file__).with_name('ai_settings_auth_recovery_browser.js')


def test_ai_settings_auth_recovery(app, tmp_path):
    origins = {}
    for name in ('http_server', 'http_api_handlers', 'http_api.ai_settings',
                 'local_ai.service', 'security.http', 'security.store'):
        source = Path(importlib.import_module(name).__file__).resolve()
        assert source == ROOT / (name.replace('.', '/') + '.py')
        origins[name] = str(source)
    with SettingsReadiness(app) as readiness:
        observer_failures = set()

        class Observer(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_POST(self):
                try:
                    assert self.path in ('/settings/begin', '/settings/end')
                    state = readiness.begin() if self.path.endswith('/begin') else readiness.end()
                    body = json.dumps(state).encode()
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Content-Length', str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except BaseException:
                    # Closed, bounded codes only; even failed release/error
                    # writes must not escape an observer request thread.
                    observer_failures.add('settings_readiness_observer_failed')
                    try:
                        readiness.end()
                    except BaseException:
                        observer_failures.add('settings_readiness_release_failed')
                    try:
                        self.send_error(500)
                    except BaseException:
                        observer_failures.add('settings_readiness_error_response_failed')

        thread = None
        primary = False
        observer = ThreadingHTTPServer(('127.0.0.1', 0), Observer)
        try:
            # server_close must join request handlers before readiness retires.
            observer.daemon_threads = False
            thread = threading.Thread(target=observer.serve_forever)
            thread.start()
            command = ['node', str(BROWSER), 'browser', str(ROOT),
                       f'http://127.0.0.1:{app.client.port}', str(tmp_path),
                       f'http://127.0.0.1:{observer.server_port}']
            with readiness.browser_cpu_scope():
                result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=80)
                (tmp_path / 'execution.json').write_text(json.dumps({
                    'command': command, 'exit': result.returncode, 'origins': origins,
                    'stdout': result.stdout, 'stderr': result.stderr,
                }, indent=2))
                assert result.returncode == 0, result.stdout + result.stderr
            assert not observer_failures, sorted(observer_failures)
            state = readiness.snapshot()
            assert state['begun'] == state['resumed'] == 2
            assert state['bindings_unchanged'] and not state['model_parked'] and not state['failures']
            assert state['request_count'] == 2
            assert state['requests'] == [
                {'scope': scope, 'operation': 'load',
                 'model_parked': True, 'bindings_unchanged': True}
                for scope in (1, 2)
            ]
            (tmp_path / 'readiness.json').write_text(json.dumps(state, indent=2))
            assert app.config['config_revision'] == 0
            assert not Path(app.core.service.config_path).exists()
            assert not app.native_requests
            assert not app.handler.local_ai._jobs
            assert app.handler.local_ai._worker is app.handler.local_ai._maintenance_worker is None
        except BaseException:
            primary = True
            raise
        finally:
            first_error = None

            def cleanup(call):
                nonlocal first_error
                try:
                    call()
                except BaseException as error:
                    if first_error is None:
                        first_error = error

            def shutdown():
                if thread is not None and thread.is_alive():
                    observer.shutdown()

            def joined():
                if thread is not None and thread.ident is not None:
                    thread.join(5)
                    assert not thread.is_alive()

            def observed():
                assert not observer_failures, sorted(observer_failures)

            cleanup(readiness.end)
            cleanup(shutdown)
            cleanup(observer.server_close)
            cleanup(joined)
            cleanup(observed)
            if first_error is not None and not primary:
                raise first_error


def test_ai_settings_auth_readiness_subscribers():
    result = subprocess.run(['node', str(BROWSER), 'subscribers', str(ROOT)],
                            cwd=ROOT, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize('owner', ['viewer', 'operator', 'unknown', 'password',
                                  'invalidated', 'logout', 'retired', 'disconnected',
                                  'draft-pending-save', 'malformed-receipt'])
def test_ai_settings_recovery_owner_fences(owner):
    """Imported shipped factory, controlled auth events, real pure receipt producer."""
    stored = {'enabled': False, 'provider': 'openai_compatible',
              'base_url': 'http://127.0.0.1:9/v1', 'model': 'fixture-model',
              'endpoint_policy': 'loopback', 'api_key': 'SYNTHETIC-RECOVERY-SAVED'}
    submitted = {**stored, 'model': 'submitted-model', 'api_key': 'SYNTHETIC-RECOVERY-A'}
    receipts = {'get': json.loads(produce({'stored': stored, 'revision': 7})['wire']),
                'post': json.loads(produce({'stored': stored, 'revision': 7,
                                           'patch': submitted})['wire'])}
    result = subprocess.run(['node', str(BROWSER), 'owner-' + owner, str(ROOT)],
                            input=json.dumps(receipts), cwd=ROOT,
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
