"""Actual Chromium initial Load: native no-progress refusal, never a mocked 503.

Both native Builder phases are characterized. This does not reproduce the
historical hosted schedule or cover explicit-Load/reload refusal/draft retention.
"""
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
import threading

import pytest

from ai_settings_load_refusal import SettingsLoadPrivacyRefusal
from ai_settings_readiness import SettingsReadiness
from test_ai_settings_api import app as app
from test_ai_settings_readiness import peer_locks
from test_local_ai_openai_provider import no_proxy as no_proxy, peer


ROOT = Path(__file__).resolve().parents[1]


def _no_effects(app):
    service = app.handler.local_ai
    assert app.config['config_revision'] == 0
    assert app.config.get('_config_revision', 0) == 0
    assert 'local_ai' not in app.config
    assert not Path(app.core.service.config_path).exists()
    assert app.core.service.local_ai is service
    assert service._generation == 0
    assert service.runtime() == {'applied': True, 'state': 'disabled'}
    assert service._provider is service._resolver is None
    assert service._worker is service._maintenance_worker is None
    assert not service._jobs and not service._queue and not service._users
    assert not service._preparing and not service._retirements and service._active is None
    assert not app.native_requests
    state = app.store.llm_provider_state()
    assert state['blocked'] is False and state['job_id'] is None and state['outcome'] == 'absent'


@pytest.mark.parametrize('phase', ['initial', 'final'])
def test_actual_ai_settings_load_refusal_browser(app, tmp_path, phase):
    from http_api import ai_settings, local_ai
    from local_ai import privacy
    from security import derived_redaction as native

    originals = (ai_settings.encode_receipt, privacy.Builder, native.Builder.walk_locked, local_ai._write)
    model, service = app.core.service.read_model, app.handler.local_ai
    capture = model._capture
    owners = (model, model._thread, model._condition, service, service._condition)
    _no_effects(app)
    stack = ExitStack()
    server = thread = readiness = refusal = None
    primary = None
    observer_failed = threading.Event()
    try:
        def forbidden(sock, stop):
            raise AssertionError('Load cannot contact a compatible provider')

        url, requests = stack.enter_context(peer(forbidden))
        # This private patch owner MUST surround readiness's encode wrapper.
        # No global settings_evidence decorator may restore over retained hooks.
        refusal = stack.enter_context(SettingsLoadPrivacyRefusal(app, phase))
        readiness = stack.enter_context(SettingsReadiness(app))
        ready = readiness  # Nonoptional binding captured by the private HTTP callbacks.

        class Observer(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def setup(self):
                self.request.settimeout(10)
                super().setup()

            def reply(self, state, status=200):
                wire = json.dumps(state, separators=(',', ':')).encode()
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(wire)))
                self.end_headers()
                self.wfile.write(wire)

            def failed(self):
                observer_failed.set()
                try:
                    ready.end()
                except BaseException:
                    pass
                try:
                    self.reply({'failures': ['observer_failed']}, 500)
                except BaseException:
                    pass

            def do_GET(self):
                try:
                    assert self.path == '/'
                    refusal.assert_refused()
                    _no_effects(app)
                    assert not requests
                    self.reply({'revision': app.config['config_revision'],
                                'config_absent': not Path(app.core.service.config_path).exists(),
                                'compatible_calls': len(requests), 'native_calls': len(app.native_requests),
                                'jobs': len(service._jobs), 'response': refusal.response})
                except BaseException:
                    self.failed()

            def do_POST(self):
                try:
                    assert self.path in ('/settings/begin', '/settings/end')
                    if self.path == '/settings/begin':
                        assert ready.snapshot()['begun'] == 0
                        state = ready.begin()
                        assert peer_locks(app) == [True, True, True]
                    else:
                        # Observe retirement while the original background owner
                        # is still parked; end releases that very same callback.
                        refusal.assert_refused()
                        assert peer_locks(app) == [True, True, True]
                        state = ready.end()
                    self.reply(state)
                except BaseException:
                    self.failed()

        class ObserverServer(ThreadingHTTPServer):
            daemon_threads = False
            block_on_close = True

            def handle_error(self, request, client_address):
                observer_failed.set()  # Never log request or exception prose.

        server = ObserverServer(('127.0.0.1', 0), Observer)
        thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .01})
        thread.start()
        with ready.browser_cpu_scope():
            result = subprocess.run(['node', 'tests/ai_settings_load_refusal_browser.js',
                                     f'http://127.0.0.1:{app.client.port}',
                                     f'http://127.0.0.1:{server.server_port}', url + '/v1',
                                     phase, str(tmp_path)], cwd=ROOT,
                                    capture_output=True, text=True, timeout=100)
            # tmp_path is not uploaded by CI. Keep the bounded native counters in
            # JUnit too, so an earlier refusal cannot be mistaken for this control.
            assert result.returncode == 0, (
                f'actual Chromium Load refusal acceptance failed: observer_failed={observer_failed.is_set()} '
                f'builders={refusal.record["builders"]} fired={refusal.record["fired"]} '
                f'waits={refusal.record["waits"]} writes={refusal.record["writes"]}'
            )
        assert not observer_failed.is_set(), 'private Load observer failed'
        receipt = json.loads((tmp_path / 'load-refusal-browser.json').read_text())
        assert receipt == {
            'scope': 'native-get-no-progress-initial-load-characterization', 'phase': phase,
            'settings_schedule': 'controlled-strict-refusal', 'read_scopes': 1,
            'settings_gets': 1, 'settings_posts': 0, 'other_settings': 0,
            'get_503s': 1, 'other_responses': 0, 'job_posts': 0, 'provider_requests': 0,
            'page_errors': 0, 'context_closed': True, 'browser_closed': True,
            'passed': True, 'failure_stage': None,
        }
        refusal.assert_refused()
        _no_effects(app)
        assert not requests
        state = readiness.snapshot()
        assert state['begun'] == state['resumed'] == state['request_count'] == 1
        assert state['bindings_unchanged'] and not state['model_parked'] and not state['failures']
        assert state['requests'] == [{'scope': 1, 'operation': 'load',
                                      'model_parked': True, 'bindings_unchanged': True}]
        assert owners == (app.core.service.read_model, model._thread, model._condition,
                          app.handler.local_ai, service._condition)
    except BaseException as error:
        primary = error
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

        def joined():
            assert thread is not None
            thread.join(5)
            assert not thread.is_alive(), 'private Load observer did not retire'

        # Stop/join private HTTP handlers before restoring their callbacks.
        if server is not None:
            if thread is not None and thread.is_alive():
                cleanup(server.shutdown)
            cleanup(server.server_close)
        if thread is not None and thread.ident is not None:
            cleanup(joined)
        cleanup(lambda: stack.__exit__(type(primary) if primary is not None else None,
                                       primary, primary.__traceback__ if primary is not None else None))
        if refusal is not None:
            cleanup(lambda: (tmp_path / 'load-refusal-server.json').write_text(
                json.dumps({'record': refusal.record, 'response': refusal.response}, indent=2)))
        if first_error is not None:
            if primary is None:
                raise first_error
            note = getattr(primary, 'add_note', None)
            if note is not None:
                try:
                    note('secondary Load refusal cleanup failure; primary preserved')
                except BaseException:
                    pass
    assert refusal is not None
    assert refusal.record['cleanup'] == 'RESTORED'
    assert originals == (ai_settings.encode_receipt, privacy.Builder, native.Builder.walk_locked, local_ai._write)
    assert model._capture is capture and model._thread.is_alive()
    assert peer_locks(app) == [True, True, True]
    assert not observer_failed.is_set()
