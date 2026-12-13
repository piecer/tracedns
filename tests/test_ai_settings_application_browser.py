"""Unintercepted authenticated UI -> settings -> compatible/native peers -> result."""
import json
from contextlib import nullcontext
import os
from pathlib import Path
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from test_ai_settings_api import app as app_fixture
from local_ai_privacy_diagnostics import settings_evidence
from ai_settings_readiness import SettingsReadiness
from test_local_ai_openai_provider import KEY, envelope, no_proxy as no_proxy, peer, response

app = app_fixture
ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize('scenario', ['delivery-en', 'delivery-ko', 'decoder', 'auth-error',
                                     'request-error', 'rate-error', 'uncertain', 'reconfigure'])
@settings_evidence
def test_actual_ai_settings_application_browser(app, tmp_path, scenario):
    upstream = {'auth-error': 401, 'request-error': 400, 'rate-error': 429, 'uncertain': 500}.get(scenario, 200)

    def answer(sock, stop):
        from local_ai import openai_provider, resolver
        assert Path(openai_provider.__file__).resolve() == ROOT / 'local_ai/openai_provider.py'
        assert Path(resolver.__file__).resolve() == ROOT / 'local_ai/resolver.py'
        message = json.loads(requests[-1]['body'])
        assert [m['role'] for m in message['messages']] == ['system', 'user']
        assert message['stream'] is False and message['store'] is False and message['n'] == 1
        schema = json.loads(message['messages'][0]['content'].split('\nRequired JSON Schema: ', 1)[1])
        props = schema.get('oneOf', [schema])[0]['properties']
        value = {k: props[k]['const'] for k in ('version', 'kind', 'language', 'snapshot_digest')}
        if value['kind'] == 'decoder_suggest':
            value.update(candidates=[{'steps': [{'op': 'base64'}, {'op': 'ascii'}]}], insufficient_reason=None)
            assert 'MTk4LjUxLjEwMC4xNw==' not in message['messages'][1]['content']
        else:
            value.update(summary=[{'text': '보존된 근거를 확인하세요.' if value['language'] == 'ko'
                                   else 'Inspect retained evidence.', 'evidence_ids': ['e1']}],
                         counterpoints=[], limitations=[], next_checks=[])
        reply = envelope(json.dumps(value))
        reply['choices'][0]['message'].update(annotations=[], audio=None, function_call=None, tool_calls=[])
        if scenario.startswith('delivery'):
            reply.pop('usage')  # Missing observations must not become invented zero counters.
        sock.sendall(response(reply if upstream == 200 else b'SYNTHETIC upstream failure', upstream))

    # Explicit native characterization selects this test's [auth-error] node
    # with AI_SETTINGS_NATIVE_SCHEDULE=1; it is not an extra default CI case.
    controlled = scenario != 'body-retirement' and os.environ.get('AI_SETTINGS_NATIVE_SCHEDULE') != '1'
    with peer(answer) as (url, requests), (SettingsReadiness(app) if controlled else nullcontext()) as readiness:
        observer_failures = []
        class Observer(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                body = json.dumps({'compatible_calls': len(requests), 'native_calls': len(app.native_requests),
                                   'revision': app.config['config_revision'],
                                   'custom_names': [x['name'] for x in app.config.get('custom_decoders', [])],
                                   'blocked': app.store.llm_provider_state()['blocked']}).encode()
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                try:
                    assert readiness is not None
                    assert self.path in ('/settings/begin', '/settings/end')
                    state = readiness.begin() if self.path.endswith('/begin') else readiness.end()
                    body = json.dumps(state).encode()
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Content-Length', str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except Exception:
                    observer_failures.append('settings_readiness_observer_failed')
                    if readiness is not None:
                        readiness.end()
                    self.send_error(500)

        observer = ThreadingHTTPServer(('127.0.0.1', 0), Observer)
        thread = None
        primary = False
        try:
            thread = threading.Thread(target=observer.serve_forever)
            thread.start()
            with readiness.browser_cpu_scope() if readiness is not None else nullcontext():
                result = subprocess.run(['node', 'tests/ai_settings_application_browser.js',
                                         f'http://127.0.0.1:{app.client.port}',
                                         f'http://127.0.0.1:{observer.server_port}', url + '/v1',
                                         scenario, str(tmp_path)], cwd=ROOT,
                                        env={**os.environ, 'AI_TEST_NATIVE_SETTINGS': json.dumps(app.native)},
                                        capture_output=True, text=True, timeout=100)
                assert result.returncode == 0, result.stdout + result.stderr
            receipt = json.loads((tmp_path / 'acceptance.json').read_text())
            assert receipt['scope'] == 'authenticated-real-api-controlled-provider'
            assert receipt['scenario'] == scenario
            assert receipt['page_errors'] == []
            assert not observer_failures
            if scenario == 'body-retirement':
                assert receipt['settings_schedule'] == 'status-only'
                assert receipt['settings_gets'] == receipt['settings_posts'] == receipt['read_scopes'] == 0
                assert receipt['job_posts'] == receipt['observed']['revision'] == 0
                assert not requests and not app.native_requests
                return
            assert receipt['settings_schedule'] == ('controlled-success-precondition' if controlled else 'native-unarranged')
            assert receipt['settings_gets'] == 3
            assert receipt['read_scopes'] == (3 if controlled else 0)
            assert receipt['settings_posts'] == (3 if scenario == 'reconfigure' else
                                                 2 if scenario in ('auth-error', 'request-error', 'rate-error', 'uncertain') else 1)
            if scenario == 'decoder':
                # Only this end-to-end scenario submits a decoder job and
                # registers the result. Catalog readiness stops at the draft.
                assert receipt['job_posts'] == 1
                assert receipt['observed']['compatible_calls'] == 1 and receipt['observed']['native_calls'] == 0
                assert receipt['observed']['revision'] == 2
                assert receipt['observed']['custom_names'] == ['compatible_manual']
            if readiness is not None:
                state = readiness.snapshot()
                assert state['begun'] == state['resumed'] == receipt['read_scopes'] + receipt['settings_posts']
                assert state['bindings_unchanged'] and not state['model_parked'] and not state['failures']
                expected = [(1, 'load'), (2, 'save_commit'), (2, 'save_response'),
                            (3, 'load'), (4, 'load')]
                for scope in range(5, 4 + receipt['settings_posts']):
                    expected.extend([(scope, 'save_commit'), (scope, 'save_response')])
                assert state['request_count'] == len(expected)
                assert state['requests'] == [
                    {'scope': scope, 'operation': operation,
                     'model_parked': True, 'bindings_unchanged': True}
                    for scope, operation in expected
                ]
                (tmp_path / 'readiness.json').write_text(json.dumps(state, indent=2))
            assert requests and requests[0]['headers']['Authorization'] == 'Bearer ' + KEY
            assert all(KEY not in row['body'].decode() for row in requests)
            if scenario == 'reconfigure':
                assert len(requests) == 2 and 'Authorization' not in requests[-1]['headers']
                assert [x['path'] for x in app.native_requests] == ['/api/tags', '/api/chat']
            else:
                assert len(requests) == 1 and not app.native_requests
            assert app.store.llm_provider_state()['blocked'] is (scenario == 'uncertain')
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
            def joined():
                thread.join(5)
                assert not thread.is_alive()
            if readiness is not None:
                cleanup(readiness.end)
            if thread is not None and thread.is_alive():
                cleanup(observer.shutdown)
            cleanup(observer.server_close)
            if thread is not None and thread.ident is not None:
                cleanup(joined)
            if first_error is not None and not primary:
                raise first_error


@pytest.mark.parametrize('scenario', ['initial', 'final', 'final-key'])
@settings_evidence
def test_actual_ai_settings_privacy_refusal_browser(app, tmp_path, scenario):
    """Committed rev1 + native 503/unknown UI, never a successful-save oracle."""
    from ai_settings_readiness import SettingsPrivacyRefusal

    def forbidden(sock, stop):
        raise AssertionError('settings Save must not contact a provider')

    with (peer(forbidden) as (url, requests), SettingsReadiness(app) as readiness,
          SettingsPrivacyRefusal(app, scenario) as refusal):
        failures = []

        class Observer(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, state):
                wire = json.dumps(state).encode()
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(wire)))
                self.end_headers()
                self.wfile.write(wire)

            def do_GET(self):
                assert refusal.response_written.wait(5)
                self.reply({'revision': app.config['config_revision'], 'compatible_calls': len(requests),
                            'native_calls': len(app.native_requests), 'jobs': len(app.handler.local_ai._jobs),
                            'response': refusal.response})

            def do_POST(self):
                try:
                    assert self.path in ('/settings/begin', '/settings/end')
                    self.reply(readiness.begin() if self.path.endswith('/begin') else readiness.end())
                except Exception:
                    failures.append('observer_failed')
                    readiness.end()
                    self.send_error(500)

        server = ThreadingHTTPServer(('127.0.0.1', 0), Observer)
        thread = threading.Thread(target=server.serve_forever)
        started = False
        try:
            thread.start()
            started = True
            with readiness.browser_cpu_scope():
                result = subprocess.run(['node', 'tests/ai_settings_privacy_refusal_browser.js',
                                         f'http://127.0.0.1:{app.client.port}',
                                         f'http://127.0.0.1:{server.server_port}', url + '/v1',
                                         scenario, str(tmp_path)], cwd=ROOT,
                                        capture_output=True, text=True, timeout=100)
                assert result.returncode == 0, result.stdout + result.stderr
            assert not failures
            receipt = json.loads((tmp_path / 'refusal.json').read_text())
            assert receipt == {'scope': 'native-strict-refusal-controlled-clock-pause', 'phase': scenario,
                               'settings_gets': 1, 'read_scopes': 1,
                               'settings_posts': 1, 'page_errors': [], 'context_closed': True, 'browser_closed': True}
            assert app.config['config_revision'] == 1
            persisted = json.loads(Path(app.core.service.config_path).read_text())
            assert persisted['config_revision'] == 1 and persisted['local_ai']['api_key'] == KEY
            assert app.handler.local_ai is app.core.service.local_ai
            assert not requests and not app.native_requests and not app.handler.local_ai._jobs
            refusal.assert_refused()
            state = readiness.snapshot()
            assert state['begun'] == state['resumed'] == receipt['read_scopes'] + receipt['settings_posts']
            assert state['bindings_unchanged'] and not state['model_parked'] and not state['failures']
            assert state['request_count'] == 3
            assert state['requests'] == [
                {'scope': scope, 'operation': operation,
                 'model_parked': True, 'bindings_unchanged': True}
                for scope, operation in ((1, 'load'), (2, 'save_commit'), (2, 'save_response'))
            ]
            (tmp_path / 'readiness.json').write_text(json.dumps(state, indent=2))
            (tmp_path / 'refusal-server.json').write_text(json.dumps(refusal.record, indent=2))
        finally:
            try:
                readiness.end()
            finally:
                if started:
                    server.shutdown()
                server.server_close()
                if started:
                    thread.join(5)
                    assert not thread.is_alive()
