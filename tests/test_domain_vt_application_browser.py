"""Authenticated shipped browser -> real VT job owner -> controlled provider."""
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import threading

from test_domain_vt_http import vt_app as vt_app

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ('dns_frontend.html', 'dns_frontend.js', 'domain_verify_vt.js', 'auth_frontend.js',
           'static/history_view.js', 'static/domain_verify_view.js',
           'ui_target_identity.js',
           'ui_query_results.js',
           'static/relationship_map.js',
           'static/relationship_graph.js',
           'http_server.py', 'http_api_handlers.py', 'http_api/domain_precheck.py',
           'http_api/domain_vt_plan.py', 'http_api/domain_vt_jobs.py', 'http_api/domain_vt_http.py',
           'security/http.py', 'security/policy.py', 'http_api/rest.py', 'vt_lookup.py',
           'tests/test_domain_vt_http.py', 'tests/test_domain_vt_application_browser.py',
           'tests/domain_vt_application_browser.js')


def test_actual_domain_verify_browser_progress_and_add_before_vt(vt_app, tmp_path):
    app = vt_app
    before = {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    (tmp_path / 'sources.json').write_text(json.dumps(before, indent=2))

    class Control(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            data = {'provider_calls': len(app.calls), 'provider_returned': app.returned.is_set(),
                    'domains': [row['name'] for row in app.config.get('domains', [])]}
            wire = json.dumps(data).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(wire)))
            self.end_headers()
            self.wfile.write(wire)

        def do_POST(self):
            if self.path == '/release':
                app.release.set()
            elif self.path == '/arm':
                app.release.clear()
                app.entered.clear()
                app.returned.clear()
            else:
                self.send_error(404)
                return
            self.do_GET()

    control = ThreadingHTTPServer(('127.0.0.1', 0), Control)
    worker = threading.Thread(target=control.serve_forever)
    worker.start()
    try:
        result = subprocess.run(['node', 'tests/domain_vt_application_browser.js',
                                 f'http://127.0.0.1:{app.client.port}',
                                 f'http://127.0.0.1:{control.server_port}', str(tmp_path)],
                                cwd=ROOT, env=dict(os.environ), capture_output=True, text=True, timeout=80)
        (tmp_path / 'stdout.txt').write_text(result.stdout)
        (tmp_path / 'stderr.txt').write_text(result.stderr)
        assert result.returncode == 0, result.stdout + result.stderr
        receipt = json.loads((tmp_path / 'browser.json').read_text())
        assert receipt['scope'] == 'real-authenticated-app-and-worker-controlled-provider'
        assert receipt['page_errors'] == []
        assert receipt['dns_visible_before_vt'] and receipt['saved_before_vt']
        assert receipt['zero_result_visible'] and receipt['cleared_result_not_revived']
        assert receipt['create_posts'] == 2 and receipt['cancel_posts'] == 1
        assert app.calls == ['8.8.8.8', '8.8.8.8']
        persisted = json.loads(app.config_path.read_text())
        assert any(row['name'] == 'native-vt.test' for row in persisted['domains'])
    finally:
        app.release.set()
        control.shutdown()
        control.server_close()
        worker.join(5)
        assert not worker.is_alive()
    assert {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES} == before
