"""Real authenticated decoder UI: strict initial privacy refusal, no admission."""
import inspect
import json
import os
from pathlib import Path
import subprocess

from local_ai_app_fixture import application
from test_local_ai_app_browser import ROOT, source_manifest
from test_local_ai_initial_admission_refusal import assert_refusal_receipt


def test_initial_decoder_privacy_refusal_browser(tmp_path, monkeypatch):
    assert 'initial_privacy_refusal' in inspect.signature(application).parameters, (
        'application fixture needs explicit initial decoder refusal ownership')
    required = {'tests/local_ai_initial_admission_refusal.py',
                'tests/test_local_ai_initial_admission_refusal.py',
                'tests/test_local_ai_initial_admission_refusal_browser.py'}
    before = source_manifest()
    assert required <= set(before), sorted(required - set(before))
    output = Path(os.environ.get('UI_APP_EVIDENCE', str(tmp_path / 'evidence'))) / 'initial-privacy-refusal'
    output.mkdir(parents=True, exist_ok=False)
    (output / 'sources.json').write_text(json.dumps(before, indent=2))
    app = None
    primary = None
    try:
        with application(tmp_path / 'app', monkeypatch, history_schedule=True,
                         initial_privacy_refusal=True) as app:
            command = ['node', str(ROOT / 'tests/local_ai_app_browser.js'),
                       app.origin, app.control, str(output), 'initial-privacy-refusal', 'controlled']
            result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=100)
            (output / 'stdout.txt').write_text(result.stdout)
            (output / 'stderr.txt').write_text(result.stderr)
            (output / 'execution.json').write_text(json.dumps({
                'command': command, 'returncode': result.returncode,
                'scope': 'Real decoder admission; native initial slice refusal; no provider or job',
            }, indent=2))
            state = app.snapshot()
            (output / 'server.json').write_text(json.dumps(state, indent=2))
            assert result.returncode == 0, result.stdout + result.stderr
            browser = json.loads((output / 'browser.json').read_text())
            assert browser['passed'] and browser['errors'] == []
            assert browser['selection'] == 'initial-privacy-refusal'
            creates = [row for row in state['http'] if row['method'] == 'POST' and row['path'] == '/ai/jobs']
            assert creates == [{'method': 'POST', 'path': '/ai/jobs', 'status': 503}]
            assert state['native'] == [] and state['native_entered'] == state['audit_entered'] == 0
            assert state['interlock'] == {'blocked': False, 'job_id': None, 'outcome': 'absent'}
            assert state['config']['config_revision'] == 0
            app.initial_privacy_refusal.assert_refused()
            assert_refusal_receipt(app.initial_privacy_refusal)
            assert state['initial_privacy_refusal'] == app.initial_privacy_refusal.snapshot()
            assert state['history_privacy'] is None
        assert app.cleanup['initial_privacy_refusal']['cleanup'] == 'RESTORED'
        assert app.cleanup['initial_privacy_refusal']['failures'] == []
        assert app.cleanup['remaining_owned_threads'] == [] and app.cleanup['native_peer_retired']
        assert app.cleanup['history_callbacks_resumed'] and app.cleanup['decoder_child'] is None
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            if app is not None:
                (output / 'cleanup.json').write_text(json.dumps(app.cleanup, indent=2))
            assert source_manifest() == before, 'executed source must remain frozen'
        except BaseException as error:
            if primary is None:
                raise
            note = getattr(primary, 'add_note', None)
            if note is not None:
                note('secondary refusal evidence failure: ' + type(error).__name__)
