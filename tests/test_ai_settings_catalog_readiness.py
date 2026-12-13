"""Authenticated catalog-to-draft readiness, separate from decoder job acceptance.

Gate a genuine Response until the startup null read or the explicit Reload
completion wait. Neither schedule depends on a settings save or a provider.
"""
import json
from pathlib import Path
import subprocess

import pytest

import test_ai_settings_application_browser as acceptance
from local_ai_privacy_diagnostics import settings_evidence

app = acceptance.app
ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize('scenario', ['startup', 'reload'])
@settings_evidence
def test_decoder_waits_for_catalog_application(app, tmp_path, scenario):
    evidence = tmp_path / 'catalog-readiness.json'
    result = subprocess.run(['node', 'tests/ai_settings_catalog_readiness_browser.cjs',
                             f'http://127.0.0.1:{app.client.port}', scenario, str(evidence)],
                            cwd=ROOT, capture_output=True, text=True, timeout=100)
    assert result.returncode == 0, result.stdout + result.stderr

    # The gated checks stop at draft editing; only the separate decoder E2E
    # configures a provider, submits a job and registers a decoder.
    assert app.config['config_revision'] == 0
    assert not Path(app.core.service.config_path).exists()
    assert not app.native_requests and not app.handler.local_ai._jobs
    assert app.handler.local_ai.runtime() == {'applied': True, 'state': 'disabled'}
    report = json.loads(evidence.read_text())
    assert report['scope'] == 'authenticated-catalog-draft-only'
    assert report['mode'] == scenario
    assert report['context_closed'] is True and report['browser_closed'] is True
    assert report['page_errors'] == 0
    assert report['http'] == {'login_ok': 1, 'catalog_gets': 2, 'catalog_ok': 2,
                              'other_decoder_requests': 0, 'ai_requests': 0, 'off_origin': 0}
    page = report['page']
    assert page['dropped'] == 0
    events = page['events']

    def one(label):
        rows = [event for event in events if event['label'] == label]
        assert len(rows) == 1, (label, rows)
        return rows[0]

    def position(label):
        return events.index(one(label))

    response = one('real-response-held')
    assert response['status'] == 200 and response['nativeResponse'] is True
    assert response['held'] is True and response['released'] is False
    assert response['panel'] is False
    release = one('release')
    assert release['panel'] is False
    assert position('real-response-held') < position('release')
    if scenario == 'startup':
        assert response['revision'] is None
        assert release['startupDone'] is False
        assert position('startup-read-null') < position('release') < position('startup-done')
    else:
        assert response['revision'] == 0 and response['startupDone'] is True
        assert release['reloadDone'] is False
        assert one('completion-wait')['markerPresent'] is False
        assert position('completion-wait') < position('release') < position('reload-done')
    assert position('startup-done') < position('reload-attempt') < position('reload-start')
    assert position('reload-done') < position('handler-completed') < position('draft-attempt')
    assert position('draft-attempt') < position('panel-attempt') < position('before-add') < position('after-add')
    applies = [event for event in events if event['label'] == 'catalog-applied']
    assert [event['revision'] for event in applies] == [0, 0]
    assert position('startup-start') < events.index(applies[0]) < position('startup-done')
    assert position('reload-start') < events.index(applies[1]) < position('reload-done')
    assert position('release') < events.index(applies[0 if scenario == 'startup' else 1])
    assert applies[1]['sameRevision'] is True and applies[1]['sameCatalog'] is True
    assert one('before-add')['panel'] is True and one('before-add')['samples'] == 1
    assert one('after-add')['panel'] is True and one('after-add')['samples'] == 2
    assert page['final']['reads'] == 2 and page['final']['revision'] == 0
    assert page['final']['panel'] is True and page['final']['samples'] == 2


def test_decoder_success_path_reports_the_real_failed_envelope(app, tmp_path, monkeypatch):
    # A real HTTP 401 from the existing peer must yield a real audited failed
    # job. Do not inject a job envelope or weaken run() for intentional errors.
    response = acceptance.response
    sent = []

    def unauthorized(body, status=200, headers=None):
        assert status == 200
        sent.append(401)
        return response(b'SYNTHETIC upstream authentication failure', 401, headers)

    monkeypatch.setattr(acceptance, 'response', unauthorized)
    with pytest.raises(AssertionError, match='expected audited completed job') as failure:
        acceptance.test_actual_ai_settings_application_browser(app, tmp_path, 'decoder')
    assert sent == [401]
    message = str(failure.value)
    assert 'provider_auth_failed' in message and "status: 'failed'" in message
    assert 'result_present: false' in message
    assert 'expect(locator).toHaveText' not in message, 'reject the envelope before waiting for success UI'
