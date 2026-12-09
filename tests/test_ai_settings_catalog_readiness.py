"""Event-gated real catalog reads through the actual settings browser scenario.

The preload gates a genuine Response, not a route/body/revision stub. Startup
is released after a real null revision read; explicit Reload after the native
completion assertion starts waiting. Neither schedule depends on later edits.
"""
import json
from pathlib import Path

import pytest

import test_ai_settings_application_browser as acceptance

app = acceptance.app
ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize('held', ['startup', 'reload'])
def test_decoder_waits_for_catalog_application(app, tmp_path, monkeypatch, held):
    evidence = tmp_path / 'catalog-readiness.json'
    monkeypatch.setenv('NODE_OPTIONS', '--require=' + str(ROOT / 'tests/ai_settings_catalog_readiness_browser.cjs'))
    monkeypatch.setenv('AI_CATALOG_GATE', held)
    monkeypatch.setenv('AI_CATALOG_EVIDENCE', str(evidence))
    # Retain all original provider, holdout, preview, registration, privacy,
    # browser watchdog and subprocess deadline assertions, not a copied scenario.
    acceptance.test_actual_ai_settings_application_browser(app, tmp_path, 'decoder')

    report = json.loads(evidence.read_text())
    assert report['process_exit'] == 0
    assert report['capture_errors'] == []
    assert len(report['pages']) == 1
    page = report['pages'][0]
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
    if held == 'startup':
        assert response['revision'] is None
        assert release['startupDone'] is False
        assert position('startup-read-null') < position('release') < position('startup-done')
    else:
        assert response['revision'] == 1 and response['startupDone'] is True
        assert release['reloadDone'] is False
        assert one('completion-wait')['markerPresent'] is False
        assert position('completion-wait') < position('release') < position('reload-done')
    assert position('startup-done') < position('reload-attempt') < position('reload-start')
    assert position('reload-done') < position('handler-completed') < position('draft-attempt')
    assert position('draft-attempt') < position('panel-attempt') < position('before-add') < position('after-add')
    applies = [event for event in events if event['label'] == 'catalog-applied']
    assert [event['revision'] for event in applies] == [1, 1, 2]
    assert applies[1]['sameRevision'] is True and applies[1]['sameCatalog'] is True
    assert one('before-add')['panel'] is True and one('before-add')['samples'] == 1
    assert one('after-add')['panel'] is True and one('after-add')['samples'] == 2
    assert page['final']['reads'] == 2 and page['final']['revision'] == 2
    receipt = json.loads((tmp_path / 'acceptance.json').read_text())
    assert receipt['job_posts'] == 1
    assert receipt['observed']['compatible_calls'] == 1 and receipt['observed']['native_calls'] == 0
    assert receipt['observed']['revision'] == 2
    assert receipt['observed']['custom_names'] == ['compatible_manual']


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
