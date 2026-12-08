"""Real-entrypoint response-body retirement, with native browser ownership."""
import json
from pathlib import Path

import pytest

import test_ai_settings_application_browser as acceptance

app = acceptance.app
ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize('mode', ['success', 'body-failure', 'primary-and-body', 'mixed-failure'])
def test_ai_settings_body_observer_drains_before_retirement(app, tmp_path, monkeypatch, mode):
    evidence = tmp_path / 'body-retirement.json'
    preload = ROOT / 'tests/ai_settings_body_retirement_preload.js'
    monkeypatch.setenv('NODE_OPTIONS', '--require=' + str(preload))
    monkeypatch.setenv('AI_BODY_RETIREMENT_EVIDENCE', str(evidence))
    monkeypatch.setenv('AI_BODY_RETIREMENT_MODE', mode)
    if mode == 'success':
        acceptance.test_actual_ai_settings_application_browser(app, tmp_path, 'rate-error')
    else:
        message = 'PRIMARY_SCENARIO_CONTROL' if mode == 'primary-and-body' else 'RESPONSE_BODY_CONTROL'
        with pytest.raises(AssertionError, match=message):
            acceptance.test_actual_ai_settings_application_browser(app, tmp_path, 'rate-error')
    report = json.loads(evidence.read_text())
    events = report['events']
    assert report['intercepted'] == report['body_started'] == (2 if mode == 'mixed-failure' else 1)
    assert report['unhandled'] == 0
    assert report['context_closed'] is True and report['browser_closed'] is True
    assert 'closed-before-drain' not in events
    assert events.index('body-waiting') < events.index('observer-detached')
    completions = ['native-body-read' if mode == 'success' else 'controlled-body-failure']
    if mode == 'mixed-failure':
        completions.append('native-body-read')
    for completed in completions:
        assert completed in events, 'every admitted body must settle before context retirement'
        assert events.index('observer-detached') < events.index(completed) < events.index('context-close-start')
    assert events.index('context-close-start') < events.index('context-closed') < events.index('browser-closed')
    assert ('primary-failure' in events) is (mode == 'primary-and-body')
