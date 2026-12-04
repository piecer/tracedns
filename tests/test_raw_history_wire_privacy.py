"""Consent applies both to decoded history and to the exact JSON retained on disk."""
from contextlib import contextmanager
import json
import time

import pytest

from alerts import select_alert_configuration
from monitor import raw_history_files as files
from monitor.raw_history_policy import admit_body, body_bytes, secret_view
from test_raw_history_retry import entries, fail_write
from test_stage3_core_runtime import app_factory


NAME = 'test.example'
IP = '192.0.2.43'
CASES = [
    pytest.param('73914826', 1739148260, True, id='unquoted-integer'),
    pytest.param(r'\"', 'a "quoted" label', True, id='json-escape'),
    pytest.param('},\n  "', 'ordinary label', True, id='between-fields'),
    pytest.param('line\n"two"', 'label:line\n"two"', False, id='decoded-only'),
]


@contextmanager
def running(root, secret):
    config = {'domains': [NAME], 'servers': ['fake'], 'alerts': {'api_key': secret}}
    app = app_factory(root, config=config)
    try:
        yield app
    finally:
        app.delivery.stop()


@pytest.mark.parametrize('secret,sample,on_wire', CASES)
def test_refuse_before_journaling_failed_original(tmp_path, monkeypatch, secret, sample, on_wire):
    monkeypatch.chdir(tmp_path)
    with running(tmp_path, secret) as app:
        app.history[NAME]['meta']['sample'] = sample
        original = fail_write(app, monkeypatch, [IP])
        assert json.loads(original)['meta']['sample'] == sample
        assert (secret.encode('utf-8') in original) is on_wire
        assert app.current[NAME]['fake']['values'] == [IP]  # the observation still succeeds
        assert not entries(tmp_path)
        assert not (tmp_path / files.DIRECTORY).exists()


@pytest.mark.parametrize('secret,sample,on_wire', CASES + [
    pytest.param(r'\u00e9', 'café', True, id='archived-unicode-escape'),
])
def test_replay_requires_current_consent_without_changing_evidence(tmp_path, monkeypatch, secret, sample, on_wire):
    monkeypatch.chdir(tmp_path)
    unrelated = secret + '!absent!'
    destination = tmp_path / (NAME + '.json')
    with running(tmp_path, unrelated) as app:
        app.history[NAME]['meta']['sample'] = sample
        # Use the standard ASCII string encoding in both writers for this fixture only.
        # On replay today's encoding of café differs from the authenticated original.
        with monkeypatch.context() as writer:
            writer.setattr(json.encoder, 'encode_basestring', json.encoder.encode_basestring_ascii)
            original = fail_write(app, writer, [IP])
        assert (secret.encode('utf-8') in original) is on_wire
        record, = entries(tmp_path)
        envelope = record.read_bytes()
        assert envelope.endswith(b'\n' + original) and not destination.exists()

    with running(tmp_path, secret) as blocked:
        assert not destination.exists()
        assert not blocked.current[NAME]
        assert record.read_bytes() == envelope

    with running(tmp_path, unrelated) as allowed:
        assert destination.read_bytes() == original
        assert allowed.history[NAME]['meta']['sample'] == sample
        assert allowed.current[NAME]['fake']['values'] == [IP]
        assert not entries(tmp_path)


def test_wire_policy_checks_the_received_spelling_not_reserialized_json():
    body = br'{"meta":{"sample":"caf\u00e9"},"events":[],"current":{}}'
    secrets = (r'\u00e9',)
    deadline = time.monotonic() + 5
    canonical = body_bytes(json.loads(body), deadline)
    assert json.loads(canonical) == json.loads(body)
    assert admit_body(canonical, secrets, deadline) is None
    with pytest.raises(ValueError, match='history not eligible'):
        admit_body(body, secrets, deadline)


def test_wire_policy_enforces_size_and_deadline_even_without_secrets():
    body = b'{}' + b' ' * (files.MAX_BODY - 2)
    deadline = time.monotonic() + 5
    assert admit_body(body, (), deadline) is None
    with pytest.raises(ValueError, match='body capacity'):
        admit_body(body + b' ', (), deadline)
    with pytest.raises(ValueError, match='retry time budget'):
        admit_body(body, (), time.monotonic())


@pytest.mark.parametrize('kind', ['empty', 'malformed', 'dangling'])
def test_empty_legacy_selection_requires_actual_absence(tmp_path, kind):
    ini = tmp_path / 'fixture.ini'
    if kind == 'dangling':
        ini.symlink_to(tmp_path / 'absent-target')
    else:
        ini.write_text('' if kind == 'empty' else '[not a section header\n', encoding='utf-8')

    def view(config):
        selected = select_alert_configuration(config, ini)
        assert selected == {}
        return secret_view(config, selected, time.monotonic() + 5, ini)

    with pytest.raises(ValueError, match='unknown effective alert configuration'):
        view({})
    assert view({'alerts': {}}) == ()  # explicit JSON takes precedence over the legacy file
    ini.unlink()
    assert view({}) == ()  # a genuinely absent optional INI is supported
