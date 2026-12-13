"""Damaged snapshots must outlive both startup cleanup and the next observation."""
import json
import logging
from pathlib import Path

import pytest

from history_manager import history_file_path, load_history_files, persist_history_entry
from monitor.repository import MonitorStateRepository


@pytest.mark.parametrize('raw', [
    b'{"events":[', b'\xff', b'null', b'"opaque"', b'{"unknown":42}',
    b'{"events":{}}', b'{"events":[],"current":[]}', b'{"events":[1]}',
    b'{"events":[],"meta":null}', b'[{"ts":"bad"},{"ts":1}]',
    b'{"events":[],"meta":{"events_discarded":-1}}',
    b'{"events":[],"current":{"dns":{"ts":"bad"}}}',
    b'{"events":[{"old":{},"new":{"values":42}}]}',
    b'{"events":[],"events":[{"ts":1}]}',
    b'{"events":[],"meta":{"last_changed":NaN}}',
    b'{"events":[],"meta":{"first_seen":1e400}}',
    b'{"events":[],"meta":{"last_changed":"invalid"}}',
    b'{"events":[],"format":2,"extra_evidence":[1]}',
    b'{"events":[{"values":["\\ud800"]}]}',
    b'{"events":[],"current":{"dns":{"type":[]}}}',
])
def test_bad_input_preserved_exactly_across_restart(tmp_path, caplog, raw):
    path = Path(history_file_path(tmp_path, 'not-for-logs.test'))
    valid = [{'ts': 4}, {'ts': 8}]
    (tmp_path / 'good.test.json').write_text(json.dumps(valid))
    with caplog.at_level(logging.ERROR):
        for payload in (raw, b'{'):
            path.write_bytes(payload)
            history = load_history_files(tmp_path)
            assert set(history) == {'good.test'}
            assert history['good.test']['meta'] == {'first_seen': 4, 'last_changed': 8}
            assert not path.exists()
            MonitorStateRepository({}, history, str(tmp_path), ['good.test'], startup=True)
            assert persist_history_entry(tmp_path, 'not-for-logs.test', [{'ts': 9}])
    assert sorted(p.read_bytes() for p in tmp_path.glob('*.corrupt-*')) == sorted([raw, b'{'])
    assert load_history_files(tmp_path)['not-for-logs.test']['events'] == [{'ts': 9}]
    assert caplog.text.count('Corrupt history') == 2
    assert 'not-for-logs' not in caplog.text and str(tmp_path) not in caplog.text


def test_read_failure_is_not_corruption_and_blocks_startup(tmp_path, monkeypatch):
    path = tmp_path / 'x.json'
    path.write_bytes(b'[]')

    def unreadable(*args, **kwargs):
        raise PermissionError('private-path')

    monkeypatch.setattr('history_manager.json.load', unreadable)
    with pytest.raises(OSError):
        load_history_files(tmp_path)
    assert list(tmp_path.iterdir()) == [path] and path.read_bytes() == b'[]'


def test_quarantine_failure_blocks_startup_without_destroying_input(tmp_path, monkeypatch):
    path = tmp_path / 'x.json'
    path.write_bytes(b'{')

    def denied(*args, **kwargs):
        raise PermissionError('private-path')

    monkeypatch.setattr('history_manager.os.replace', denied)
    with pytest.raises(OSError):
        load_history_files(tmp_path)
    assert path.read_bytes() == b'{'
