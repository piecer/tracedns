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


@pytest.mark.parametrize('alias_first', [False, True])
def test_restore_never_shadows_canonical_history_with_an_alias(tmp_path, monkeypatch, caplog, alias_first):
    target = 'private.test'
    canonical = Path(history_file_path(tmp_path, target))
    alias = tmp_path / '%70rivate.test.json'
    old = b'[{"ts": 1}]'
    alias.write_bytes(old)
    assert persist_history_entry(tmp_path, target, [{'ts': 8}])
    names = [canonical.name, alias.name]
    with monkeypatch.context() as patch:
        patch.setattr('history_manager.os.listdir', lambda _: names[::-1] if alias_first else names)
        restored = load_history_files(tmp_path)
    assert restored[target]['events'] == [{'ts': 8}]
    assert not alias.exists()
    backup, = tmp_path.glob('*.corrupt-*')
    assert backup.read_bytes() == old
    assert 'quarantine_id=' in caplog.text and 'rivate.test' not in caplog.text
    assert persist_history_entry(tmp_path, target, [{'ts': 9}])
    assert load_history_files(tmp_path)[target]['events'] == [{'ts': 9}]
    MonitorStateRepository({}, restored, str(tmp_path), [], startup=True)
    assert load_history_files(tmp_path) == {} and backup.read_bytes() == old


def test_invalid_filename_encoding_cannot_create_a_replacement_target(tmp_path):
    bad = tmp_path / '%FF.test.json'
    bad.write_bytes(b'[{"ts": 4}]')
    assert load_history_files(tmp_path) == {}
    backup, = tmp_path.glob('*.corrupt-*')
    assert backup.read_bytes() == b'[{"ts": 4}]'


def test_unique_legacy_and_escaped_target_names_remain_readable(tmp_path):
    (tmp_path / '한글.test.json').write_bytes(b'[{"ts": 3}]')
    target = 'example.test|[zone%20/한글]'
    assert persist_history_entry(tmp_path, target, [{'ts': 4}])
    history = load_history_files(tmp_path)
    assert history['한글.test']['events'] == [{'ts': 3}]
    assert history[target]['events'] == [{'ts': 4}]
    assert not list(tmp_path.glob('*.corrupt-*'))


def test_two_legacy_aliases_without_a_canonical_owner_block_startup(tmp_path):
    originals = {'%70rivate.test.json': b'[{"ts": 1}]', 'p%72ivate.test.json': b'[{"ts": 2}]'}
    for name, raw in originals.items():
        (tmp_path / name).write_bytes(raw)
    with pytest.raises(OSError, match='Ambiguous history'):
        load_history_files(tmp_path)
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == originals


def test_failed_alias_quarantine_cannot_expose_stale_history_on_restart(tmp_path, monkeypatch):
    import os

    canonical = tmp_path / 'private.test.json'
    alias = tmp_path / '%70rivate.test.json'
    canonical.write_bytes(b'{')
    alias.write_bytes(b'[{"ts": 1}]')
    replace = os.replace

    def fail_alias(src, dest):
        if Path(src) == alias:
            raise PermissionError('busy')
        replace(src, dest)

    with monkeypatch.context() as patch:
        patch.setattr(os, 'listdir', lambda _: [canonical.name, alias.name])
        patch.setattr(os, 'replace', fail_alias)
        with pytest.raises(PermissionError):
            load_history_files(tmp_path)
    assert load_history_files(tmp_path) == {}
    assert sorted(p.read_bytes() for p in tmp_path.glob('*.corrupt-*')) == [b'[{"ts": 1}]', b'{']


def test_lone_legacy_file_cannot_reappear_after_target_removal(tmp_path):
    old = tmp_path / '%70rivate.test.json'
    old.write_bytes(b'[{"ts": 1}]')
    restored = load_history_files(tmp_path)
    assert restored['private.test']['events'] == [{'ts': 1}]
    assert persist_history_entry(tmp_path, 'private.test', [{'ts': 2}])
    MonitorStateRepository({}, restored, str(tmp_path), [], startup=True)
    assert load_history_files(tmp_path) == {}


def test_legacy_migration_never_clobbers_an_unlisted_writer(tmp_path, monkeypatch):
    old = tmp_path / '%70rivate.test.json'
    canonical = tmp_path / 'private.test.json'
    old.write_bytes(b'[{"ts": 1}]')
    canonical.write_bytes(b'[{"ts": 2}]')
    with monkeypatch.context() as patch:
        patch.setattr('history_manager.os.listdir', lambda _: [old.name])
        with pytest.raises(FileExistsError):
            load_history_files(tmp_path)
    assert old.read_bytes() == b'[{"ts": 1}]'
    assert canonical.read_bytes() == b'[{"ts": 2}]'


def test_interrupted_migration_finishes_without_leaving_a_shared_inode(tmp_path, monkeypatch):
    old = tmp_path / '%70rivate.test.json'
    canonical = tmp_path / 'private.test.json'
    old.write_bytes(b'[{"ts": 1}]')

    def interrupted(_):
        raise OSError('sync failed')

    with monkeypatch.context() as patch:
        patch.setattr('history_manager._sync_directory', interrupted)
        with pytest.raises(OSError, match='sync failed'):
            load_history_files(tmp_path)
    assert old.samefile(canonical)
    assert load_history_files(tmp_path)['private.test']['events'] == [{'ts': 1}]
    assert canonical.read_bytes() == b'[{"ts": 1}]'
    assert canonical.stat().st_nlink == 1 and not old.exists()


@pytest.mark.parametrize('number', [float('nan'), float('inf'), -float('inf')])
def test_unreadable_numbers_never_replace_last_good_history(tmp_path, number):
    path = Path(history_file_path(tmp_path, 'valid.test'))
    assert persist_history_entry(tmp_path, 'valid.test', [{'ts': 5}])
    before = path.read_bytes()
    invalid = {'events': [{'ts': 6, 'new': {'ts': number}}]}
    assert persist_history_entry(tmp_path, 'valid.test', invalid, detailed=True) == 'failed'
    assert path.read_bytes() == before
    assert load_history_files(tmp_path)['valid.test']['events'] == [{'ts': 5}]
    assert list(tmp_path.iterdir()) == [path]
