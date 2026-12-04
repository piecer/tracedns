"""A source operation can have several accepted, failed metadata-only saves."""
from contextlib import contextmanager, nullcontext
import json
import multiprocessing
import os
from pathlib import Path
from unittest.mock import patch

import pytest

from monitor import engine, raw_history_files as files, raw_history_versions as versions
from test_raw_history_retry import entries
from test_stage3_core_runtime import app_factory, rows


def application(root):
    return app_factory(root, config={'domains': ['test.example'], 'servers': ['one', 'two'], 'alerts': {}})


def _writer(root, switched):
    os.chdir(root)
    app = application(root)
    lease = app.repo.capture()['test.example']
    attempts = iter((root / 'earlier', root / 'later'))
    append = files.append

    def refuse(lease, temporary, dest, **kwargs):
        next(attempts).write_bytes(Path(temporary).read_bytes())
        raise OSError('canonical write refused')

    def cut(*args, **kwargs):
        if kwargs.get('replace_if') is not None:
            if switched:
                assert append(*args, **kwargs)  # both files and directory are flushed
            os._exit(73)  # no graceful shutdown on either side of the switch
        return append(*args, **kwargs)

    with patch.object(app.repo, 'commit_history', refuse), patch.object(files, 'append', cut):
        def accept(statuses):
            assert engine._owned_lifecycle(app.repo, lease, statuses, False,
                                           {'history_dir': str(root)}, lambda: True)
        accept(['error'])
        primary, = entries(root)
        key = app.delivery.store.binding_key(blocking=False)
        with files.vault(root, key) as (_, fd):
            header, body = files.read_record(fd, key, primary.name)
        assert body == (root / 'earlier').read_bytes()
        (root / 'proof').write_text(json.dumps([primary.name, header, rows(app, 'cursor')]))
        accept(['error', 'error'])


@pytest.mark.parametrize('switched', [False, True], ids=['before-switch', 'after-switch'])
def test_only_active_failed_lifecycle_is_replayed(tmp_path, monkeypatch, switched):
    monkeypatch.chdir(tmp_path)
    child = multiprocessing.get_context('spawn').Process(target=_writer, args=(tmp_path, switched))
    child.start()
    try:
        child.join(10)
        assert child.exitcode == 73, 'the writer did not reach the version switch'
    finally:
        if child.is_alive():
            child.terminate()
            child.join(5)
        child.close()
    primary, header, cursors = json.loads((tmp_path / 'proof').read_text())
    earlier, later = ((tmp_path / n).read_bytes() for n in ('earlier', 'later'))
    destination = tmp_path / 'test.example.json'
    assert earlier != later and not destination.exists()
    archive, = [p for p in entries(tmp_path) if p.name != primary]
    evidence = archive.read_bytes()
    app = application(tmp_path)
    try:
        assert destination.read_bytes() == (later if switched else earlier) and entries(tmp_path) == [archive]
        key = app.delivery.store.binding_key(blocking=False)
        with files.vault(tmp_path, key) as (_, fd):
            assert files.read_record(fd, key, archive.name) == (['retained-v1', primary, header], earlier)
        assert rows(app, 'cursor') == cursors and not rows(app, 'receipt')
    finally:
        app.delivery.stop()

    destination.unlink()  # restore the original absence while the application is stopped
    app = application(tmp_path)
    try:
        assert not destination.exists() and archive.read_bytes() == evidence
    finally:
        app.delivery.stop()


KEY = b'offline version fixture key'
PRIMARY = '1' * 64 + '.rec'
OLD = ['test.example', None, 'a' * 32, 1, None]
NEW = [*OLD[:3], 2, None]


@pytest.fixture
def journal(tmp_path):
    with files.vault(tmp_path, KEY, create=True) as (_, fd):
        assert files.append(fd, KEY, PRIMARY, OLD, b'old', lambda: True)
        yield fd


def save(fd, header=NEW, body=b'new', *, permit=lambda: True, publish_guard=nullcontext, admit_old=lambda *_: True):
    return versions.append(fd, KEY, PRIMARY, header, body, permit, publish_guard=publish_guard,
                           write_guard=nullcontext, admit_old=admit_old)


def test_identical_receipt_needs_equivalent_proof_and_live_permission(journal):
    assert save(journal, OLD, b'old')
    assert not save(journal, OLD, b'other')
    for field, other in ((0, 'other.example'), (1, []), (2, 'b' * 32), (3, True), (3, 0), (4, 'f' * 32)):
        changed = NEW.copy()
        changed[field] = other
        assert not save(journal, changed, b'old')
    permitted = True

    @contextmanager
    def withdraw():
        nonlocal permitted
        permitted = False
        yield

    assert not save(journal, OLD, b'old', permit=lambda: permitted, publish_guard=withdraw)
    assert files.inventory(journal)[0] == [PRIMARY]


@pytest.mark.parametrize('block', ['count', 'bytes', 'privacy', 'exact-fit'])
def test_copy_requires_peak_room_and_current_old_body_consent(journal, monkeypatch, block):
    retained = ['retained-v1', PRIMARY, OLD]
    peak = files.inventory(journal)[2] + sum(65 + len(files.packed(h)) + 3 for h in (NEW, retained))
    monkeypatch.setattr(files, 'MAX_RECORDS', 2 if block == 'count' else 3)
    monkeypatch.setattr(files, 'MAX_BYTES', peak - 1 if block == 'bytes' else peak)
    inspected = []

    def admit_old(header, body):
        inspected.append((header, body))
        return block != 'privacy'

    assert save(journal, admit_old=admit_old) is (block == 'exact-fit')
    if block == 'exact-fit':
        archive, = [r for r in files.inventory(journal)[0] if r != PRIMARY]
        assert files.read_record(journal, KEY, archive) == (retained, b'old')
        assert files.read_record(journal, KEY, PRIMARY) == (NEW, b'new')
    else:
        assert files.inventory(journal)[0] == [PRIMARY] and files.read_record(journal, KEY, PRIMARY) == (OLD, b'old')
    if block in ('privacy', 'exact-fit'):
        assert inspected == [(OLD, b'old')]


@pytest.mark.parametrize('existing', ['wrong-header', 'wrong-body', 'uncertain', 'exact'])
def test_existing_archive_must_be_exact_and_durable_before_switch(journal, existing, monkeypatch):
    retained = ['retained-v1', PRIMARY, OLD]
    archive = versions.retained_name(KEY, retained)
    header = OLD if existing == 'wrong-header' else retained
    body = b'other' if existing == 'wrong-body' else b'old'
    assert files.append(journal, KEY, archive, header, body, lambda: True)
    original = os.stat(archive, dir_fd=journal)
    if existing == 'uncertain':
        sync = os.fsync

        def refuse_flush(fd):
            if fd == journal:
                raise OSError('unconfirmed archive')
            return sync(fd)

        monkeypatch.setattr(os, 'fsync', refuse_flush)
        with pytest.raises(OSError, match='unconfirmed archive'):
            save(journal, NEW, b'old')
    else:
        assert save(journal, NEW, b'old') is (existing == 'exact')
    assert files.read_record(journal, KEY, PRIMARY) == (NEW if existing == 'exact' else OLD, b'old')
    assert files.read_record(journal, KEY, archive) == (header, body)
    assert os.path.samestat(original, os.stat(archive, dir_fd=journal))
