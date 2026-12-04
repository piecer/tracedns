"""Startup, late acknowledgement and publication boundaries of the real file journal."""
from contextlib import contextmanager
import multiprocessing
import os
from pathlib import Path
import threading
from unittest.mock import patch

import pytest

from monitor import raw_history_files as files
from monitor.raw_history_retry import RawHistoryRetry
from monitor.runtime_state import state_lock
from test_raw_history_retry import entries, fail_write
from test_stage3_core_runtime import app_factory, rows, scan


def _crash_during_startup_stage(path, envelope_size):
    stage = files.staged
    @contextmanager
    def stop_after_sync(fd, data):
        with stage(fd, data) as name:
            if name.startswith('replay-'):
                os._exit(73)
            yield name
    with patch.object(files, 'MAX_RECORDS', 1), patch.object(files, 'MAX_BYTES', envelope_size), \
            patch.object(files, 'staged', stop_after_sync):
        app_factory(path).delivery.stop()


def test_full_runtime_journal_consumes_interrupted_stage_without_new_space(tmp_path, monkeypatch):
    first = app_factory(tmp_path)
    try:
        wanted = fail_write(first, monkeypatch, ['192.0.2.20'])
        record, = entries(tmp_path)
        operations = [r['operation'] for r in rows(first, 'receipt')]
    finally:
        first.delivery.stop()
    # The helper tests cover the actual 128/8 MiB caps. Use the same conditions
    # with one real observation here to catch an early rejection in startup itself.
    limit = record.stat().st_size
    proc = multiprocessing.get_context('spawn').Process(target=_crash_during_startup_stage, args=(tmp_path, limit))
    proc.start()
    try:
        proc.join(12)
        assert proc.exitcode == 73
    finally:
        if proc.is_alive():
            proc.terminate()
            proc.join(4)
        proc.close()
    stage, = record.parent.glob('replay-*')
    staged_inode = stage.stat()
    monkeypatch.setattr(files, 'MAX_RECORDS', 1)
    monkeypatch.setattr(files, 'MAX_BYTES', limit)
    monkeypatch.setattr(files, 'staged', lambda *_: pytest.fail('restart allocated a second stage'))
    app = app_factory(tmp_path)
    try:
        path = tmp_path / 'test.example.json'
        assert path.read_bytes() == wanted and os.path.samestat(path.stat(), staged_inode)
        assert not record.exists() and not stage.exists() and not app.delivery.raw_history.may_retain
        assert [r['operation'] for r in rows(app, 'receipt')] == operations
    finally:
        app.delivery.stop()


def test_unvisited_startup_record_reaches_the_first_candidate_of_that_target(tmp_path, monkeypatch):
    cfg = {'domains': ['test.example', 'other.example'], 'servers': ['fake'], 'alerts': {}}
    first = app_factory(tmp_path, config=cfg)
    try:
        # Use distinct raw histories; the exact-source lookup must not try the other target's receipt.
        assert scan(first, monkeypatch, ['192.0.2.11'])[0]
        old = {name: (tmp_path / (name + '.json')).read_bytes() for name in cfg['domains']}
        fail_write(first, monkeypatch, ['192.0.2.18'])
        assert len(entries(tmp_path)) == 2
        wanted = first.history['test.example']['events'][:]
        assert wanted
        cfg = first.service.snapshot()
    finally:
        first.delivery.stop()
    monkeypatch.setattr(RawHistoryRetry, 'START_SECONDS', 0)
    second = app_factory(tmp_path, config=cfg)
    try:
        path = tmp_path / 'test.example.json'
        assert path.read_bytes() == old['test.example']
        original = list(rows(second, 'receipt'))
        lease = second.repo.capture()['test.example']
        version, _, candidate, _ = second.repo.observation_candidate(lease)
        assert candidate['events'] == wanted, 'first observation silently skipped recoverable events'
        assert version and path.read_bytes() != old['test.example']
        assert (tmp_path / 'other.example.json').read_bytes() == old['other.example']
        assert len(entries(tmp_path)) == 1 and rows(second, 'receipt') == original
    finally:
        second.delivery.stop()


def test_transient_unlink_failure_retries_only_the_exact_installed_receipt(tmp_path, monkeypatch):
    app = app_factory(tmp_path)
    try:
        expected = fail_write(app, monkeypatch, ['192.0.2.22'])
        record, = entries(tmp_path)
    finally:
        app.delivery.stop()
    unlink = os.unlink
    denied = []
    def refuse_once(name, *args, **kwargs):
        if name == record.name and 'dir_fd' in kwargs and not denied:
            denied.append(True)
            raise PermissionError('receipt cleanup temporarily unavailable')
        return unlink(name, *args, **kwargs)
    monkeypatch.setattr(os, 'unlink', refuse_once)
    app = app_factory(tmp_path)
    try:
        path = tmp_path / 'test.example.json'
        assert denied and path.read_bytes() == expected and record.exists()
        path.write_bytes(b'new operator-owned bytes')
        def no_second_install(*args, **kwargs):
            raise AssertionError('an ACK-only retry tried to restore again')
        monkeypatch.setattr(files, 'restore', no_second_install)
        app.delivery.raw_history._next = 0
        app.delivery.raw_history.recover()
        assert not record.exists(), 'successfully installed receipt stranded after unlink failure'
        assert path.read_bytes() == b'new operator-owned bytes'
    finally:
        app.delivery.stop()


@pytest.mark.parametrize('removed', [False, True])
def test_uncertain_replay_hydrates_once_but_can_only_confirm_identical_bytes(tmp_path, monkeypatch, removed):
    first = app_factory(tmp_path)
    try:
        expected = fail_write(first, monkeypatch, ['192.0.2.44'])
        record, = entries(tmp_path)
    finally:
        first.delivery.stop()
    path = tmp_path / 'test.example.json'
    sync = os.fsync
    failed = []
    def fail_root_once(fd):
        if path.exists() and not failed and os.path.samestat(os.fstat(fd), tmp_path.stat()):
            failed.append(True)
            raise OSError('replay directory flush uncertain')
        return sync(fd)
    monkeypatch.setattr(os, 'fsync', fail_root_once)
    second = app_factory(tmp_path)
    try:
        assert failed and record.exists() and path.read_bytes() == expected
        assert second.current['test.example'].get('fake', {}).get('values') == ['192.0.2.44']
        lease = second.repo.capture()['test.example']
        version = lease.target.version
        assert version > 0
        if removed:
            path.unlink()  # loss of confirmation must not become new write authority
        second.delivery.raw_history._next = 0
        second.delivery.raw_history.recover()
        assert path.exists() is not removed and record.exists() is removed
        assert lease.target.version == version
    finally:
        second.delivery.stop()


def test_reissued_live_lease_cannot_supersede_an_older_private_document(tmp_path, monkeypatch):
    from monitor import engine
    app = app_factory(tmp_path)
    def refuse(*args, **kwargs):
        raise OSError('canonical save unavailable')
    monkeypatch.setattr(app.repo, 'commit_history', refuse)
    def incomplete(lease, statuses):
        assert engine._owned_lifecycle(app.repo, lease, statuses, False, {'history_dir': str(tmp_path)}, lambda: True)
    try:
        first = app.repo.capture()['test.example']
        incomplete(first, ['error'])
        record, = entries(tmp_path)
        original = record.read_bytes()
        cursor = rows(app, 'cursor')
        # A provider-catalog change revokes the live lease but does not change the
        # ordinary DNS target's effective provider, cursor or source operation.
        app.service.commit('config', {'ens_rpc_url': 'https://resolver.invalid'}, expected_revision=0)
        second = app.repo.capture()['test.example']
        assert first.target is not second.target and not app.repo.valid(first) and rows(app, 'cursor') == cursor
        incomplete(second, [])
        incomplete(second, ['error', 'error'])
        assert second.target.version > first.target.version
        assert entries(tmp_path) == [record] and record.read_bytes() == original
    finally:
        app.delivery.stop()


def test_optional_failed_save_does_not_wait_indefinitely_for_the_state_lock(tmp_path, monkeypatch):
    from monitor import engine
    app = app_factory(tmp_path)
    hold, held, release = threading.Event(), threading.Event(), threading.Event()
    finished = threading.Event()
    errors = []
    def lock_owner():
        if hold.wait(5):
            with state_lock():
                held.set()
                release.wait(5)
    def primary_fault(*args, **kwargs):
        hold.set()
        assert held.wait(3)
        return 'failed'
    monkeypatch.setattr(engine, 'persist_history_entry', primary_fault)
    monkeypatch.setattr(app.delivery.raw_history, 'PREPARE_SECONDS', .05)
    lease = app.repo.capture()['test.example']
    def save():
        try:
            engine._persist_admitted(app.repo, lease, lease.history, str(tmp_path), version=0, operation=None)
        except BaseException as exc:
            errors.append(exc)
        finally:
            finished.set()
    t, w = threading.Thread(target=lock_owner), threading.Thread(target=save)
    try:
        t.start()
        w.start()
        assert held.wait(3)
        assert finished.wait(1), 'optional history retry waited beyond budget for shared state'
    finally:
        release.set()
        w.join(5)
        t.join(5)
        app.delivery.stop()
    assert not errors and not entries(tmp_path)


def test_private_stage_fsync_does_not_hold_configuration_or_other_targets(tmp_path, monkeypatch):
    app = app_factory(tmp_path)
    reached, resume = threading.Event(), threading.Event()
    errors = []
    sync = os.fsync
    def slow_stage(fd):
        member = Path(os.readlink('/proc/self/fd/' + str(fd)))
        if member.parent.name == files.DIRECTORY and member.name.startswith('part-'):
            reached.set()
            assert resume.wait(5)
        return sync(fd)
    monkeypatch.setattr(os, 'fsync', slow_stage)
    def save():
        try:
            fail_write(app, monkeypatch, ['192.0.2.4'])
        except BaseException as exc:
            errors.append(exc)
    t = threading.Thread(target=save)
    try:
        t.start()
        assert reached.wait(3)
        # A held fsync has no wall-time guarantee. Neither app-wide lock may inherit it.
        for lock in (app.cfg.lock, app.repo._coord):
            acquired = lock.acquire(timeout=.4)
            if acquired:
                lock.release()
            assert acquired, 'private journal fsync blocked unrelated publication'
    finally:
        resume.set()
        t.join(5)
        app.delivery.stop()
    assert not t.is_alive() and not errors
