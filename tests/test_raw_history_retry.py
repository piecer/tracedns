"""Raw JSON recovery has no lookup or notification side effects."""
from pathlib import Path
import errno
import hashlib
import json
import multiprocessing
import os
from unittest.mock import patch

import pytest

from monitor import engine
from test_stage3_core_runtime import app_factory, rows, scan


def entries(root):
    return sorted((root / '.raw-history-v1').glob('*.rec'))


def fail_write(app, monkeypatch, ips):
    original = []

    def refuse(lease, temporary, destination, **kwargs):
        original.append(Path(temporary).read_bytes())
        raise OSError('injected canonical write fault')

    with monkeypatch.context() as m:
        m.setattr(app.repo, 'commit_history', refuse)
        assert scan(app, m, ips)[0]
    assert original
    return original[-1]


def test_failed_original_is_restored_before_first_lookup(tmp_path, monkeypatch):
    app = app_factory(tmp_path)
    try:
        original = fail_write(app, monkeypatch, ['192.0.2.14'])
        assert not (tmp_path / 'test.example.json').exists()
        operations = [r['operation'] for r in rows(app, 'receipt')]
        assert len(operations) == 1
    finally:
        app.delivery.stop()

    def no_fetch(*args, **kw):
        raise AssertionError('restart tried to obtain a new observation')
    monkeypatch.setattr(engine, 'collect_snapshot', no_fetch)
    reopened = app_factory(tmp_path)
    try:
        path = tmp_path / 'test.example.json'
        assert path.is_file(), 'the failed original was not recovered on restart'
        assert path.read_bytes() == original
        assert reopened.history['test.example']['current']['fake']['values'] == ['192.0.2.14']
        assert [r['operation'] for r in rows(reopened, 'receipt')] == operations
    finally:
        reopened.delivery.stop()


def _crash_writer(root, acked):
    # Do not close the DB, release ownership or let finalizers mask the crash.
    from monitor.lookup_runtime import LookupRuntime
    from test_delivery_adapters_steps import Transport, Response
    from test_lookup_liveness import owned_scan, success
    os.chdir(root)
    transport = Transport(Response(), Response())
    app = app_factory(root, config={'domains': ['test.example'], 'servers': ['healthy'],
                      'alerts': {'teams_webhook': 'https://teams.invalid/hook'}}, transport=transport)
    app.lookup = LookupRuntime(app.repo)
    path = root / 'test.example.json'
    expected = []
    (root / 'restart-config').write_text(json.dumps(app.service.snapshot()))
    with patch.object(engine, 'collect_snapshot', side_effect=success):
        assert owned_scan(app).complete
    before = path.read_bytes()

    commit = app.repo.commit_history
    def refuse(lease, tmp, dest, **kw):
        # Exercise the real os.replace at the real path: the kernel rejects
        # replacing a directory with a file. Restore this fixture's predecessor.
        predecessor = root / 'prior-fixture'
        assert Path(dest) == path
        path.rename(predecessor)
        path.mkdir()
        try:
            return commit(lease, tmp, dest, **kw)
        except OSError as error:
            assert error.errno in (errno.EISDIR, errno.ENOTDIR)
            expected.append(Path(tmp).read_bytes())
            raise
        finally:
            path.rmdir()
            predecessor.rename(path)

    with patch.object(app.repo, 'commit_history', refuse), patch.object(engine, 'collect_snapshot',
            side_effect=lambda target, server: success(target, server, '192.0.2.41')):
        assert owned_scan(app).complete
    assert expected and entries(root) and path.read_bytes() == before and before != expected[-1]
    ops = [r['operation'] for r in rows(app, 'receipt')]
    assert len(ops) == 2
    if acked:
        assert app.delivery.store.seal_cycle(None)['ledger_committed']
        assert app.delivery.worker.run_pass()['provider_calls'] == len(transport.calls) > 0
        assert app.delivery.store.health_snapshot()['acked_total'] == 2 and not rows(app, 'receipt')
    assert path.read_bytes() == before and entries(root)  # only the successor may restore it
    (root / 'witness').write_text(json.dumps({'sha256': hashlib.sha256(expected[-1]).hexdigest(),
        'remaining': [] if acked else ops, 'writer_pid': os.getpid(), 'original_calls': len(transport.calls)}))
    os._exit(73)


def _restart_reader(root, acked):
    from dns_monitor import restore_current_results
    from history_manager import load_history_files
    from monitor.delivery_runtime import DeliveryRuntime
    from monitor.delivery_store import DeliveryStore
    from monitor.repository import MonitorStateRepository
    from monitor.stores import ConfigStore
    from test_delivery_adapters_steps import Transport
    import threading

    # The startup composition and effective source configuration must match the writer.
    os.chdir(root)
    cfg = json.loads((root / 'restart-config').read_text())
    history = load_history_files(str(root))
    current = restore_current_results(history)
    repo = MonitorStateRepository(current, history, str(root), cfg['domains'], startup=True)
    store = ConfigStore(cfg, threading.RLock(), repo)
    witness = json.loads((root / 'witness').read_text())
    assert witness['writer_pid'] != os.getpid()
    transport = Transport()
    forbidden = AssertionError('recovery performed a new observation or send')
    with patch.object(engine, 'collect_snapshot', side_effect=forbidden), \
            patch.object(DeliveryStore, 'record_domain', side_effect=forbidden), \
            patch('monitor.delivery_adapters.DestinationRegistry.capture', side_effect=forbidden):
        delivery = DeliveryRuntime(store, history_dir=str(root), ini_path=str(root / 'no.ini'), transport=transport)
    try:
        result = (root / 'test.example.json').read_bytes()
        assert hashlib.sha256(result).hexdigest() == witness['sha256']
        assert current['test.example']['healthy']['values'] == ['192.0.2.41']
        assert history['test.example']['events']
        import sqlite3
        with sqlite3.connect(delivery.store.path) as db:
            assert [r[0] for r in db.execute('SELECT operation FROM receipt ORDER BY id')] == witness['remaining']
            assert db.execute('SELECT COALESCE(SUM(provider_calls),0) FROM receipt').fetchone() == (0,)
        if acked:
            assert witness['original_calls'] > 0 and delivery.store.health_snapshot()['acked_total'] == 2
            result = delivery.worker.run_pass()
            assert not result['stopped'] and result['steps'] > 0 and result['provider_calls'] == 0
        assert transport.calls == []
    finally:
        delivery.stop()


@pytest.mark.parametrize('acked', [False, True], ids=['pending', 'already-acked'])
def test_abrupt_exit_then_fresh_process_restores_exact_latest_owned_document(tmp_path, acked):
    ctx = multiprocessing.get_context('spawn')
    for target, expected in ((_crash_writer, 73), (_restart_reader, 0)):
        proc = ctx.Process(target=target, args=(tmp_path, acked))
        proc.start()
        try:
            proc.join(15)
            assert proc.exitcode == expected
        finally:
            if proc.is_alive():
                proc.terminate()
                proc.join(5)


@pytest.mark.parametrize('conflict', [False, True])
def test_exact_predecessor_or_leave_replacement_and_evidence(tmp_path, monkeypatch, conflict):
    app = app_factory(tmp_path)
    path = tmp_path / 'test.example.json'
    try:
        scan(app, monkeypatch, ['192.0.2.1'])
        old = path.read_bytes()
        assert not entries(tmp_path)
        wanted = fail_write(app, monkeypatch, ['192.0.2.2'])
        assert wanted != old and path.read_bytes() == old
    finally:
        app.delivery.stop()
    if conflict:
        # Even identical predecessor bytes in a replacement inode are not our file.
        other = tmp_path / 'replacement'
        other.write_bytes(old)
        other.replace(path)
    new = app_factory(tmp_path)
    try:
        assert path.read_bytes() == (old if conflict else wanted)
        assert bool(entries(tmp_path)) == conflict
    finally:
        new.delivery.stop()


def test_newer_success_cannot_be_rolled_back(tmp_path, monkeypatch):
    app = app_factory(tmp_path)
    path = tmp_path / 'test.example.json'
    try:
        old = fail_write(app, monkeypatch, ['192.0.2.1'])
        scan(app, monkeypatch, ['192.0.2.2'])
        newer = path.read_bytes()
        assert old != newer and entries(tmp_path)
    finally:
        app.delivery.stop()
    app = app_factory(tmp_path)
    try:
        assert path.read_bytes() == newer and entries(tmp_path)
    finally:
        app.delivery.stop()


def test_fresh_signed_dht_restores_original_events_only_with_its_settled_checkpoint(tmp_path, monkeypatch):
    from config_manager import domain_storage_name
    from dht_state_helpers import application, scan as dht_scan
    from history_manager import history_file_path
    from test_dht_monitor import observation, target
    obs, key = observation(7)
    domain = target(key)
    app = application(tmp_path, [domain])
    expected = []

    def refuse(lease, tmp, dest, **kw):
        expected.append(Path(tmp).read_bytes())
        raise OSError('injected canonical-only failure')

    with monkeypatch.context() as m:
        m.setattr(app.repo, 'commit_history', refuse)
        assert dht_scan(app, obs)[0]
    app.delivery.stop()
    path = Path(history_file_path(tmp_path, domain_storage_name(domain)))
    assert expected and not path.exists()
    with patch('dht_query.fetch_dht_records', side_effect=AssertionError('unexpected fetch')):
        second = application(tmp_path, [domain], restart=True)
    try:
        assert path.is_file(), 'finalized signed history still has no original raw file'
        assert path.read_bytes() == expected[-1]
        assert second.history[domain_storage_name(domain)]['events'] == json.loads(expected[-1])['events']
    finally:
        second.delivery.stop()


def test_no_alert_configuration_is_a_supported_monitor(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # explicit absence of the optional config.ini
    cfg = {'domains': ['test.example'], 'servers': ['fake']}
    app = app_factory(tmp_path, config=cfg)
    try:
        wanted = fail_write(app, monkeypatch, ['192.0.2.23'])
        assert not rows(app, 'receipt')
    finally:
        app.delivery.stop()
    app = app_factory(tmp_path, config=cfg)
    try:
        assert (tmp_path / 'test.example.json').read_bytes() == wanted
        assert not rows(app, 'receipt')
    finally:
        app.delivery.stop()


def test_owned_signed_lookup_recovers_its_final_lifecycle_document(tmp_path, monkeypatch):
    from config_manager import domain_storage_name
    from history_manager import history_file_path
    from test_lookup_liveness import owned_app, owned_scan
    from test_dht_monitor import observation, target
    obs, key = observation(7)
    domain = target(key)
    saved = []
    app = owned_app(tmp_path, domains=[domain])
    cfg = app.service.snapshot()
    def refuse(lease, tmp, dest, **kw):
        saved.append(Path(tmp).read_bytes())
        raise OSError('canonical-only failure')
    try:
        with patch.object(app.repo, 'commit_history', refuse), patch('dht_query.fetch_dht_records', return_value=obs):
            owned_scan(app)
        assert len(saved) == 2 and json.loads(saved[-1])['meta']['dns_cycle_success_count'] == 1
    finally:
        app.lookup.stop()
        app.delivery.stop()  # normal shutdown may seal outstanding batches
    ops = rows(app, 'receipt')
    with patch('dht_query.fetch_dht_records', side_effect=AssertionError('unexpected lookup')):
        app = app_factory(tmp_path, config=cfg)
    try:
        path = Path(history_file_path(tmp_path, domain_storage_name(domain)))
        assert path.is_file() and path.read_bytes() == saved[-1]
        assert rows(app, 'receipt') == ops
    finally:
        app.delivery.stop()
