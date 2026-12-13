"""Keep WAL teardown out of the HTTP request path, without retaining a snapshot."""
from contextlib import closing
import sqlite3
import threading

import pytest

from http_server import make_handler, ThreadingHTTPServer
from security.store import SecurityStore


def _handler(tmp_path):
    store = SecurityStore(tmp_path / 'private' / 'auth.sqlite', create=True)
    handler = make_handler({'domains': [], 'servers': [], 'interval': 60}, threading.RLock(),
                           '', str(tmp_path), {}, {}, security_store=store, insecure_http=True)
    return store, handler


def test_listening_server_keeps_wal_between_requests_without_pinning_a_snapshot(tmp_path):
    store, handler = _handler(tmp_path)
    wal = store.path.with_name(store.path.name + '-wal')
    server = ThreadingHTTPServer(('127.0.0.1', 0), handler)
    try:
        assert store.audit(None, 'startup')
        # With only per-request connections SQLite checkpoints and tears down
        # the WAL on last close. That exclusive lock can stall even mode=ro.
        assert wal.exists() and wal.stat().st_size > 0
        with closing(sqlite3.connect(store.path, timeout=0)) as other:
            assert other.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone() == (0, 0, 0)
            other.execute('BEGIN IMMEDIATE')
            assert store.authenticate('x' * 40, touch=False) is None
            with pytest.raises(sqlite3.OperationalError, match='locked'):
                store.begin_llm_provider('check', None)
        assert store.begin_llm_provider('check', None)
        assert wal.stat().st_size > 0
    finally:
        server.server_close()
    assert not wal.exists()
    server.server_close()
    assert store.llm_provider_state()['blocked'] is True


def test_background_start_failure_releases_server_wal(tmp_path, monkeypatch):
    store, handler = _handler(tmp_path)
    wal = store.path.with_name(store.path.name + '-wal')
    observed = []

    def failed_start():
        store.audit(None, 'startup')
        observed.append(wal.exists())
        raise RuntimeError('startup failure')

    monkeypatch.setattr(handler.background_services[0], 'start', failed_start)
    with pytest.raises(RuntimeError, match='startup failure'):
        ThreadingHTTPServer(('127.0.0.1', 0), handler)
    assert observed == [True]
    assert not wal.exists()
