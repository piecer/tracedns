"""Read-mostly session authentication with real SQLite clocks and writers."""
import sqlite3
from contextlib import closing, contextmanager

import pytest

from security.store import SecurityStore


@pytest.fixture
def session(tmp_path):
    now = [1000.0]
    store = SecurityStore(tmp_path / 'private' / 'auth.db', create=True, clock=lambda: now[0])
    password = 'session fixture password'
    user = store.bootstrap('admin', password)
    assert user is not None
    token, _ = store.login('admin', password, '192.0.2.1')
    return store, token, {**user, 'session_id': store.sessions(user['id'])[0]['id']}, now


@pytest.mark.parametrize(('idle', 'interval'), [(1800, 60), (10, 5)])
def test_only_due_touches_take_a_writer(session, monkeypatch, idle, interval):
    store, token, principal, now = session
    store.idle_seconds = idle
    now[0] += interval - 0.01
    connect = sqlite3.connect
    reads = []

    def reader(path, **options):
        assert str(path).endswith('?mode=ro') and options.get('uri') is True
        db = connect(path, **options)
        db.set_trace_callback(reads.append)
        return db

    with closing(connect(store.path)) as writer, writer, monkeypatch.context() as patch:
        writer.execute('BEGIN IMMEDIATE')
        patch.setattr(sqlite3, 'connect', reader)
        assert store.authenticate(token) == principal
        assert store.authenticate('not-the-right-token-either') is None
        now[0] = 1000 + interval
        assert store.authenticate(token, touch=False) == principal
        assert writer.execute('SELECT last_seen FROM sessions').fetchone() == (1000,)
    assert reads and all(sql.startswith('SELECT') for sql in reads)
    assert store.authenticate(token) == principal
    assert store.sessions(principal['id'])[0]['last_seen'] == now[0]
    now[0] += 1
    with monkeypatch.context() as patch:
        patch.setattr(sqlite3, 'connect', reader)
        assert store.authenticate(token) == principal


@pytest.mark.parametrize('race', ['refresh', 'revoke', 'replace', 'reassign', 'deactivate', 'idle', 'absolute', 'role'])
def test_due_touch_rechecks_identity_deadlines_and_last_seen(session, monkeypatch, race):
    store, token, principal, now = session
    now[0] += 60
    original = store._db

    @contextmanager
    def racing_writer():
        with closing(sqlite3.connect(store.path)) as other, other:
            if race == 'refresh':
                other.execute('UPDATE sessions SET last_seen=1060')
                now[0] += 1
            elif race == 'revoke':
                other.execute('DELETE FROM sessions')
            elif race == 'replace':
                other.execute("UPDATE sessions SET id='replacement'")
            elif race == 'reassign':
                other.execute("INSERT INTO users SELECT 'other','other',password_hash,'viewer',1,0 FROM users")
                other.execute("UPDATE sessions SET user_id='other'")
            elif race == 'deactivate':
                other.execute('UPDATE users SET active=0')
            elif race == 'idle':
                now[0] = 1000 + store.idle_seconds
            elif race == 'absolute':
                other.execute('UPDATE sessions SET expires=1061')
                now[0] += 1
            elif race == 'role':
                other.execute("UPDATE users SET role='operator',must_change_password=1")
        with original() as db:
            yield db

    monkeypatch.setattr(store, '_db', racing_writer)
    expected = {'refresh': principal, 'role': {**principal, 'role': 'operator', 'must_change_password': True}}
    assert store.authenticate(token) == expected.get(race)
    with closing(sqlite3.connect(store.path)) as db:
        seen = db.execute('SELECT last_seen FROM sessions').fetchall()
    if race in ('replace', 'reassign'):
        assert seen == [(1000,)]
    elif race in expected:
        assert seen == [(1060,)]
    else:
        assert seen == []
