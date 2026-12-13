"""Concurrency and availability contracts for the private account store."""
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from types import SimpleNamespace

import pytest

from security import store as store_module
from security.store import SecurityError, SecurityStore

PASSWORD = 'fixture-only password for tests'
IP = '192.0.2.1'


@pytest.fixture
def passwords():
    # Keep the module's dummy Argon2 hash out of test collection.
    from security import passwords
    return passwords


@pytest.fixture
def account(tmp_path):
    now = [1000.0]
    store = SecurityStore(tmp_path / 'private' / 'auth.db', create=True, clock=lambda: now[0])
    admin = store.bootstrap('admin', PASSWORD)
    return store, admin, now


def rows(store, sql):
    with closing(sqlite3.connect(store.path.as_uri() + '?mode=ro', uri=True)) as db:
        return db.execute(sql).fetchall()


def test_login_commits_reservation_and_releases_writer_before_verification(account, passwords, monkeypatch):
    store, admin, now = account
    verify = passwords.verify_password

    def observe(encoded, password):
        assert rows(store, 'SELECT username,source_ip,timestamp FROM login_attempts') == [('admin', IP, 1000)]
        with closing(sqlite3.connect(store.path, timeout=0)) as writer, writer:
            writer.execute('BEGIN IMMEDIATE')
            writer.execute("INSERT INTO login_attempts VALUES(NULL,1001,'admin',?)", (IP,))
        now[0] += 2
        return verify(encoded, password)

    monkeypatch.setattr(passwords, 'verify_password', observe)
    token, principal = store.login('ADMIN', PASSWORD, IP, 'request')
    assert principal == admin and store.authenticate(token)['id'] == admin['id']
    assert rows(store, 'SELECT created,last_seen,expires FROM sessions') == [(1002, 1002, 1002 + store.absolute_seconds)]
    assert rows(store, 'SELECT timestamp FROM login_attempts') == [(1001,)]
    assert rows(store, "SELECT outcome,status,request_id FROM audit_events WHERE action='auth.login'") == [
        ('success', 200, 'request')]


@pytest.mark.parametrize('change', ["id='replacement'", "username='renamed'", "role='viewer'",
                                    'active=0', 'must_change_password=1', "password_hash=password_hash||'x'"])
def test_login_rejects_changed_credential_snapshot(account, passwords, monkeypatch, change):
    store, _, _ = account
    verify = passwords.verify_password

    def change_after_verification(encoded, password):
        assert verify(encoded, password)
        with closing(sqlite3.connect(store.path, timeout=0)) as db, db:
            db.execute('UPDATE users SET ' + change)
        return True

    monkeypatch.setattr(passwords, 'verify_password', change_after_verification)
    with pytest.raises(SecurityError, match='Invalid credentials') as exc:
        store.login('admin', PASSWORD, IP)
    assert exc.value.status == 401
    assert rows(store, 'SELECT id FROM sessions') == []
    assert rows(store, 'SELECT username FROM login_attempts') == [('admin',)]
    assert rows(store, "SELECT outcome,status FROM audit_events WHERE action='auth.login'") == [('failure', 401)]


def test_failed_success_audit_rolls_back_session_but_not_reservation(account):
    store, _, _ = account
    with closing(sqlite3.connect(store.path)) as db, db:
        db.execute("CREATE TRIGGER fail_login AFTER INSERT ON audit_events "
                   "WHEN NEW.action='auth.login' AND NEW.outcome='success' "
                   "BEGIN SELECT RAISE(ABORT,'audit failed'); END")
    with pytest.raises(sqlite3.DatabaseError, match='audit failed'):
        store.login('admin', PASSWORD, IP)
    assert rows(store, 'SELECT id FROM sessions') == []
    assert rows(store, 'SELECT username FROM login_attempts') == [('admin',)]
    assert rows(store, "SELECT id FROM audit_events WHERE action='auth.login'") == []


def rejected(store, username, ip, password=None):
    with pytest.raises(SecurityError, match='Invalid credentials') as exc:
        store.login(username, password, ip)
    return exc.value.status


def test_pair_limit_does_not_lock_account_across_ips(account, passwords, monkeypatch):
    store, admin, now = account
    monkeypatch.setattr(store_module, 'time', SimpleNamespace(sleep=lambda _: None, monotonic=time.monotonic))
    verify = passwords.verify_password
    verified = []

    def observe(encoded, password):
        verified.append(True)
        return verify(encoded, password)

    monkeypatch.setattr(passwords, 'verify_password', observe)
    for ip in (IP, '192.0.2.2'):
        for _ in range(5):
            assert rejected(store, 'ADMIN', ip) == 401
        restarted = SecurityStore(store.path, clock=store.clock)
        assert rejected(restarted, 'admin', ip, PASSWORD) == 429
        assert rejected(restarted, 'other', ip) == 401
    assert len(verified) == 12
    assert store.login('admin', PASSWORD, '192.0.2.3')[1] == admin
    now[0] += 900
    assert store.login('admin', PASSWORD, IP)[1] == admin
    assert rows(store, 'SELECT id FROM login_attempts') == []


@pytest.mark.parametrize('username', ['admin', 'missing'])
def test_cross_ip_backoff_progresses_outside_writer_and_caps(account, monkeypatch, username):
    store, _, now = account
    delays = []

    def delay(seconds):
        with closing(sqlite3.connect(store.path, timeout=0)) as writer, writer:
            writer.execute('BEGIN IMMEDIATE')
            assert writer.execute('SELECT COUNT(*) FROM login_attempts').fetchone()[0] == i
        delays.append(seconds)

    monkeypatch.setattr(store_module, 'time', SimpleNamespace(sleep=delay, monotonic=time.monotonic))
    for i in range(1, 13):
        assert rejected(store, username.upper() if i % 2 else username, f'192.0.2.{i}') == 401
    assert len(delays) >= 3 and 0 < delays[0] < delays[1] < delays[-1] <= 0.5
    assert delays == sorted(delays) and delays[-2] == delays[-1]
    before = delays.copy()
    assert rejected(store, 'another', IP) == 401
    now[0] += 900
    assert rejected(store, username, IP) == 401
    assert delays == before


def test_verifier_capacity_is_shared_and_released_on_exception(account, passwords, monkeypatch):
    store, admin, _ = account
    other = SecurityStore(store.path, clock=store.clock)
    entered = threading.Barrier(3)
    release = threading.Event()

    def hold(encoded, password):
        if password == 'overflow':
            pytest.fail('excess request reached verification')
        entered.wait(5)
        assert release.wait(5)
        raise RuntimeError('verifier failed')

    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=2) as pool:
        patch.setattr(passwords, 'verify_password', hold)
        pending = [pool.submit(target.login, 'admin', 'pending', IP) for target in (store, other)]
        try:
            entered.wait(5)
            assert rejected(other, 'fresh', '192.0.2.2', 'overflow') == 429
        finally:
            release.set()
        for result in pending:
            with pytest.raises(RuntimeError, match='verifier failed'):
                result.result(timeout=5)
    assert rows(store, 'SELECT username FROM login_attempts') == [('admin',), ('admin',)]
    assert store.login('admin', PASSWORD, '192.0.2.3')[1] == admin


@pytest.mark.parametrize('pair', [False, True])
def test_last_attempt_is_reserved_across_independent_stores(account, passwords, monkeypatch, pair):
    store, _, now = account
    other = SecurityStore(store.path, clock=store.clock)
    with closing(sqlite3.connect(store.path)) as db, db:
        db.executemany('INSERT INTO login_attempts VALUES(NULL,?,?,?)',
                       [(now[0], 'admin' if pair else f'user{i}', IP) for i in range(4 if pair else 9)])
    held, release = threading.Event(), threading.Event()

    def hold(encoded, password):
        assert password == 'first'
        held.set()
        assert release.wait(5)
        return False

    monkeypatch.setattr(passwords, 'verify_password', hold)
    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(rejected, store, 'admin', IP, 'first')
        try:
            assert held.wait(5)
            assert rejected(other, 'ADMIN', IP, 'second') == 429
        finally:
            release.set()
        assert first.result(timeout=5) == 401
    assert rows(store, 'SELECT COUNT(*) FROM login_attempts') == [(6 if pair else 10,)]


def test_full_attempt_store_preserves_live_limits_until_expiry(account, passwords, monkeypatch):
    store, admin, now = account
    session, _ = store.login('admin', PASSWORD, '192.0.2.3')
    with closing(sqlite3.connect(store.path)) as db, db:
        db.executemany('INSERT INTO login_attempts VALUES(NULL,?,?,?)',
                       [(now[0], 'admin', IP)] * 5)
        db.executemany('INSERT INTO login_attempts VALUES(NULL,?,?,?)',
                       ((now[0] - 899, 'other', f'2001:db8::{i:x}') for i in range(9995)))
    # A new source must not discard the oldest still-live attempt, even
    # temporarily: a successful login only consumes its own reservation.
    other = SecurityStore(store.path, clock=store.clock)
    before = rows(store, 'SELECT * FROM login_attempts ORDER BY id')
    with monkeypatch.context() as patch:
        patch.setattr(passwords, 'verify_password', lambda *_: pytest.fail('no capacity for verification'))
        assert rejected(other, 'admin', '192.0.2.2', PASSWORD) == 429
        assert rejected(store, 'admin', IP, PASSWORD) == 429
    assert rows(store, 'SELECT * FROM login_attempts ORDER BY id') == before
    assert store.authenticate(session, touch=False)['id'] == admin['id']
    now[0] += 1
    assert other.login('admin', PASSWORD, '192.0.2.2')[1] == admin
    assert rows(store, 'SELECT * FROM login_attempts ORDER BY id') == before[:5]
    assert rejected(store, 'admin', IP, PASSWORD) == 429


def test_unrecorded_attempt_cannot_reach_verifier(account, passwords, monkeypatch):
    store, _, _ = account
    with closing(sqlite3.connect(store.path)) as db, db:
        db.execute('CREATE TRIGGER skip BEFORE INSERT ON login_attempts BEGIN SELECT RAISE(IGNORE); END')
    monkeypatch.setattr(passwords, 'verify_password', lambda *_: pytest.fail('no durable reservation'))
    with pytest.raises(sqlite3.DatabaseError):
        store.login('admin', PASSWORD, IP)
    assert rows(store, 'SELECT id FROM sessions') == []


@pytest.mark.parametrize('table', ['audit_events', 'sessions'])
def test_ignored_login_write_is_not_a_success(account, table):
    store, _, _ = account
    with closing(sqlite3.connect(store.path)) as db, db:
        db.execute(f'CREATE TRIGGER skip BEFORE INSERT ON {table} BEGIN SELECT RAISE(IGNORE); END')
    with pytest.raises(sqlite3.DatabaseError):
        store.login('admin', PASSWORD, IP)
    assert rows(store, 'SELECT id FROM sessions') == []
    assert rows(store, 'SELECT username FROM login_attempts') == [('admin',)]
    assert rows(store, "SELECT id FROM audit_events WHERE action='auth.login'") == []


def test_password_change_rechecks_after_unlocked_verification(account, passwords, monkeypatch):
    store, admin, _ = account
    verify = passwords.verify_password
    recovery = 'fixture-only recovery password'

    def reset(encoded, password):
        assert verify(encoded, password)
        with closing(sqlite3.connect(store.path, timeout=0)) as writer, writer:
            writer.execute('BEGIN IMMEDIATE')
        store.local_reset_password('admin', recovery)
        return True

    with monkeypatch.context() as patch:
        patch.setattr(passwords, 'verify_password', reset)
        with pytest.raises(SecurityError, match='Invalid credentials') as exc:
            store.change_password(admin['id'], PASSWORD, 'different fixture password', actor=admin)
        assert exc.value.status == 401
    assert store.login('admin', recovery, IP)[1]['must_change_password'] is True
    assert store.audit_list(action='account.password_change')['total'] == 0


@pytest.mark.parametrize('elapsed', [899, 900, 901])
def test_verification_must_finish_within_its_own_attempt_window(account, passwords, monkeypatch, elapsed):
    store, admin, now = account
    verify = passwords.verify_password

    def delayed(encoded, password):
        assert verify(encoded, password)
        now[0] += elapsed
        return True

    with monkeypatch.context() as patch:
        patch.setattr(passwords, 'verify_password', delayed)
        if elapsed < 900:
            assert store.login('admin', PASSWORD, IP)[1] == admin
            assert rows(store, 'SELECT timestamp FROM login_attempts') == []
            return
        # No second login came along to prune the original reservation.
        assert rejected(store, 'admin', IP, PASSWORD) == 401
    assert rows(store, 'SELECT id FROM sessions') == []
    assert rows(store, "SELECT outcome FROM audit_events WHERE action='auth.login'") == [('failure',)]
    assert store.login('admin', PASSWORD, IP)[1] == admin
    assert rows(store, 'SELECT timestamp FROM login_attempts') == []


@pytest.mark.parametrize('elapsed', [1, 900])
def test_replaced_reservation_cannot_be_spent_by_stale_login(account, passwords, monkeypatch, elapsed):
    store, _, now = account
    verify = passwords.verify_password

    def replace(encoded, password):
        assert verify(encoded, password)
        now[0] += elapsed
        with closing(sqlite3.connect(store.path, timeout=0)) as db, db:
            original, = db.execute('SELECT id FROM login_attempts').fetchone()
            db.execute('DELETE FROM login_attempts')
            # Force key reuse even before expiry so the age check alone cannot pass this test.
            db.execute("INSERT INTO login_attempts VALUES(?,?,'admin',?)", (original, now[0], IP))
        return True

    monkeypatch.setattr(passwords, 'verify_password', replace)
    assert rejected(store, 'admin', IP, PASSWORD) == 401
    assert rows(store, 'SELECT timestamp FROM login_attempts') == [(now[0],)]
    assert rows(store, 'SELECT id FROM sessions') == []


def test_unknown_source_is_one_shared_bucket(account):
    store, admin, now = account
    with closing(sqlite3.connect(store.path)) as db, db:
        db.executemany('INSERT INTO login_attempts VALUES(NULL,?,?,NULL)',
                       [(now[0], f'user{i}') for i in range(10)])
    assert rejected(store, 'admin', None) == 429
    now[0] += 900
    assert store.login('admin', PASSWORD, None)[1] == admin
