"""Private SQLite accounts, sessions, and transactional audit storage."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass

from local_ai.provider_outcomes import HTTP_REJECTION_CODES


# AI operations have a short lock wait and a cooperative SQLite VM work budget.
# These do not promise a hard deadline for filesystem syscalls or fsync.
_AI_BUSY_SECONDS = 0.25
_AI_SQL_SECONDS = 1.0

_LOGIN_WINDOW_SECONDS = 900
_LOGIN_ATTEMPT_LIMIT = 10_000
_LOGIN_IP_LIMIT = 10
_LOGIN_PAIR_LIMIT = 5
_LOGIN_DELAYS = (0, 0, 0.05, 0.1, 0.2, 0.4, 0.5)
# Bound admission (including sleepers) across stores. The separate Argon2
# semaphore also covers account creation, reset and password changes.
_LOGIN_SLOTS = threading.BoundedSemaphore(2)

_DENIAL_WINDOW_SECONDS = 60
_DENIAL_PER_SOURCE = 3
_DENIAL_PER_ACTION = 8


@dataclass(frozen=True)
class _LoginReservation:
    id: int
    started: float
    delay: float


class SecurityError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


class SecurityStore:
    def __init__(self, path, *, create=False, idle_seconds=1800,
                 absolute_seconds=43200, retention_days=180, clock=time.time):
        self.path = Path(path).absolute()
        self.clock = clock
        self.idle_seconds = idle_seconds
        self.absolute_seconds = absolute_seconds
        self.retention_days = retention_days
        self._denial_lock = threading.Lock()
        self._denials = {'access.denied': [], 'auth.login': [], 'auth.login_limited': []}
        if not self.path.exists():
            if not create:
                raise SecurityError('Security database is not initialized', 503)
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if self.path.parent.stat().st_mode & 0o077:
                raise SecurityError('Use a private directory for the security database', 503)
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
            with self._db() as db:
                db.executescript('''
                CREATE TABLE schema_version(version INTEGER NOT NULL);
                INSERT INTO schema_version VALUES(1);
                CREATE TABLE audit_events(id TEXT PRIMARY KEY, timestamp REAL,
                  actor_user_id TEXT, actor_username TEXT, actor_role TEXT,
                  action TEXT, target TEXT, outcome TEXT, request_id TEXT,
                  source_ip TEXT, details TEXT, status INTEGER, job_id TEXT);
                CREATE TABLE sessions(id TEXT PRIMARY KEY, digest TEXT UNIQUE NOT NULL,
                  user_id TEXT NOT NULL REFERENCES users(id), created REAL,
                  last_seen REAL, expires REAL);
                CREATE TABLE login_attempts(id INTEGER PRIMARY KEY, timestamp REAL,
                  username TEXT, source_ip TEXT);
                CREATE INDEX attempt_time ON login_attempts(timestamp);
                CREATE INDEX session_user ON sessions(user_id);
                CREATE TABLE users(id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL,
                  password_hash TEXT NOT NULL, role TEXT NOT NULL,
                  active INTEGER NOT NULL, must_change_password INTEGER NOT NULL);
                ''')
        if self.path.is_symlink() or self.path.parent.is_symlink():
            raise SecurityError('Unsafe security database path', 503)
        if self.path.stat().st_mode & 0o077 or self.path.parent.stat().st_mode & 0o077:
            raise SecurityError('Security database requires private permissions', 503)
        with self._db() as db:
            try:
                versions = db.execute('SELECT version FROM schema_version').fetchall()
                if len(versions) != 1 or versions[0][0] != 1:
                    raise SecurityError('Unsupported security schema', 503)
                db.execute('SELECT id FROM users LIMIT 1')
            except sqlite3.DatabaseError as exc:
                raise SecurityError('Invalid security schema', 503) from exc

    def open_wal_anchor(self):
        """Keep last-close checkpointing out of short HTTP transactions.

        The listening server only closes this connection (possibly from its
        shutdown thread). No request uses it and no read transaction stays open.
        """
        db = sqlite3.connect(self.path.as_uri() + '?mode=rw', uri=True, check_same_thread=False)
        try:
            db.execute('SELECT version FROM schema_version').fetchall()
            return db
        except BaseException:
            db.close()
            raise

    @contextmanager
    def _db(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            db.execute('PRAGMA foreign_keys=ON')
            db.execute('PRAGMA journal_mode=WAL')
            db.execute('BEGIN IMMEDIATE')
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    @contextmanager
    def _read_db(self):
        """Session and AI reads never take a writer or reconfigure the journal."""
        db = sqlite3.connect(self.path.as_uri() + '?mode=ro', uri=True, timeout=_AI_BUSY_SECONDS)
        db.row_factory = sqlite3.Row
        try:
            deadline = time.monotonic() + _AI_SQL_SECONDS
            db.set_progress_handler(lambda: time.monotonic() >= deadline, 1000)
            yield db
        finally:
            db.close()

    @contextmanager
    def _llm_db(self):
        """Short AI-only writer transaction; legacy security waits are unchanged."""
        db = sqlite3.connect(self.path.as_uri() + '?mode=rw', uri=True, timeout=_AI_BUSY_SECONDS)
        db.row_factory = sqlite3.Row
        try:
            deadline = time.monotonic() + _AI_SQL_SECONDS
            db.set_progress_handler(lambda: time.monotonic() >= deadline, 1000)
            db.execute('BEGIN IMMEDIATE')
            yield db
            db.commit()
        except BaseException:
            db.set_progress_handler(None, 0)
            db.rollback()
            raise
        finally:
            db.close()

    def ensure_llm_interlock(self):
        """Explicit enabled-feature setup, never called by ordinary startup."""
        with self._llm_db() as db:
            db.execute("CREATE INDEX IF NOT EXISTS audit_llm_provider ON audit_events(action) "
                       "WHERE action='llm.provider'")

    def audit_llm_lifecycle(self, job_id, actor, *, kind, outcome, error=None,
                            request_id='', source_ip=''):
        """Fixed grammar, short AI transaction, once per intent/terminal phase.

        No prompt, model prose, bearer or session digest is accepted. Return
        False for an existing phase; never overwrite a prior terminal outcome.
        """
        import ipaddress
        import re
        from local_ai.contracts import ERROR_STATUS

        if (type(job_id) is not str or re.fullmatch('[0-9a-f]{32}', job_id) is None
                or type(kind) is not str or kind not in ('delivery', 'relationship_pair', 'decoder_suggest')
                or type(outcome) is not str or outcome not in ('started', 'completed', 'failed', 'cancelled')
                or (error is not None and (type(error) is not str or error not in ERROR_STATUS))
                or (outcome == 'failed') != (error is not None)
                or type(request_id) is not str or re.fullmatch('[A-Za-z0-9_.:-]{0,128}', request_id) is None
                or type(source_ip) is not str or len(source_ip) > 45):
            raise SecurityError('Invalid lifecycle audit')
        if source_ip:
            try:
                ipaddress.ip_address(source_ip)
            except ValueError:
                raise SecurityError('Invalid lifecycle audit') from None
        safe_actor = None
        if actor is not None:
            if (type(actor) is not dict or type(actor.get('id')) is not str
                    or re.fullmatch('[0-9a-f]{32}', actor['id']) is None
                    or type(actor.get('username')) is not str
                    or re.fullmatch('[A-Za-z0-9_.@-]{1,64}', actor['username']) is None
                    or actor.get('role') not in ('admin', 'operator', 'viewer')):
                raise SecurityError('Invalid lifecycle audit')
            safe_actor = {key: actor[key] for key in ('id', 'username', 'role')}
        with self._llm_db() as db:
            # Separate from the interlock index, so ordinary feature-disabled
            # startup and legacy audit behavior are not changed.
            db.execute("CREATE INDEX IF NOT EXISTS audit_llm_lifecycle ON audit_events(job_id) "
                       "WHERE action='llm.lifecycle'")
            prior = db.execute("SELECT outcome FROM audit_events WHERE action='llm.lifecycle' "
                               "AND job_id=? ORDER BY rowid DESC LIMIT 1", (job_id,)).fetchone()
            if prior and (outcome == 'started' or prior['outcome'] != 'started'):
                return False
            if not prior and outcome != 'started':
                raise SecurityError('Invalid lifecycle audit')
            status = ERROR_STATUS[error] if error else (None if outcome == 'started' else 200)
            self._audit(db, safe_actor, 'llm.lifecycle', kind, outcome,
                        request_id=request_id, source_ip=source_ip, status=status, job_id=job_id)
            return True

    @staticmethod
    def _llm_provider_state(db):
        # Insertion order, not wall-clock time, defines the latest reservation.
        row = db.execute("SELECT job_id,outcome,status FROM audit_events WHERE action='llm.provider' "
                         "ORDER BY rowid DESC LIMIT 1").fetchone()
        if row is None:
            return {'blocked': False, 'job_id': None, 'outcome': 'absent'}
        rejected = (row['outcome'] == 'http_rejected' and type(row['status']) is int
                    and row['status'] in HTTP_REJECTION_CODES)
        return {'blocked': not rejected and row['outcome'] not in ('settled', 'operator_confirmed_stopped'),
                'job_id': row['job_id'], 'outcome': row['outcome']}

    def llm_provider_state(self):
        """Read durable state; absent has job_id=None and outcome='absent'.

        Storage errors propagate and must fail closed in the caller.
        """
        with self._read_db() as db:
            return self._llm_provider_state(db)

    @staticmethod
    def _llm_job_id(job_id):
        if not isinstance(job_id, str) or not job_id:
            raise SecurityError('Invalid provider job ID')

    def begin_llm_provider(self, job_id, actor, *, request_id='', source_ip=''):
        """Reserve before HTTP send; False means an unsettled reservation exists.

        The service supplies a fresh, never-reused job ID and an authorized
        actor. This helper owns physical capacity, not session authorization.
        """
        self._llm_job_id(job_id)
        with self._llm_db() as db:
            if self._llm_provider_state(db)['blocked']:
                return False
            self._audit(db, actor, 'llm.provider', outcome='started', request_id=request_id,
                        source_ip=source_ip, job_id=job_id)
            return True

    def settle_llm_provider(self, job_id, *, actor=None):
        """Caller must have accepted a complete native envelope with done is True.

        This records that proof, not an HTTP disconnect, timeout or model JSON
        validation result. Audit failure propagates and preserves the interlock.
        """
        self._llm_job_id(job_id)
        with self._llm_db() as db:
            state = self._llm_provider_state(db)
            if not state['blocked'] or state['job_id'] != job_id:
                return False
            self._audit(db, actor, 'llm.provider', outcome='settled', job_id=job_id)
            return True

    def reject_llm_provider(self, job_id, *, actor=None, http_status):
        """Record a complete bounded rejection from the configured endpoint.

        Only a trusted transport receipt qualifies, not a status line, exception,
        timeout, settings edit or operator assertion. No upstream body is kept.
        """
        self._llm_job_id(job_id)
        if type(http_status) is not int or http_status not in HTTP_REJECTION_CODES:
            raise SecurityError('Invalid provider rejection')
        with self._llm_db() as db:
            state = self._llm_provider_state(db)
            if not state['blocked'] or state['job_id'] != job_id:
                return False
            self._audit(db, actor, 'llm.provider', outcome='http_rejected',
                        status=http_status, job_id=job_id)
            return True

    def acknowledge_llm_provider_stopped(self, job_id, *, tracedns_stopped, provider_stopped):
        """Offline human attestation, NOT observed completion or a stop action.

        Return False when the exact job is not outstanding; require literal
        True for both attestations. Never expose this operation over HTTP.
        """
        self._llm_job_id(job_id)
        if tracedns_stopped is not True or provider_stopped is not True:
            raise SecurityError('Both stopped attestations are required')
        with self._llm_db() as db:
            state = self._llm_provider_state(db)
            if not state['blocked'] or state['job_id'] != job_id:
                return False
            self._audit(db, None, 'llm.provider', outcome='operator_confirmed_stopped', job_id=job_id)
            return True

    def has_admin(self):
        with self._db() as db:
            return bool(db.execute("SELECT 1 FROM users WHERE role='admin' AND active=1").fetchone())

    @staticmethod
    def _safe(row):
        if row is None:
            return None
        return {key: bool(row[key]) if key in ('active', 'must_change_password')
                else row[key] for key in
                ('id', 'username', 'role', 'active', 'must_change_password')}

    @staticmethod
    def _username(username):
        import re
        if not isinstance(username, str) or not re.fullmatch(r'[A-Za-z0-9_.@-]{1,64}', username):
            raise SecurityError('Invalid username')
        return username.lower()

    def _actor(self, db, actor, *, admin=False, user_id=None):
        row = db.execute('SELECT * FROM users WHERE id=?',
                         (actor.get('id') if isinstance(actor, dict) else actor,)).fetchone()
        if not row or not row['active'] or (admin and row['role'] != 'admin'):
            raise SecurityError('Forbidden', 403)
        if user_id and row['id'] != user_id and row['role'] != 'admin':
            raise SecurityError('Forbidden', 403)
        return self._safe(row)

    def _audit(self, db, actor, action, target='', outcome='success', request_id='',
               source_ip='', details=None, status=None, job_id=None):
        actor = actor if isinstance(actor, dict) else {'username': 'system', 'role': 'system'}
        clean = {key: value for key, value in (details or {}).items()
                 if key in ('active', 'must_change_password', 'count')
                 and isinstance(value, (bool, int))}
        if (details or {}).get('role') in ('admin', 'operator', 'viewer'):
            clean['role'] = details['role']
        resend_id = (details or {}).get('resend_id')
        if (action in ('post:/delivery-resend/preview', 'post:/delivery-resend') and
                isinstance(resend_id, str) and len(resend_id) == 32 and
                all(ch in '0123456789abcdef' for ch in resend_id)):
            clean['resend_id'] = resend_id
        event_id = secrets.token_hex(16)
        inserted = db.execute('INSERT INTO audit_events VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
                              (event_id, self.clock(), actor.get('id'), actor.get('username'),
                               actor.get('role'), action, str(target), outcome, request_id,
                               source_ip, json.dumps(clean), status, job_id))
        if inserted.rowcount != 1:
            raise sqlite3.DatabaseError('Audit event not recorded')
        return event_id

    def get_user(self, user_id):
        with self._db() as db:
            return self._safe(db.execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone())

    def list_users(self):
        with self._db() as db:
            return [self._safe(row) for row in db.execute('SELECT * FROM users ORDER BY username')]

    def _insert_user(self, db, username, encoded, role, must_change):
        if role not in ('admin', 'operator', 'viewer'):
            raise SecurityError('Invalid role')
        user_id = secrets.token_hex(16)
        try:
            db.execute('INSERT INTO users VALUES(?,?,?,?,1,?)',
                       (user_id, username, encoded, role, int(must_change)))
        except sqlite3.IntegrityError as exc:
            raise SecurityError('Username already exists', 409) from exc
        return self._safe(db.execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone())

    def bootstrap(self, username, password):
        from .passwords import hash_password
        username = self._username(username)
        encoded = hash_password(password)
        with self._db() as db:
            if db.execute('SELECT 1 FROM users LIMIT 1').fetchone():
                raise SecurityError('Already bootstrapped', 409)
            user = self._insert_user(db, username, encoded, 'admin', False)
            self._audit(db, user, 'account.bootstrap', user['id'])
            return user

    def create_user(self, username, password, role, *, actor, request_id='', source_ip=''):
        from .passwords import hash_password
        username = self._username(username)
        encoded = hash_password(password)
        with self._db() as db:
            principal = self._actor(db, actor, admin=True)
            user = self._insert_user(db, username, encoded, role, True)
            self._audit(db, principal, 'account.create', user['id'],
                        request_id=request_id, source_ip=source_ip, details={'role': role})
            return user

    @staticmethod
    def _digest(token):
        if not isinstance(token, str) or not 20 <= len(token) <= 128:
            return ''
        return hashlib.sha256(token.encode()).hexdigest()

    def _reserve_login(self, username, source_ip):
        # Pending work counts as a failure until the session and audit commit.
        with self._db() as db:
            now = self.clock()
            db.execute('DELETE FROM login_attempts WHERE timestamp<=?', (now - _LOGIN_WINDOW_SECONDS,))
            ip_count, pair_count = db.execute(
                'SELECT COUNT(*),COUNT(CASE WHEN username=? THEN 1 END) FROM login_attempts WHERE source_ip IS ?',
                (username, source_ip)).fetchone()
            user = db.execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
            if ip_count >= _LOGIN_IP_LIMIT:
                return user, None
            if db.execute('SELECT COUNT(*) FROM login_attempts').fetchone()[0] >= _LOGIN_ATTEMPT_LIMIT:
                return user, None
            # Even pair-limited requests consume the shared source budget, but
            # must not extend a pair's lockout or penalize that name elsewhere.
            limited = pair_count >= _LOGIN_PAIR_LIMIT
            inserted = db.execute('INSERT INTO login_attempts(timestamp,username,source_ip) VALUES(?,?,?)',
                                  (now, '' if limited else username, source_ip))
            attempt = inserted.lastrowid
            if inserted.rowcount != 1 or attempt is None:
                raise sqlite3.DatabaseError('Login reservation not recorded')
            if limited:
                return user, None
            # Include pending attempts from all IPs, but never ban a name.
            count = db.execute('SELECT COUNT(*) FROM login_attempts WHERE username=?', (username,)).fetchone()[0]
            delay = _LOGIN_DELAYS[min(count - 1, len(_LOGIN_DELAYS) - 1)]
            return user, _LoginReservation(attempt, now, delay)

    def _verify_login(self, username, password, source_ip):
        if not _LOGIN_SLOTS.acquire(blocking=False):
            return None, None, False
        try:
            user, reservation = self._reserve_login(username, source_ip)
            if reservation is None:
                return user, None, False
            if reservation.delay:
                time.sleep(reservation.delay)
            from .passwords import verify_password
            valid = verify_password(user['password_hash'] if user else None, password)
            return user, reservation, valid
        finally:
            _LOGIN_SLOTS.release()

    def login(self, username, password, source_ip, request_id=''):
        try:
            username = self._username(username)
        except SecurityError:
            username = '<invalid>'
        user, reservation, valid = self._verify_login(username, password, source_ip)
        principal = self._safe(user)
        if reservation is None:
            self._public_denial(principal, 'auth.login_limited', 'failure', request_id, source_ip, 429)
            raise SecurityError('Invalid credentials', 429)

        if valid and user and user['active'] == 1:
            token = self._commit_login(user, reservation, source_ip, request_id)
            if token:
                return token, principal
        self._public_denial(principal, 'auth.login', 'failure', request_id, source_ip, 401)
        raise SecurityError('Invalid credentials', 401)

    def _commit_login(self, user, reservation, source_ip, request_id):
        with self._db() as db:
            # Compare the complete verified row, not just the login name or hash.
            if db.execute('SELECT * FROM users WHERE id=?', (user['id'],)).fetchone() != user:
                return None
            # Pruning is demand-driven. A slow verifier can outlive its own
            # reservation even when no other login has touched the table.
            now = self.clock()
            if reservation.started <= now - _LOGIN_WINDOW_SECONDS:
                return None
            # Expiry can retire a pending attempt. A recycled integer key
            # alone is not proof that we still own it.
            spent = db.execute('DELETE FROM login_attempts WHERE id=? AND timestamp=? AND username=? AND source_ip IS ?',
                               (reservation.id, reservation.started, user['username'], source_ip))
            if spent.rowcount != 1:
                return None
            token = secrets.token_urlsafe(32)
            db.execute('DELETE FROM sessions WHERE expires<=? OR last_seen<=?',
                       (now, now - self.idle_seconds))
            inserted = db.execute('INSERT INTO sessions VALUES(?,?,?,?,?,?)',
                                  (secrets.token_hex(16), self._digest(token), user['id'],
                                   now, now, now + self.absolute_seconds))
            if inserted.rowcount != 1:
                raise sqlite3.DatabaseError('Session not recorded')
            self._audit(db, self._safe(user), 'auth.login', request_id=request_id, source_ip=source_ip, status=200)
            return token

    def _session_state(self, db, digest):
        row = db.execute('SELECT users.*, sessions.id AS session_id, last_seen, expires '
                         'FROM sessions JOIN users ON users.id=sessions.user_id WHERE digest=?',
                         (digest,)).fetchone()
        now = self.clock()
        if not row or not row['active'] or row['expires'] <= now or row['last_seen'] + self.idle_seconds <= now:
            return row, now, None
        principal = self._safe(row)
        if principal is not None:
            principal['session_id'] = row['session_id']
        return row, now, principal

    def authenticate(self, token, *, touch=True):
        digest = self._digest(token)
        interval = min(60, self.idle_seconds / 2)
        with self._read_db() as db:
            row, now, principal = self._session_state(db, digest)
        if not touch or not row or (principal and now < row['last_seen'] + interval):
            return principal

        # Do not promote a stale read transaction. A waiting writer must
        # recheck the same session, current authority, expiry and touch age.
        with self._db() as db:
            current, now, principal = self._session_state(db, digest)
            if not current or current['session_id'] != row['session_id'] or current['id'] != row['id']:
                return None
            if not principal:
                db.execute('DELETE FROM sessions WHERE id=?', (current['session_id'],))
            elif now >= current['last_seen'] + interval:
                db.execute('UPDATE sessions SET last_seen=? WHERE id=?', (now, current['session_id']))
            return principal

    def authorize_session(self, session_id, user_id, allowed_roles):
        """Revalidate an exact AI owner without retaining or touching a bearer."""
        with self._read_db() as db:
            row = db.execute('SELECT users.*, sessions.id AS session_id, last_seen, expires '
                             'FROM sessions JOIN users ON users.id=sessions.user_id '
                             'WHERE sessions.id=? AND users.id=?', (session_id, user_id)).fetchone()
            now = self.clock()
            if (not row or not row['active'] or row['must_change_password'] or
                    row['role'] not in allowed_roles or row['expires'] <= now or
                    row['last_seen'] + self.idle_seconds <= now):
                return None
            principal = self._safe(row)
            principal['session_id'] = row['session_id']
            return principal

    def logout(self, token, request_id='', source_ip=''):
        with self._db() as db:
            row = db.execute('SELECT users.* FROM sessions JOIN users ON users.id=sessions.user_id '
                             'WHERE digest=?', (self._digest(token),)).fetchone()
            db.execute('DELETE FROM sessions WHERE digest=?', (self._digest(token),))
            self._audit(db, self._safe(row), 'auth.logout', request_id=request_id, source_ip=source_ip)

    def sessions(self, user_id):
        with self._db() as db:
            return [dict(row) for row in db.execute(
                'SELECT id,created,last_seen,expires FROM sessions WHERE user_id=? '
                'AND expires>? AND last_seen>? ORDER BY created',
                (user_id, self.clock(), self.clock() - self.idle_seconds))]

    def revoke_sessions(self, user_id, *, actor, session_id=None, request_id='', source_ip=''):
        with self._db() as db:
            principal = self._actor(db, actor, user_id=user_id)
            if session_id is None:
                db.execute('DELETE FROM sessions WHERE user_id=?', (user_id,))
            else:
                db.execute('DELETE FROM sessions WHERE user_id=? AND id=?', (user_id, session_id))
            self._audit(db, principal, 'session.revoke', user_id,
                        request_id=request_id, source_ip=source_ip)

    def update_user(self, user_id, *, actor, role=None, active=None, password=None,
                    request_id='', source_ip=''):
        from .passwords import hash_password
        if role is not None and role not in ('admin', 'operator', 'viewer'):
            raise SecurityError('Invalid role')
        if active is not None and not isinstance(active, bool):
            raise SecurityError('Active must be boolean')
        encoded = hash_password(password) if password is not None else None
        with self._db() as db:
            principal = self._actor(db, actor, admin=True)
            row = db.execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
            if row is None:
                raise SecurityError('User not found', 404)
            new_role = role if role is not None else row['role']
            new_active = active if active is not None else bool(row['active'])
            if row['role'] == 'admin' and row['active'] and (new_role != 'admin' or not new_active):
                if db.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND active=1").fetchone()[0] <= 1:
                    raise SecurityError('Cannot remove the last active administrator', 409)
            db.execute('UPDATE users SET role=?,active=?,password_hash=?,must_change_password=? WHERE id=?',
                       (new_role, int(new_active), encoded or row['password_hash'],
                        1 if encoded else row['must_change_password'], user_id))
            db.execute('DELETE FROM sessions WHERE user_id=?', (user_id,))
            self._audit(db, principal, 'account.update', user_id, request_id=request_id,
                        source_ip=source_ip, details={'role': new_role, 'active': new_active,
                                                     'must_change_password': bool(encoded) or bool(row['must_change_password'])})
            return self._safe(db.execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone())

    def change_password(self, user_id, old_password, new_password, *, actor,
                        request_id='', source_ip=''):
        from .passwords import hash_password, verify_password
        with self._read_db() as db:
            self._actor(db, actor, user_id=user_id)
            user = db.execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
        if not user or user['active'] != 1 or not verify_password(user['password_hash'], old_password):
            raise SecurityError('Invalid credentials', 401)
        encoded = hash_password(new_password)
        with self._db() as db:
            principal = self._actor(db, actor, user_id=user_id)
            if db.execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone() != user:
                raise SecurityError('Invalid credentials', 401)
            db.execute('UPDATE users SET password_hash=?,must_change_password=0 WHERE id=?',
                       (encoded, user_id))
            db.execute('DELETE FROM sessions WHERE user_id=?', (user_id,))
            self._audit(db, principal, 'account.password_change', user_id,
                        request_id=request_id, source_ip=source_ip)
            return self._safe(db.execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone())

    def _public_denial(self, actor, action, outcome, request_id, source_ip, status, target='', details=None):
        target = str(target)[:256]
        request_id = str(request_id)[:128]
        source_ip = str(source_ip)[:64]
        # One server store, fixed action set, no attacker-keyed map. Reserve a
        # sample before SQLite so a burst does not queue a writer per denial.
        with self._denial_lock:
            recent = self._denials[action]
            now = self.clock()
            recent[:] = [entry for entry in recent if entry[0] > now - _DENIAL_WINDOW_SECONDS]
            if (len(recent) >= _DENIAL_PER_ACTION or
                    sum(entry[1] == source_ip for entry in recent) >= _DENIAL_PER_SOURCE):
                return None
            ticket = (now, source_ip, object())
            recent.append(ticket)
        try:
            with self._db() as db:
                return self._audit(db, actor, action, target, outcome, request_id, source_ip, details, status)
        except BaseException:
            with self._denial_lock:
                if ticket in recent:
                    recent.remove(ticket)
            raise

    def audit(self, actor, action, target='', outcome='success', request_id='', source_ip='',
              details=None, status=None, job_id=None):
        """Return an event ID, or None for a sampled-out anonymous denial."""
        if actor is None and action == 'access.denied' and outcome == 'denied' and job_id is None:
            return self._public_denial(actor, action, outcome, request_id, source_ip, status, target, details)
        with self._db() as db:
            return self._audit(db, actor, action, target, outcome, request_id,
                               source_ip, details, status, job_id)

    def audit_list(self, *, user_id=None, action=None, outcome=None, target=None,
                   since=None, until=None, limit=50, offset=0):
        if not isinstance(limit, int) or not 1 <= limit <= 1000 or not isinstance(offset, int) or offset < 0:
            raise SecurityError('Invalid pagination')
        clauses, values = [], []
        for column, value, operator in (
            ('actor_user_id', user_id, '='), ('action', action, '='),
            ('outcome', outcome, '='), ('target', target, '='),
            ('timestamp', since, '>='), ('timestamp', until, '<='),
        ):
            if value is not None:
                clauses.append(column + operator + '?')
                values.append(value)
        where = ' WHERE ' + ' AND '.join(clauses) if clauses else ''
        with self._db() as db:
            total = db.execute('SELECT COUNT(*) FROM audit_events' + where, values).fetchone()[0]
            rows = db.execute('SELECT * FROM audit_events' + where +
                              ' ORDER BY timestamp DESC,rowid DESC LIMIT ? OFFSET ?',
                              [*values, limit, offset]).fetchall()
            events = []
            for row in rows:
                event = dict(row)
                event['details'] = json.loads(event['details'])
                events.append(event)
            return {'events': events, 'total': total}

    def reconcile_intents(self):
        """Single-instance startup: mark interrupted audited operations unknown."""
        with self._db() as db:
            rows = db.execute('''SELECT a.* FROM audit_events a WHERE a.outcome='started'
                AND NOT EXISTS (SELECT 1 FROM audit_events b WHERE b.action=a.action
                AND b.rowid>a.rowid AND (a.action='llm.provider'
                    OR (b.request_id=a.request_id AND b.outcome!='started')))''').fetchall()
            for row in rows:
                actor = {'id': row['actor_user_id'], 'username': row['actor_username'], 'role': row['actor_role']}
                self._audit(db, actor, row['action'], row['target'], 'unknown', row['request_id'],
                            row['source_ip'], job_id=row['job_id'])
            return len(rows)

    def prune_audit(self):
        with self._db() as db:
            count = db.execute('DELETE FROM audit_events WHERE timestamp<? AND rowid NOT IN '
                               "(SELECT rowid FROM audit_events WHERE action='llm.provider' "
                               'ORDER BY rowid DESC LIMIT 1)',
                               (self.clock() - self.retention_days * 86400,)).rowcount
            self._audit(db, None, 'audit.prune', details={'count': count})
            return count

    def local_reset_password(self, username, password):
        """Trusted local recovery only; never expose this method over HTTP."""
        from .passwords import hash_password
        username = self._username(username)
        encoded = hash_password(password)
        with self._db() as db:
            row = db.execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
            if not row:
                raise SecurityError('User not found', 404)
            db.execute('UPDATE users SET password_hash=?,must_change_password=1 WHERE id=?',
                       (encoded, row['id']))
            db.execute('DELETE FROM sessions WHERE user_id=?', (row['id'],))
            self._audit(db, None, 'account.local_reset', row['id'])
            return self._safe(db.execute('SELECT * FROM users WHERE id=?', (row['id'],)).fetchone())
