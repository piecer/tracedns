"""Long-lived, private IP sightings, separate from the size-capped delivery ledger."""
from contextlib import closing
import ipaddress
import logging
import os
from pathlib import Path
import sqlite3
import stat

from models import Snapshot

logger = logging.getLogger(__name__)

_ARCHIVE = 'ip_history.sqlite'
_PENDING = 'ip_history_pending.sqlite'
_DRAIN_LIMIT = 256
_PENDING_PAGES = 4096
_ERRORS = (OSError, sqlite3.Error, TypeError, ValueError, OverflowError)

_SCHEMA = '''CREATE TABLE IF NOT EXISTS main.ip_history (
    target TEXT NOT NULL, ip TEXT NOT NULL,
    first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
    observations INTEGER NOT NULL CHECK(observations > 0),
    PRIMARY KEY(target, ip)
) WITHOUT ROWID'''
_UPSERT = """INSERT INTO main.ip_history(target,ip,first_seen,last_seen,observations)
    VALUES(?,?,?,?,?) ON CONFLICT(target,ip) DO UPDATE SET
    first_seen=min(first_seen,excluded.first_seen),
    last_seen=max(last_seen,excluded.last_seen), observations=observations+excluded.observations
    WHERE typeof(observations)='integer' AND observations>0
      AND typeof(observations+excluded.observations)='integer'"""


def _private_uri(history_dir, filename, *, create=True):
    path = Path(history_dir).absolute() / filename
    if create:
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_nlink != 1:
        raise OSError('Unsafe IP archive')
    return path.as_uri() + '?mode=rw'


def _open(history_dir, filename=_ARCHIVE, *, timeout=0.25):
    return sqlite3.connect(_private_uri(history_dir, filename), uri=True, timeout=timeout)


def _sightings(target, snapshots, observed_at):
    for data in snapshots.values():
        snapshot = Snapshot.from_legacy(data)
        timestamp = snapshot.ts or int(observed_at)
        # AAAA answers are direct evidence, but not managed alert destinations.
        # Keep the exception here, not in the shared delivery projection.
        ipv6 = snapshot.type == 'AAAA'
        addresses = snapshot.values if ipv6 else snapshot.managed_ips()
        parse = ipaddress.IPv6Address if ipv6 else ipaddress.ip_address
        unique = set()
        for value in addresses:
            try:
                unique.add(str(parse(value.strip())))
            except ValueError:
                continue
        for ip in unique:
            yield target, ip, timestamp, timestamp, 1


def _merge(db, rows):
    # SQLite promotes overflowing sums to REAL. Reject an inexact pending
    # count before INSERT, and use the row count below to catch skipped UPDATEs.
    if any(type(row[4]) is not int or row[4] <= 0 for row in rows):
        raise sqlite3.DatabaseError('Invalid IP observation count')
    db.execute(_SCHEMA)
    if db.executemany(_UPSERT, rows).rowcount != len(rows):
        raise sqlite3.DatabaseError('Incomplete IP history merge')


def _busy(exc):
    code = getattr(exc, 'sqlite_errorcode', None)
    if code is None:  # Python 3.10
        return exc.args in (('database is locked',), ('database table is locked',))
    return code & 255 in (5, 6)  # SQLITE_BUSY / SQLITE_LOCKED, including extended codes


def _write(db, rows):
    """False means lock refusal with proof that no increment committed."""
    try:
        db.execute('BEGIN IMMEDIATE')
    except sqlite3.OperationalError as exc:
        if _busy(exc) and not db.in_transaction:
            return False
        raise
    try:
        _merge(db, rows)
        db.commit()
    except sqlite3.OperationalError as exc:
        # A reader can block COMMIT. Only defer if the original transaction
        # is still active and we can positively roll it back.
        if not _busy(exc) or not db.in_transaction:
            raise
        db.rollback()
        if db.in_transaction:
            raise
        return False
    return True


def _defer(history_dir, rows):
    # Keep only the min, max and count per key. Never retain raw answers here.
    with closing(_open(history_dir, _PENDING)) as db, db:
        db.execute('PRAGMA page_size=4096')
        db.execute('PRAGMA synchronous=FULL')
        db.execute('BEGIN IMMEDIATE')
        # An existing file can override page_size or already exceed the cap.
        if (db.execute('PRAGMA page_size').fetchone() != (4096,) or
                db.execute(f'PRAGMA max_page_count={_PENDING_PAGES}').fetchone() != (_PENDING_PAGES,)):
            raise sqlite3.DatabaseError('Invalid IP history queue size')
        _merge(db, rows)


def recover_sightings(history_dir):
    """Drain one page, without waiting on either writer or replaying a lookup."""
    try:
        try:
            pending = _private_uri(history_dir, _PENDING, create=False)
        except FileNotFoundError:
            return True
        with closing(_open(history_dir, timeout=0)) as db, db:
            db.execute('ATTACH DATABASE ? AS pending', (pending,))
            if not db.execute('SELECT 1 FROM pending.ip_history LIMIT 1').fetchone():
                return True
            # A single rollback-journal transaction owns both the increment
            # and removal. WAL would not make the two files crash-atomic.
            db.execute('PRAGMA main.synchronous=FULL')
            db.execute('PRAGMA pending.synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            for schema in ('main', 'pending'):
                if db.execute(f'PRAGMA {schema}.journal_mode').fetchone() != ('delete',):
                    raise sqlite3.DatabaseError('IP recovery needs rollback journals')
            rows = db.execute('SELECT target,ip,first_seen,last_seen,observations '
                              'FROM pending.ip_history ORDER BY target,ip LIMIT ?', (_DRAIN_LIMIT,)).fetchall()
            if rows:
                _merge(db, rows)
                removed = db.execute('DELETE FROM pending.ip_history WHERE (target,ip) <= (?,?)', rows[-1][:2])
                if removed.rowcount != len(rows):
                    raise sqlite3.DatabaseError('Incomplete IP history drain')
            return not db.execute('SELECT 1 FROM pending.ip_history LIMIT 1').fetchone()
    except _ERRORS:
        return False


def record_sightings(history_dir, target, snapshots, observed_at):
    """Count distinct addresses per new answer. False flags lag or loss, never a replay request."""
    try:
        rows = list(_sightings(target, snapshots, observed_at))
        if not rows:
            return True
        with closing(_open(history_dir)) as db:
            saved = _write(db, rows)
        if not saved:
            _defer(history_dir, rows)
            logger.warning('IP history write deferred due to lock contention')
            return False
        return recover_sightings(history_dir)
    except _ERRORS:
        # Never replay an uncertain increment or claim completeness on failure.
        logger.error('IP history write failed; observation counts may be incomplete')
        return False
