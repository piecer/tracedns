"""Linux offline raw-receipt archive. Supply absolute history and *new sibling* archive directories.

Preview is read-only. --apply archives at most eight receipts per batch: explicitly
retained versions, or source operations witnessed by an Added delivery receipt and
proven retired or superseded by the complete committed cursor projection. Missing
witnesses and current conflicts stay put. Never edit the directories concurrently;
the delivery and vault locks fence TraceDNS writers. Envelopes are not encrypted.
Only no-replace inode renames are allowed; never copy plaintext or roll back a move.
Keep both directories on an incomplete batch. Never reuse a batch directory.
"""
import argparse
from contextlib import ExitStack, closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
from typing import Any

from . import raw_history_files as files
from .delivery_types import DEFAULT_LIMITS, encode
from .raw_history_versions import retained_name


BATCH = 8
_DIR = getattr(os, 'O_DIRECTORY', 0)  # all opens are gated on Linux below


def _require(ok):
    if not ok:
        raise ValueError('unsafe or ambiguous archive')


def _hex(value, n):
    return type(value) is str and len(value) == n and re.fullmatch('[0-9a-f]+', value) is not None


def _open(life, name, flags, parent=None):
    fd = os.open(name, flags | files._read_flags(), 0o600, dir_fd=parent)
    life.callback(os.close, fd)
    return fd


def _parent(life, history, dest):
    _require(history.is_absolute() and history.parent == dest.parent and history != dest
             and '..' not in history.parts + dest.parts and history.name and dest.name
             and len(history.parts) <= 64)
    fd = _open(life, '/', _DIR)
    for part in history.parent.parts[1:]:
        fd = _open(life, part, _DIR, fd)  # NOFOLLOW at every component, including ancestors
        st = os.fstat(fd)
        _require(st.st_uid in (0, os.geteuid()) and (not st.st_mode & 0o022 or
                 st.st_uid == 0 and st.st_mode & stat.S_ISVTX))
    _require(not os.fstat(fd).st_mode & 0o022)
    return fd


def _regular(life, directory, name, limit):
    fd = _open(life, name, os.O_RDONLY, directory)
    st = os.fstat(fd)
    _require(stat.S_ISREG(st.st_mode) and files._private(st) and st.st_nlink == 1 and st.st_size <= limit)
    return fd


def _ledger(life, root):
    # Never construct DeliveryStore here: even its existing-ledger open changes storage.
    import fcntl
    lock = _regular(life, root, 'delivery.lock', 0)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    for suffix in ('-journal', '-wal', '-shm'):
        _require(files._at(root, 'delivery.sqlite' + suffix) is None)
    marker = _regular(life, root, 'delivery.initialized', 256)
    fd = _regular(life, root, 'delivery.sqlite', 4096 * DEFAULT_LIMITS['pages'])
    _require(os.pread(fd, 20, 0) == b'SQLite format 3\x00\x10\x00\x01\x01')  # DELETE mode, 4 KiB pages
    db = life.enter_context(closing(sqlite3.connect(f'file:/proc/self/fd/{fd}?mode=ro&immutable=1',
                                                   uri=True, timeout=0)))
    budget = iter(range(40_000))  # also fence unexpectedly expensive/corrupt SQL schemas
    db.set_progress_handler(lambda: int(next(budget, None) is None), 1000)
    db.execute('PRAGMA trusted_schema=OFF')
    db.execute('PRAGMA temp_store=MEMORY')
    _require(db.execute('PRAGMA quick_check(1)').fetchone() == ('ok',))
    _require(db.execute("SELECT count(*) FROM sqlite_schema WHERE type='table' AND rootpage>0 "
                        "AND name IN ('control','cursor','receipt','dht_state')").fetchone() == (4,))
    rows = db.execute('SELECT CASE WHEN id=1 AND length(CAST(data AS BLOB))<=65536 THEN data END '
                      'FROM control LIMIT 2').fetchall()
    if len(rows) != 1 or type(rows[0][0]) is not str:
        raise ValueError('invalid control')
    c: dict[str, Any] = json.loads(rows[0][0])
    _require(type(c) is dict and encode(c) == rows[0][0] and type(c.get('schema')) is int and c['schema'] == 1
             and _hex(c.get('epoch'), 32) and _hex(c.get('last_transaction'), 32) and _hex(c.get('binding_key'), 64)
             and _hex(c.get('signature'), 64) and type(c.get('revision')) is int and c['revision'] >= 0
             and all(c.get(k) is True for k in ('clean', 'session_closed', 'enrolled', 'tracking_complete'))
             and c.get('absence_pending') is False and c.get('restart_rebaseline', False) is False
             and c.get('untracked_targets', False) is False and type(c.get('accounting_complete')) is bool
             and (c.get('addition_epoch') == '' or _hex(c.get('addition_epoch'), 32))
             and os.read(marker, 257) == encode({'schema': 1, 'epoch': c['epoch']}).encode())
    _require(db.execute('SELECT 1 FROM dht_state WHERE pending IS NOT NULL LIMIT 1').fetchone() is None
             and db.execute("SELECT 1 FROM receipt WHERE state='in_flight' LIMIT 1").fetchone() is None)
    return db, c


def _source(key, name, signature, incarnation, operation):
    return files.mac(key, b'raw-history-source-v1', files.packed([name, signature, incarnation, operation])).hex() + '.rec'


def _sources(db, control, key):
    current = {}
    rows = db.execute('SELECT target,signature,incarnation,operation,tracked,addition_epoch FROM cursor LIMIT ?',
                      (DEFAULT_LIMITS['cursor_targets'] + 1,))
    for name, sig, inc, op, tracked, epoch in rows:
        _require(len(current) < DEFAULT_LIMITS['cursor_targets'] and type(name) is str and 0 < len(name) <= 255
                 and name not in current and '\x00' not in name and _hex(sig, 64) and _hex(inc, 32) and _hex(op, 32)
                 and type(tracked) is int and tracked == 1 and epoch == control['addition_epoch'])
        current[name] = (sig, inc, op)
    # DeliveryRuntime.authority() commits the sorted, ASCII-JSON target -> signature map,
    # independently of cursor rows. A missing row alone does not prove a deletion.
    projected = files.packed({n: current[n][0] for n in sorted(current)})
    _require(hashlib.sha256(projected).hexdigest() == control['signature'])
    # The opaque filename doesn't tell us the old operation. Prove it from an
    # independent delivery receipt; a missing row/ACK isn't proof of retirement.
    old = set()
    rows = db.execute('''SELECT source_target,source_signature,source_incarnation,operation
        FROM receipt WHERE action='Added' LIMIT ?''', (DEFAULT_LIMITS['receipts'] + 1,))
    for i, (name, sig, inc, prior) in enumerate(rows):
        _require(i < DEFAULT_LIMITS['receipts'])
        row = current.get(name)
        witnessed = type(name) is str and 0 < len(name) <= 255 and _hex(sig, 64) and _hex(inc, 32) and _hex(prior, 32)
        if witnessed and (row is None or row[:2] == (sig, inc) and prior != row[2]):
            old.add((name, _source(key, name, sig, inc, prior)))
    return old


def _header(h):
    if not (type(h) is list and len(h) == 5 and type(h[0]) is str and 0 < len(h[0]) <= 255 and '\x00' not in h[0]
            and _hex(h[2], 32) and type(h[3]) is int and h[3] >= 0 and (h[4] is None or _hex(h[4], 32))):
        return False
    p = h[1]
    return p is None or (type(p) is list and len(p) == 5 and all(type(i) is int for i in p[:4])
                         and 0 <= p[3] <= files.MAX_BODY and _hex(p[4], 64))


def _candidates(journal, db, control, key, report):
    names, count, used = files.inventory(journal)
    _require(count == len(names) and count <= files.MAX_RECORDS and used <= files.MAX_BYTES)  # no stages
    report['records'] = count
    old = _sources(db, control, key)
    headers, stats = {}, {}
    for name in names:
        stats[name] = os.stat(name, dir_fd=journal, follow_symlinks=False)
        headers[name], _ = files.read_record(journal, key, name)
        _require(files._unchanged(journal, name, stats[name]))
    choices = []
    for name, h in headers.items():
        if _header(h):
            eligible = (h[0], name) in old
        elif (type(h) is list and len(h) == 3 and h[0] == 'retained-v1' and type(h[1]) is str
              and files._RECORD.fullmatch(h[1]) and _header(h[2]) and h[2][4] is None
              and h[1] != name and retained_name(key, h) == name):
            base = headers.get(h[1])
            # An interrupted switch may still have the original version at the base slot.
            eligible = h[1] not in headers or (base is not None and _header(base) and
                files.packed(base[:3]) == files.packed(h[2][:3]) and base[3] > h[2][3] and base[4] is None)
        else:
            eligible = False
        if eligible:
            meta = files.packed(h)
            _require(len(meta) + 65 <= files.MAX_HEADER)
            choices.append((name, stats[name], meta))
    report['eligible'] = len(choices)
    return choices[:BATCH]


def _rename_noreplace(src, dst, name):
    import ctypes
    rename = getattr(ctypes.CDLL(None, use_errno=True), 'renameat2', None)
    if rename is None:
        raise OSError('no no-replace rename support')  # never fall back to copying or clobbering
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    path = name.encode('ascii')
    if rename(src, path, dst, path, 1) != 0:  # Linux RENAME_NOREPLACE
        raise OSError(ctypes.get_errno(), 'archive rename failed')


def _move_batch(life, parent, history, root, dest, journal, choices, key, report):
    os.mkdir(dest, 0o700, dir_fd=parent)  # exclusive; never adopt, chmod or empty an old destination
    report['status'] = 'incomplete'
    created = os.stat(dest, dir_fd=parent, follow_symlinks=False)
    out = _open(life, dest, _DIR, parent)
    batch = os.fstat(out)
    _require(os.path.samestat(created, batch) and batch.st_dev == os.fstat(journal).st_dev)

    def custody():
        p = os.stat(history.parent, follow_symlinks=False)
        _require(os.path.samestat(p, os.fstat(parent)) and not p.st_mode & 0o022)
        for directory, name, pinned in ((parent, history.name, root), (root, files.DIRECTORY, journal), (parent, dest, out)):
            st = os.stat(name, dir_fd=directory, follow_symlinks=False)
            _require(os.path.samestat(st, os.fstat(pinned)) and files._private(st))
        _require(os.fstat(out).st_mode & 0o777 == 0o700)

    custody()
    pins = []
    for name, original, meta in choices:
        src = _regular(life, journal, name, files.MAX_HEADER + files.MAX_BODY)
        _require(files._version(os.fstat(src)) == files._version(original))
        wire = os.read(src, original.st_size + 1)
        h, body = files.read_record(journal, key, name)
        _require(len(wire) == original.st_size and files.packed(h) == meta and wire == files._envelope(key, name, h, body))
        pins.append((name, original, src))
    os.fsync(parent)  # establish the archive directory before its first transfer
    for name, original, src in pins:
        custody()
        _require(files._unchanged(journal, name, original))
        try:
            _rename_noreplace(journal, out, name)
        finally:
            # Count only the actual pinned inode, including a lost successful return.
            # Never reverse a move, even if verification or either directory flush fails.
            try:
                moved = files._at(out, name)
                if moved is not None and os.path.samestat(moved, original) and moved.st_nlink == 1:
                    report['archived'] += 1
            finally:
                try:
                    os.fsync(out)
                finally:
                    os.fsync(journal)
        custody()
        after = os.fstat(src)  # rename may change ctime; inode, size and mtime must survive
        _require(files._private(after) and after.st_mode == original.st_mode and after.st_nlink == 1
                 and files.identity(after) == files.identity(original)
                 and files._unchanged(out, name, after) and files._at(journal, name) is None)


def archive(history_dir, archive_dir, *, apply=False):
    report = dict(status='refused', records=0, eligible=0, archived=0)
    try:
        history, dest = Path(history_dir), Path(archive_dir)
        _require(sys.platform == 'linux' and type(apply) is bool)
        with ExitStack() as life:
            parent = _parent(life, history, dest)
            root = _open(life, history.name, _DIR, parent)
            _require(files._private(os.fstat(root)))
            db, control = _ledger(life, root)
            key = bytes.fromhex(control['binding_key'])
            owner, journal = life.enter_context(files.vault(history, key, create=False))
            _require(os.path.samestat(os.fstat(owner), os.fstat(root)) and files._at(parent, dest.name) is None
                     and os.fstat(parent).st_dev == os.fstat(journal).st_dev)
            choices = _candidates(journal, db, control, key, report)
            if apply and choices:
                _move_batch(life, parent, history, root, dest.name, journal, choices, key, report)
        report['status'] = 'archived' if apply else 'preview'
    except BlockingIOError:
        if report['status'] != 'incomplete':
            report['status'] = 'busy'
    except (OSError, sqlite3.Error, ValueError, TypeError, RecursionError, OverflowError, ImportError):
        pass  # closed status/counts only: do not print paths, targets, credentials or raw exceptions
    return report


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, 'Invalid archive arguments; see --help.\n')


def main(argv=None):
    p = _Parser(description=__doc__, allow_abbrev=False)
    p.add_argument('--history-dir', required=True, help='absolute existing private history directory')
    p.add_argument('--archive-dir', required=True, help='absolute NEW sibling directory on the same filesystem')
    p.add_argument('--apply', action='store_true', help='archive up to eight eligible receipts; default: preview')
    args = p.parse_args(argv)
    result = archive(args.history_dir, args.archive_dir, apply=args.apply)
    print(json.dumps(result, separators=(',', ':')))
    return 0 if result['status'] in ('preview', 'archived') else 1


if __name__ == '__main__':
    raise SystemExit(main())
