"""Offline archive only: real ledger and receipts under private synthetic roots."""
from contextlib import closing, nullcontext
import ctypes
import errno
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

import pytest

from monitor import raw_history_files as files
from monitor import raw_history_archive as operator
from monitor import raw_history_versions as versions
from test_raw_history_retry import entries, fail_write
from test_stage3_core_runtime import app_factory


ROOT = Path(__file__).resolve().parents[1]


def cli(history, destination, *args):
    return subprocess.run([sys.executable, '-B', '-m', 'monitor.raw_history_archive',
                           '--history-dir', str(history), '--archive-dir', str(destination), *args],
                          cwd=ROOT, capture_output=True, text=True, timeout=10)


def receipts(directory):
    return {p.name: p.read_bytes() for p in entries(directory)}


def test_preview_then_archive_only_independently_superseded_receipt(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    history, destination = tmp_path / 'history', tmp_path / 'offline-batch'
    app = app_factory(history)
    try:
        fail_write(app, monkeypatch, ['192.0.2.1'])
        old = receipts(history)
        fail_write(app, monkeypatch, ['192.0.2.2'])
        before = receipts(history)
        assert len(old) == 1 and len(before) == 2
    finally:
        app.delivery.stop()
    ledger = history / 'delivery.sqlite'
    ledger_before = ledger.read_bytes(), ledger.stat().st_mtime_ns
    originals = {p.name: p.stat() for p in entries(history)}
    preview = cli(history, destination)
    assert preview.returncode == 0, preview.stderr
    assert json.loads(preview.stdout) == {'status': 'preview', 'records': 2, 'eligible': 1, 'archived': 0}
    assert not destination.exists() and receipts(history) == before
    applied = cli(history, destination, '--apply')
    assert applied.returncode == 0, applied.stderr
    assert json.loads(applied.stdout) == {'status': 'archived', 'records': 2, 'eligible': 1, 'archived': 1}
    assert {p.name: p.read_bytes() for p in destination.iterdir()} == old
    assert all(os.path.samestat(p.stat(), originals[p.name]) and p.stat().st_nlink == 1 for p in destination.iterdir())
    assert receipts(history) == {n: b for n, b in before.items() if n not in old}
    assert (ledger.read_bytes(), ledger.stat().st_mtime_ns) == ledger_before
    assert destination.stat().st_mode & 0o777 == 0o700
    assert all(p.stat().st_mode & 0o777 == 0o600 for p in destination.iterdir())
    assert preview.stderr == applied.stderr == ''
    restarted = app_factory(history)
    try:
        assert restarted.current['test.example']['fake']['values'] == ['192.0.2.2']
        assert not receipts(history)  # normal replay, not the archiver, consumed the active receipt
    finally:
        restarted.delivery.stop()


def test_archives_the_producers_retained_version_not_its_active_base(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    history, dest = tmp_path / 'history', tmp_path / 'batch'
    app = app_factory(history)
    try:
        fail_write(app, monkeypatch, ['192.0.2.9'])
        (base,) = receipts(history)
        key = app.delivery.store.binding_key()
        with files.vault(history, key) as (_, fd):
            header, body = files.read_record(fd, key, base)
            successor = [*header[:3], header[3] + 1, None]
            assert versions.append(fd, key, base, successor, body + b'\n', lambda: True,
                                   publish_guard=nullcontext, write_guard=nullcontext, admit_old=lambda *_: True)
            retained = versions.retained_name(key, ['retained-v1', base, header])
        before = receipts(history)
    finally:
        app.delivery.stop()
    assert set(before) == {base, retained}
    result = cli(history, dest, '--apply')
    assert result.returncode == 0 and json.loads(result.stdout)['archived'] == 1
    assert receipts(history) == {base: before[base]}
    assert {p.name: p.read_bytes() for p in dest.iterdir()} == {retained: before[retained]}


@pytest.mark.parametrize('real_retirement', [True, False], ids=['committed-deletion', 'cursor-hole'])
def test_missing_cursor_requires_independent_complete_projection(tmp_path, monkeypatch, real_retirement):
    monkeypatch.chdir(tmp_path)
    history, dest = tmp_path / 'history', tmp_path / 'batch'
    app = app_factory(history)
    try:
        fail_write(app, monkeypatch, ['192.0.2.7'])
        before = receipts(history)
        assert len(before) == 1
        if real_retirement:
            app.service.commit('config', {'domains': []}, expected_revision=0)
    finally:
        app.delivery.stop()
    if not real_retirement:
        # The independently committed full target/signature digest still includes this target.
        with closing(sqlite3.connect(history / 'delivery.sqlite')) as db, db:
            db.execute('DELETE FROM cursor')
    result = cli(history, dest, '--apply')
    if real_retirement:
        assert result.returncode == 0 and json.loads(result.stdout)['archived'] == 1
        assert not receipts(history) and {p.name: p.read_bytes() for p in dest.iterdir()} == before
    else:
        assert result.returncode != 0 and json.loads(result.stdout)['status'] == 'refused'
        assert receipts(history) == before and not dest.exists()


@pytest.fixture
def stopped(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    history, dest = tmp_path / 'history', tmp_path / 'PRIVATE-operator-batch'
    app = app_factory(history)
    try:
        key = app.delivery.store.binding_key()
        fail_write(app, monkeypatch, ['192.0.2.1'])
        fail_write(app, monkeypatch, ['192.0.2.2'])
    finally:
        app.delivery.stop()
    return history, dest, key


@pytest.mark.parametrize('retired', [False, True])
def test_missing_operation_witness_never_archives_a_regular_receipt(tmp_path, monkeypatch, retired):
    # A raw HMAC valid for this installation is not evidence of WHEN the source operation occurred.
    monkeypatch.chdir(tmp_path)
    history, dest = tmp_path / 'history', tmp_path / 'batch'
    app = app_factory(history, config={'domains': ['test.example'], 'servers': ['fake'], 'alerts': {}})
    try:
        fail_write(app, monkeypatch, ['192.0.2.4'])
        fail_write(app, monkeypatch, ['192.0.2.5'])
        if retired:
            app.service.commit('config', {'domains': []}, expected_revision=0)
        before = receipts(history)
    finally:
        app.delivery.stop()
    # A conflicting canonical file supplies no independent operation identity either.
    conflict = history / 'test.example.json'
    conflict.write_bytes(b'private conflicting predecessor')
    result = cli(history, dest, '--apply')
    assert result.returncode == 0 and json.loads(result.stdout)['eligible'] == 0
    assert receipts(history) == before and not dest.exists() and conflict.read_bytes() == b'private conflicting predecessor'


def test_interrupted_or_wrongly_named_retained_markers_are_not_authority(stopped):
    history, dest, key = stopped
    with files.vault(history, key) as (_, fd):
        with closing(sqlite3.connect((history / 'delivery.sqlite').as_uri() + '?mode=ro', uri=True)) as db:
            current = list(db.execute('SELECT target,signature,incarnation,operation FROM cursor').fetchone())
        base = files.mac(key, b'raw-history-source-v1', files.packed(current)).hex() + '.rec'
        header, body = files.read_record(fd, key, base)
        retained = ['retained-v1', base, header]
        name = versions.retained_name(key, retained)
        # Crash between publication of the old copy and replacement of the still-active base.
        assert files.append(fd, key, name, retained, body, lambda: True)
        other = 'a' * 64 + '.rec'
        assert files.append(fd, key, other, ['retained-v1', 'b' * 64 + '.rec', header], body, lambda: True)
    before = receipts(history)
    result = operator.archive(history, dest, apply=True)
    assert result['eligible'] == result['archived'] == 1  # only the unrelated witnessed older operation
    assert all(receipts(history)[n] == before[n] for n in (base, name, other))


def test_live_delivery_and_live_vault_owners_are_refused_without_creating_anything(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    history, dest = tmp_path / 'history', tmp_path / 'PRIVATE-batch'
    app = app_factory(history)
    try:
        fail_write(app, monkeypatch, ['192.0.2.1'])
        key = app.delivery.store.binding_key()
        before = receipts(history)
        result = cli(history, dest, '--apply')
        assert result.returncode != 0 and json.loads(result.stdout)['status'] == 'busy'
    finally:
        app.delivery.stop()
    with files.vault(history, key):
        result = cli(history, dest)
        assert result.returncode != 0 and json.loads(result.stdout)['status'] == 'busy'
    assert receipts(history) == before and not dest.exists()


@pytest.mark.parametrize('damage', ['missing-ledger', 'missing-lock', 'missing-identity', 'wrong-epoch',
    'unmarked-vault', 'bad-owner', 'journal-sidecar', 'wal-sidecar', 'stage', 'bad-receipt', 'linked-receipt',
    'public-vault', 'public-history', 'symlink-db', 'unclean', 'gap', 'pending-dht', 'view-not-table'])
def test_ambiguous_storage_is_not_repaired_or_archived(stopped, damage):
    history, dest, _ = stopped
    vault, ledger = history / files.DIRECTORY, history / 'delivery.sqlite'
    marker = history / 'delivery.initialized'
    if damage.startswith('missing-'):
        {'missing-ledger': ledger, 'missing-lock': history / 'delivery.lock', 'missing-identity': marker}[damage].unlink()
    elif damage == 'wrong-epoch':
        marker.write_bytes(b'PRIVATE-wrong-sentinel')
    elif damage == 'unmarked-vault':
        (vault / 'owner').unlink()
    elif damage == 'bad-owner':
        (vault / 'owner').write_bytes(b'x' * 32)
    elif damage in ('journal-sidecar', 'wal-sidecar'):
        (history / ('delivery.sqlite-journal' if damage == 'journal-sidecar' else 'delivery.sqlite-wal')).touch(0o600)
    elif damage == 'stage':
        (vault / ('part-' + '9'*32)).touch(0o600)
    elif damage == 'bad-receipt':
        entries(history)[0].write_bytes(b'PRIVATE-damaged-envelope')
    elif damage == 'linked-receipt':
        os.link(entries(history)[0], history / 'held-inode')
    elif damage in ('public-vault', 'public-history'):
        (vault if damage == 'public-vault' else history).chmod(0o755)
    elif damage == 'symlink-db':
        ledger.rename(history / 'other-inode')
        ledger.symlink_to('other-inode')
    else:
        with closing(sqlite3.connect(ledger)) as db, db:
            if damage == 'pending-dht':
                db.execute("INSERT INTO dht_state VALUES ('fixture','{}','pending',2)")
            elif damage == 'view-not-table':
                db.execute('ALTER TABLE cursor RENAME TO other_table')
                db.execute('CREATE VIEW cursor AS SELECT * FROM other_table')
            else:
                c = json.loads(db.execute('SELECT data FROM control WHERE id=1').fetchone()[0])
                c['clean' if damage == 'unclean' else 'absence_pending'] = damage == 'gap'
                db.execute('UPDATE control SET data=?', (json.dumps(c, sort_keys=True, separators=(',', ':')),))
    # No accidental CREATE, recovery, permission repair, byte rewrite or error-string disclosure.
    def snapshot():
        return {str(p.relative_to(history)): (p.lstat().st_mode, p.lstat().st_mtime_ns,
                    p.read_bytes() if p.is_file() and not p.is_symlink() else None) for p in history.rglob('*')}
    before = snapshot()
    for args in ((), ('--apply',)):
        got = cli(history, dest, *args)
        report = json.loads(got.stdout)
        assert got.returncode != 0 and report['status'] == 'refused' and report['archived'] == 0
        assert set(report) == {'status', 'records', 'eligible', 'archived'} and got.stderr == ''
        assert 'PRIVATE' not in got.stdout and str(history) not in got.stdout
        assert snapshot() == before and not dest.exists()


@pytest.mark.parametrize('path_case', ['existing-directory', 'existing-file', 'symlink', 'inside-history',
                                      'through-parent-symlink', 'unsafe-parent', 'relative'])
def test_only_new_safe_external_siblings_are_admitted(stopped, path_case):
    history, dest, _ = stopped
    before = receipts(history)
    sentinel = history.parent / 'operator-file'
    sentinel.write_bytes(b'keep this file')
    src = history
    if path_case == 'existing-directory':
        dest.mkdir(0o700)
        (dest / 'operator-file').write_bytes(b'keep')
    elif path_case == 'existing-file':
        dest = sentinel
    elif path_case == 'symlink':
        dest.symlink_to(sentinel)
    elif path_case == 'inside-history':
        dest = history / 'archive'
    elif path_case == 'through-parent-symlink':
        parent_link = history.parent / 'alias'
        parent_link.symlink_to(history.parent, target_is_directory=True)
        src, dest = parent_link / history.name, parent_link / dest.name
    elif path_case == 'unsafe-parent':
        history.parent.chmod(0o777)
    else:
        src = Path('history')
    try:
        result = operator.archive(src, dest, apply=True)
        assert result['status'] == 'refused' and result['archived'] == 0
        assert receipts(history) == before and sentinel.read_bytes() == b'keep this file'
        if path_case == 'existing-directory':
            assert {p.name: p.read_bytes() for p in dest.iterdir()} == {'operator-file': b'keep'}
    finally:
        if path_case == 'unsafe-parent':
            history.parent.chmod(0o700)


def test_archive_frees_one_full_journal_slot_without_evicting_active_receipt(stopped, monkeypatch):
    history, dest, key = stopped
    before = receipts(history)
    monkeypatch.setattr(files, 'MAX_RECORDS', len(before))
    args = (key, '9' * 64 + '.rec', ['fixture', None, '1' * 32, 0, None], b'{}', lambda: True)
    with files.vault(history, key) as (_, fd):
        assert not files.append(fd, *args)
    native_open = os.open
    def read_only(path, flags, *args, **kwargs):
        assert not flags & (os.O_ACCMODE | os.O_CREAT | os.O_TRUNC), 'archive opened a file for writing'
        return native_open(path, flags, *args, **kwargs)
    with monkeypatch.context() as m:
        m.setattr(os, 'open', read_only)
        for name in ('write', 'pwrite', 'copy_file_range', 'sendfile', 'link', 'unlink', 'rename', 'replace'):
            # Some Linux Python builds omit copy_file_range. Install the same
            # failing guard even there, without relaxing the other bindings.
            m.setattr(os, name, lambda *a, **kw: pytest.fail('archive attempted a write or move fallback'),
                      raising=name != 'copy_file_range')
        result = operator.archive(history, dest, apply=True)
    assert result == {'status': 'archived', 'records': 2, 'eligible': 1, 'archived': 1}
    with files.vault(history, key) as (_, fd):
        assert files.append(fd, *args)
    archived = {p.name: p.read_bytes() for p in dest.iterdir()}
    assert {n: (receipts(history) | archived)[n] for n in before} == before


def test_batch_has_a_fixed_bound_and_requires_a_new_destination(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    history, dest = tmp_path / 'history', tmp_path / 'first'
    app = app_factory(history)
    try:
        for i in range(operator.BATCH + 3):
            fail_write(app, monkeypatch, [f'192.0.2.{i + 1}'])
        before = receipts(history)
    finally:
        app.delivery.stop()
    first = operator.archive(history, dest, apply=True)
    assert first == {'status': 'archived', 'records': len(before), 'eligible': len(before) - 1, 'archived': 8}
    assert operator.archive(history, dest, apply=True)['status'] == 'refused'
    second = tmp_path / 'second'
    assert operator.archive(history, second, apply=True)['archived'] == 2
    left = receipts(history)
    assert len(left) == 1 and (left | {p.name: p.read_bytes() for d in (dest, second) for p in d.iterdir()}) == before


def assert_original_inodes(history, dest, originals, moved):
    archived = 0
    for name, (st, data) in originals.items():
        locations = [p for p in (history / files.DIRECTORY / name, dest / name)
                     if p.exists() and os.path.samestat(st, p.lstat())]
        assert len(locations) == 1 and locations[0].stat().st_nlink == 1 and locations[0].read_bytes() == data
        archived += locations[0].parent == dest
    assert archived == moved


@pytest.mark.parametrize(('fault', 'moved'), [('parent-fsync', 0), ('archive-fsync', 1), ('journal-fsync', 1),
    ('file-collision', 0), ('source-changed', 0), ('destination-replaced', 0), ('occupied-source', 1),
    ('missing-libc', 0), ('unsupported-filesystem', 0), ('lost-return', 1)])
def test_failed_move_preserves_each_original_inode(stopped, monkeypatch, fault, moved):
    history, dest, _ = stopped
    vault = history / files.DIRECTORY
    originals = {p.name: (p.stat(), p.read_bytes()) for p in entries(history)}
    fsync, rename = os.fsync, operator._rename_noreplace
    fired, order = [], []

    def sync(fd):
        for label, path in (('parent', history.parent), ('archive', dest), ('journal', vault)):
            if not os.path.samestat(os.fstat(fd), path.stat()):
                continue
            order.append(label)
            if label + '-fsync' == fault:
                fired.append(label)
                raise OSError('PRIVATE-dir-fsync')
            if label == 'parent' and fault == 'destination-replaced':
                dest.rename(dest.with_name('original-empty-directory'))
                dest.mkdir(0o700)
                fired.append(label)
            if label == 'parent' and fault == 'source-changed':
                for n, (st, _) in originals.items():
                    os.utime(vault / n, ns=(st.st_atime_ns, st.st_mtime_ns + 1))
                fired.append(label)
            break
        return fsync(fd)

    def attempt(src, dst, name):
        order.append('rename')
        if fault == 'file-collision':
            (dest / name).write_bytes(b'foreign')  # race at the actual kernel no-replace boundary
            with pytest.raises(FileExistsError) as collision:
                rename(src, dst, name)
            fired.append(name)
            raise collision.value
        rename(src, dst, name)
        if fault == 'lost-return':
            fired.append(name)
            raise OSError('PRIVATE-after-rename')
        if fault == 'occupied-source':
            (vault / name).write_bytes(b'foreign')  # never roll the move back into this name
            fired.append(name)

    def unsupported(*args):
        fired.append('unsupported')
        ctypes.set_errno(errno.EOPNOTSUPP)
        return -1

    with monkeypatch.context() as m:
        if fault == 'missing-libc':
            m.setattr(ctypes, 'CDLL', lambda *a, **kw: fired.append('missing') or object())
        elif fault == 'unsupported-filesystem':
            from types import SimpleNamespace
            m.setattr(ctypes, 'CDLL', lambda *a, **kw: SimpleNamespace(renameat2=unsupported))
        m.setattr(os, 'fsync', sync)
        m.setattr(operator, '_rename_noreplace', attempt)
        got = operator.archive(history, dest, apply=True)
    assert fired and got == {'status': 'incomplete', 'records': 2, 'eligible': 1, 'archived': moved}
    assert_original_inodes(history, dest, originals, moved)
    if 'rename' in order:
        i = order.index('rename')
        assert 'parent' in order[:i] and {'archive', 'journal'} <= set(order[i+1:])
    if fault in ('parent-fsync', 'source-changed', 'destination-replaced'):
        assert 'rename' not in order
    if fault in ('file-collision', 'occupied-source'):
        assert ((dest if fault == 'file-collision' else vault) / fired[0]).read_bytes() == b'foreign'


def test_different_filesystem_refuses_before_creating_destination(stopped, monkeypatch):
    history, dest, _ = stopped
    vault, fstat = (history / files.DIRECTORY).stat(), os.fstat
    before, fired = receipts(history), []
    def different_device(fd):
        s = fstat(fd)
        if os.path.samestat(vault, s):
            fired.append(True)
            return os.stat_result((*s[:2], s.st_dev + 1, *s[3:]))
        return s
    with monkeypatch.context() as m:
        m.setattr(os, 'fstat', different_device)
        assert operator.archive(history, dest, apply=True)['status'] == 'refused'
    assert fired and not dest.exists() and receipts(history) == before


@pytest.mark.parametrize('fail_on', [1, 2], ids=['first-rename-fails', 'partial-batch'])
def test_failed_batch_never_loses_any_original_inode(tmp_path, monkeypatch, fail_on):
    monkeypatch.chdir(tmp_path)
    history, dest = tmp_path / 'history', tmp_path / 'batch'
    app = app_factory(history)
    try:
        for i in range(3):
            fail_write(app, monkeypatch, [f'192.0.2.{i+1}'])
        before = {p.name: (p.stat(), p.read_bytes()) for p in entries(history)}
    finally:
        app.delivery.stop()
    original, calls = operator._rename_noreplace, []
    def fail_move(*args, **kwargs):
        calls.append(1)
        if len(calls) == fail_on:
            raise OSError('PRIVATE failure')
        return original(*args, **kwargs)
    with monkeypatch.context() as m:
        m.setattr(operator, '_rename_noreplace', fail_move)
        got = operator.archive(history, dest, apply=True)
    assert len(calls) == fail_on and got == {'status': 'incomplete', 'records': 3, 'eligible': 2, 'archived': fail_on - 1}
    assert_original_inodes(history, dest, before, fail_on - 1)
