"""Crash/reopen the file journal only. All data and faults belong to tmp_path."""
from contextlib import contextmanager
import errno
import multiprocessing
import os
import shutil

import pytest

from monitor import raw_history_files as files


KEY = b'private offline raw history fixture'
DEST = 'target.json'


def ALLOW():
    return True


def receipt(number):
    return files.mac(KEY, b'test-source', str(number).encode()).hex() + '.rec'


def fill(root, *, full=False):
    """Real signed receipts; the full fixture reaches both production limits exactly."""
    n = files.MAX_RECORDS if full else 1
    size = files.MAX_BYTES // n if full else 256
    with files.vault(root, KEY, create=True) as (_, fd):
        for i in range(n):
            header = [str(i), None, 'offline', 0, None]
            overhead = 65 + len(files.packed(header))
            body = b'"' + b'x' * (size - overhead - 2) + b'"'
            assert files.append(fd, KEY, receipt(i), header, body, ALLOW)
        assert files.inventory(fd)[1:] == (n, n * size)
    return receipt(0)


def stop_replay(root, record, when):
    """Die at a real synced stage or immediately after its real no-clobber link."""
    original = files.staged
    link = os.link
    sync = os.fsync

    @contextmanager
    def stop_at_stage(fd, data):
        with original(fd, data) as name:
            if when == 'synced':
                os._exit(73)
            yield name

    def stop_after_link(src, dst, **kwargs):
        result = link(src, dst, **kwargs)
        if when == 'linked' and dst == DEST:
            os._exit(73)
        return result

    def stop_before_sync(fd):
        if when == 'written':
            os._exit(73)
        return sync(fd)

    files.staged = stop_at_stage
    os.link = stop_after_link
    os.fsync = stop_before_sync
    with files.vault(root, KEY) as (rootfd, fd):
        _, body = files.read_record(fd, KEY, record)
        files.restore(rootfd, fd, DEST, None, body, ALLOW, record=record)


def crash(root, record, when):
    child = multiprocessing.get_context('spawn').Process(target=stop_replay, args=(root, record, when))
    child.start()
    try:
        child.join(10)
        assert child.exitcode == 73, 'the requested product crash boundary did not fire'
    finally:
        if child.is_alive():
            child.terminate()
            child.join(5)
        child.close()
    return next(p for p in (root / files.DIRECTORY).iterdir() if p.name != 'owner' and p.suffix != '.rec')


def test_no_fresh_copy_beyond_reserved_slot_even_without_a_record_argument(tmp_path, monkeypatch):
    record = fill(tmp_path)
    monkeypatch.setattr(files, 'MAX_RECORDS', 1)
    monkeypatch.setattr(files, 'MAX_BYTES', 256)
    foreign = tmp_path / files.DIRECTORY / ('part-' + '8' * 32)
    foreign.touch(mode=0o600)
    with files.vault(tmp_path, KEY) as (root, fd):
        _, body = files.read_record(fd, KEY, record)
        assert files.inventory(fd)[1:] == (files.MAX_RECORDS + 1, files.MAX_BYTES)
        assert not files.restore(root, fd, DEST, None, body, ALLOW)
        assert foreign.is_file() and not (tmp_path / DEST).exists()


@pytest.mark.parametrize('when', ['written', 'synced', 'linked'])
def test_full_journal_reopens_exact_stage_without_another_write(tmp_path, monkeypatch, when):
    record = fill(tmp_path, full=True)
    stage = crash(tmp_path, record, when)
    original = stage.stat()
    dest = tmp_path / DEST
    assert dest.exists() == (when == 'linked')

    def no_new_stage(*args, **kwargs):
        pytest.fail('recovery attempted to stage a second body')

    monkeypatch.setattr(files, 'staged', no_new_stage)
    with files.vault(tmp_path, KEY) as (root, fd):
        _, body = files.read_record(fd, KEY, record)
        assert files.inventory(fd)[1:] == (files.MAX_RECORDS + 1, files.MAX_BYTES + len(body))
        assert not files.restore(root, fd, DEST, None, body, lambda: False, record=record,
                                 on_installed=lambda: pytest.fail('hydrated after refusal'))
        assert os.path.samestat(original, stage.stat())
        assert files.restore(root, fd, DEST, None, body, ALLOW, record=record)
        assert dest.read_bytes() == body and os.path.samestat(original, dest.stat())
        assert not stage.exists() and files.inventory(fd)[1:] == (files.MAX_RECORDS, files.MAX_BYTES)
        assert files.read_record(fd, KEY, record)[1] == body  # the caller still owns ACK


def test_same_body_different_receipt_cannot_use_the_occupied_slot(tmp_path, monkeypatch):
    a, b = fill(tmp_path), receipt(1)
    with files.vault(tmp_path, KEY) as (_, fd):
        header, body = files.read_record(fd, KEY, a)
        assert files.append(fd, KEY, b, header, body, ALLOW)
    stage = crash(tmp_path, a, 'synced')
    monkeypatch.setattr(files, 'MAX_RECORDS', 2)

    def no_new_stage(*args):
        pytest.fail('fresh stage admitted with its slot already occupied')

    monkeypatch.setattr(files, 'staged', no_new_stage)
    dest = tmp_path / DEST
    with files.vault(tmp_path, KEY) as (root, fd):
        assert not files.restore(root, fd, DEST, None, body, ALLOW, record=b)
        assert not dest.exists()
        dest.write_bytes(body)  # independently installed by the original canonical writer
        prior = dest.stat()
        assert files.restore(root, fd, DEST, None, body, ALLOW, record=b)
        assert stage.read_bytes() == body and os.path.samestat(prior, dest.stat())
        assert files.restore(root, fd, 'other.json', None, body, ALLOW, record=a)
        assert not stage.exists() and (tmp_path / 'other.json').read_bytes() == body


@pytest.mark.parametrize('extra_body_budget', [0, 64])
def test_byte_ceiling_includes_an_unrelated_abandoned_body(tmp_path, monkeypatch, extra_body_budget):
    record = fill(tmp_path)
    with files.vault(tmp_path, KEY) as (root, fd):
        _, body = files.read_record(fd, KEY, record)
        monkeypatch.setattr(files, 'MAX_BYTES', 256)
        monkeypatch.setattr(files, 'MAX_BODY', len(body) + extra_body_budget)
        junk = tmp_path / files.DIRECTORY / ('part-' + '7' * 32)
        junk.touch(mode=0o600)
        junk.write_bytes(b'a')  # a previous stage already started using the one-body reserve
        assert not files.restore(root, fd, DEST, None, body, ALLOW, record=record)
        assert junk.read_bytes() == b'a' and not (tmp_path / DEST).exists()


@pytest.mark.parametrize('damage', ['short', 'wrong-bytes', 'copy-with-mark', 'foreign-link', 'symlink'])
def test_refuse_damaged_or_foreign_stage_but_ack_independent_installed_file(tmp_path, damage):
    record = fill(tmp_path)
    stage = crash(tmp_path, record, 'synced')
    body = stage.read_bytes()
    other = tmp_path / 'private-operator-copy'
    if damage == 'short':
        stage.write_bytes(body[:-1])
    elif damage == 'wrong-bytes':
        stage.write_bytes(b'!' + body[1:])
    elif damage == 'copy-with-mark':
        shutil.copy2(stage, other)  # right name/bytes/permissions and copied xattrs, wrong inode
        other.replace(stage)
    elif damage == 'foreign-link':
        os.link(stage, other)
    else:
        stage.rename(other)
        stage.symlink_to(other)
    kept = stage.lstat()
    content = stage.read_bytes()
    called = []
    with files.vault(tmp_path, KEY) as (root, fd):
        assert files.inventory(fd)[0] == [record]  # startup enumerates before replay
        def notify():
            called.append('installed')
        assert not files.restore(root, fd, DEST, None, body, ALLOW, record=record, on_installed=notify)
        assert not (tmp_path / DEST).exists() and not called
        (tmp_path / DEST).write_bytes(body)
        assert files.restore(root, fd, DEST, None, body, ALLOW, record=record, on_installed=notify)
        assert called == ['installed'] and stage.read_bytes() == content
        assert os.path.samestat(kept, stage.lstat()) and kept.st_mtime_ns == stage.lstat().st_mtime_ns


@pytest.mark.parametrize('action', ['append', 'create', 'replace', 'installed'])
def test_write_publish_callback_and_sync_use_separate_guards(tmp_path, monkeypatch, action):
    record = fill(tmp_path)
    with files.vault(tmp_path, KEY) as (root, fd):
        header, body = files.read_record(fd, KEY, record)
        dest = tmp_path / DEST
        if action in ('installed', 'replace'):
            dest.write_bytes(body if action == 'installed' else b'prior')
        pin = files.open_predecessor(dest)
        try:
            before = files.proof(pin)
        finally:
            files.close_predecessor(pin)
        events = []
        held = []

        @contextmanager
        def guard(which):
            assert not held
            held.append(which)
            try:
                yield
            finally:
                held.pop()

        def permit():
            events.append(('permit', *held))
            return True

        def note(func, label):
            def wrapped(*args, **kw):
                events.append((label, *held))
                return func(*args, **kw)
            return wrapped

        def installed():
            assert dest.exists()
            events.append(('cache', *held))

        kwargs = dict(write_guard=lambda: guard('write'), publish_guard=lambda: guard('publish'))
        with monkeypatch.context() as m:
            for fn in ('write', 'rename', 'replace', 'link', 'fsync'):
                m.setattr(os, fn, note(getattr(os, fn), fn))
            if action == 'append':
                assert files.append(fd, KEY, receipt(1), header, body, permit, **kwargs)
            else:
                assert files.restore(root, fd, DEST, before, body, permit, record=record,
                                     on_installed=installed, **kwargs)
        if action == 'installed':
            assert events == [('fsync',), ('permit', 'publish'), ('cache', 'publish'), ('fsync',)]
        else:
            switch = {'append': 'rename', 'create': 'link', 'replace': 'replace'}[action]
            expected = [('permit', 'write'), ('write', 'write'), ('fsync',), ('permit', 'publish'),
                        (switch, 'publish')]
            assert events == expected + ([('cache', 'publish')] if action != 'append' else []) + [('fsync',)]


@pytest.mark.parametrize('installed', [False, True])
def test_destination_swap_before_guard_cannot_hydrate_even_if_bytes_match(tmp_path, installed):
    record = fill(tmp_path)
    with files.vault(tmp_path, KEY) as (root, fd):
        _, body = files.read_record(fd, KEY, record)
        dest = tmp_path / DEST
        dest.write_bytes(body if installed else b'predecessor')
        pin = files.open_predecessor(dest)
        try:
            before = files.proof(pin)
        finally:
            files.close_predecessor(pin)
        outsider = tmp_path / 'replacement'
        outsider.write_bytes(body)
        replacement = outsider.stat()

        @contextmanager
        def publish():
            outsider.replace(dest)
            yield

        assert not files.restore(root, fd, DEST, before, body, ALLOW, record=record, publish_guard=publish,
                                 on_installed=lambda: pytest.fail('hydrated a replaced destination'))
        assert os.path.samestat(replacement, dest.stat()) and dest.read_bytes() == body


def test_cache_published_before_uncertain_root_sync_but_ack_is_not_authorized(tmp_path, monkeypatch):
    record = fill(tmp_path)
    with files.vault(tmp_path, KEY) as (root, fd):
        _, body = files.read_record(fd, KEY, record)
        events = []
        fsync = os.fsync

        def failing(syncfd):
            if syncfd == root:
                events.append('root-fsync')
                raise OSError('fixture directory sync')
            return fsync(syncfd)

        monkeypatch.setattr(os, 'fsync', failing)
        with pytest.raises(OSError, match='fixture directory sync'):
            files.restore(root, fd, DEST, None, body, ALLOW, record=record,
                          on_installed=lambda: events.append('cache'))
        assert events == ['cache', 'root-fsync']
        assert (tmp_path / DEST).read_bytes() == files.read_record(fd, KEY, record)[1]


def test_append_cas_requires_exact_authenticated_preimage_and_keeps_archive(tmp_path):
    record = fill(tmp_path)
    with files.vault(tmp_path, KEY) as (_, fd):
        header, body = files.read_record(fd, KEY, record)
        new = [*header[:-1], 1], b'"new original"'
        archive = receipt(2)
        assert files.append(fd, KEY, archive, header, body, ALLOW)
        assert not files.append(fd, KEY, record, *new, ALLOW)
        assert not files.append(fd, KEY, receipt(3), *new, ALLOW, replace_if=(header, body))
        assert not files.append(fd, KEY, record, *new, ALLOW, replace_if=(header, body[:-1]))
        assert not files.append(fd, KEY, record, *new, ALLOW, replace_if=(header[:-1], body))
        assert files.append(fd, KEY, record, *new, ALLOW, replace_if=(header, body))
        assert files.read_record(fd, KEY, archive) == (header, body)
        assert files.read_record(fd, KEY, record) == new


@pytest.mark.parametrize('conflict', ['swap', 'modify-in-place', 'bad-tag', 'deny-publish', 'peak-bytes', 'peak-slots'])
def test_cas_preserves_existing_evidence_on_conflict_or_capacity(tmp_path, monkeypatch, conflict):
    record = fill(tmp_path)
    with files.vault(tmp_path, KEY) as (_, fd):
        header, body = files.read_record(fd, KEY, record)
        path = tmp_path / files.DIRECTORY / record
        saved = path.read_bytes()
        if conflict == 'bad-tag':
            saved = bytes([saved[0] ^ 1]) + saved[1:]
            path.write_bytes(saved)
        elif conflict == 'peak-bytes':
            monkeypatch.setattr(files, 'MAX_BYTES', len(saved))
        elif conflict == 'peak-slots':
            monkeypatch.setattr(files, 'MAX_RECORDS', 1)
        published = []

        @contextmanager
        def publish():
            published.append(True)
            if conflict == 'swap':
                other = tmp_path / 'different-inode'
                other.write_bytes(saved)
                other.chmod(0o600)
                other.replace(path)
            elif conflict == 'modify-in-place':
                prior = path.stat()
                path.write_bytes(b'!' + saved[1:])
                os.utime(path, ns=(prior.st_atime_ns, prior.st_mtime_ns))
            yield

        def permit():
            return not (published and conflict == 'deny-publish')

        assert not files.append(fd, KEY, record, header, b'"later"', permit,
                                replace_if=(header, body), publish_guard=publish)
        assert bool(published) == (conflict in ('swap', 'modify-in-place', 'deny-publish'))
        assert path.read_bytes() == (b'!' + saved[1:] if conflict == 'modify-in-place' else saved)
        assert files.inventory(fd)[1:] == (1, len(saved))


@pytest.mark.parametrize('action', ['append', 'restore'])
def test_no_raw_write_on_privacy_refusal_and_no_publish_if_bytes_change_during_sync(tmp_path, monkeypatch, action):
    record = fill(tmp_path)
    with files.vault(tmp_path, KEY) as (root, fd):
        header, body = files.read_record(fd, KEY, record)

        def run(permit):
            if action == 'append':
                return files.append(fd, KEY, receipt(1), header, body, permit)
            return files.restore(root, fd, DEST, None, body, permit, record=record,
                                 on_installed=lambda: pytest.fail('published damaged bytes'))

        with monkeypatch.context() as m:
            m.setattr(os, 'write', lambda *a: pytest.fail('wrote raw bytes after privacy refusal'))
            assert not run(lambda: False)
        synced = []
        sync = os.fsync

        def change_in_fsync(out):
            if not synced:
                assert os.pwrite(out, b'!', 0) == 1
                synced.append(True)
            return sync(out)

        monkeypatch.setattr(os, 'fsync', change_in_fsync)
        assert not run(ALLOW)
        assert synced and not (tmp_path / DEST).exists() and files.inventory(fd)[0] == [record]


def test_superseded_header_cannot_claim_old_stage_even_for_identical_body(tmp_path, monkeypatch):
    record = fill(tmp_path)
    stage = crash(tmp_path, record, 'synced')
    with files.vault(tmp_path, KEY) as (root, fd):
        old = files.read_record(fd, KEY, record)
        header, body = old
        assert files.append(fd, KEY, receipt(1), *old, ALLOW)  # durable fixture archive
        assert files.append(fd, KEY, record, [*header[:-1], 1], body, ALLOW, replace_if=old)
        monkeypatch.setattr(files, 'MAX_RECORDS', 2)
        assert not files.restore(root, fd, DEST, None, body, ALLOW, record=record)
        assert not (tmp_path / DEST).exists() and stage.read_bytes() == body
        (tmp_path / DEST).write_bytes(body)
        assert files.restore(root, fd, DEST, None, body, ALLOW, record=record)
        assert stage.read_bytes() == body


def test_named_restore_requires_the_actual_signed_body_and_supports_live_no_xattr(tmp_path, monkeypatch):
    record = fill(tmp_path)
    with files.vault(tmp_path, KEY) as (root, fd):
        _, body = files.read_record(fd, KEY, record)
        assert not files.restore(root, fd, DEST, None, b'!' + body[1:], ALLOW, record=record)
        assert not (tmp_path / DEST).exists()

        def unsupported(*args):
            raise OSError(errno.EOPNOTSUPP, 'test filesystem without user xattrs')

        monkeypatch.setattr(os, 'setxattr', unsupported)
        assert files.restore(root, fd, DEST, None, body, ALLOW, record=record)
        assert (tmp_path / DEST).read_bytes() == body and files.inventory(fd)[1] == 1
