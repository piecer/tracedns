"""Small, owner-authenticated redo files. Journal and replay use no SQL writes."""
from collections.abc import Callable
from contextlib import AbstractContextManager, ExitStack, contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass
import errno
import hashlib
import hmac
import json
import os
import re
import stat
import uuid

DIRECTORY = '.raw-history-v1'
MAX_BODY = 1024 * 1024
MAX_RECORDS = 128
MAX_BYTES = 8 * MAX_BODY  # includes envelopes and abandoned staging, not just bodies
MAX_HEADER = 2048
_RECORD = re.compile(r'[0-9a-f]{64}\.rec\Z')
_STAGE = re.compile(r'part-[0-9a-f]{32}\Z')
_REPLAY = re.compile(r'replay-[0-9a-f]{64}\Z')
_MARK = 'user.tracedns.raw-history-replay-v1'
_vault_scope: ContextVar[tuple[int, bytes] | None] = ContextVar('raw_history_vault', default=None)
_Guard = Callable[[], AbstractContextManager]


class _Refused(Exception):
    pass


class NoJournal(FileNotFoundError):
    """No optional directory, as distinct from missing custody inside it."""


def packed(value):
    return json.dumps(value, ensure_ascii=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def mac(key, prefix, data):
    return hmac.digest(key, prefix + b'\0' + data, 'sha256')


def _read_flags():
    return os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


def _private(st):
    return st.st_uid == os.geteuid() and not (st.st_mode & 0o077)


@contextmanager
def vault(root, key, *, create=False):
    """Never adopt/reset unmarked directories, including interrupted initialization."""
    import fcntl
    rootfd = os.open(root, _read_flags() | os.O_DIRECTORY)
    try:
        if not _private(os.fstat(rootfd)):
            raise ValueError('unsafe history directory')
        made = False
        if create:
            try:
                os.mkdir(DIRECTORY, 0o700, dir_fd=rootfd)
                made = True
            except FileExistsError:
                pass
        try:
            fd = os.open(DIRECTORY, _read_flags() | os.O_DIRECTORY, dir_fd=rootfd)
        except FileNotFoundError as err:
            raise NoJournal from err
        try:
            if not _private(os.fstat(fd)):
                raise ValueError('unsafe journal directory')
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            stamp = mac(key, b'raw-history-owner-v1', b'')
            if made:
                owner = os.open('owner', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
                with os.fdopen(owner, 'wb') as f:
                    f.write(stamp)
                    f.flush()
                    os.fsync(f.fileno())
                os.fsync(fd)
                os.fsync(rootfd)
            owner = os.open('owner', _read_flags(), dir_fd=fd)
            try:
                st = os.fstat(owner)
                if (not stat.S_ISREG(st.st_mode) or not _private(st) or st.st_nlink != 1
                        or st.st_size != len(stamp) or not hmac.compare_digest(os.read(owner, 33), stamp)):
                    raise ValueError('unowned journal')
            finally:
                os.close(owner)
            token = _vault_scope.set((fd, key))
            try:
                yield rootfd, fd
            finally:
                _vault_scope.reset(token)
        finally:
            os.close(fd)
    finally:
        os.close(rootfd)


def inventory(fd):
    """Return receipt names, occupied slots, and charged bytes (saturated if an unsafe replay slot is present)."""
    records = []
    used = count = 0
    frozen = False
    with os.scandir(fd) as entries:
        for item in entries:
            if item.name == 'owner':
                continue
            count += 1
            replay = _REPLAY.fullmatch(item.name)
            if count > MAX_RECORDS + 1 or not (_RECORD.fullmatch(item.name) or _STAGE.fullmatch(item.name) or replay):
                raise ValueError('unknown or full journal')
            st = item.stat(follow_symlinks=False)
            limit = MAX_BODY if replay else MAX_BODY + MAX_HEADER
            if not _private(st) or not stat.S_ISREG(st.st_mode) or st.st_size > limit:
                if replay:
                    # Cannot charge this slot safely. Freeze fresh allocations without
                    # following it or preventing independent already-installed ACKs.
                    frozen = True
                    continue
                raise ValueError('invalid journal member')
            used += st.st_size
            if used > MAX_BYTES + MAX_BODY:  # one in-flight replay stage
                raise ValueError('journal capacity')
            if _RECORD.fullmatch(item.name):
                records.append(item.name)
    return sorted(records), count, MAX_BYTES + MAX_BODY if frozen else used


def _version(st):
    # The open inode is pinned; ctime also fences writes that restore the old mtime.
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _at(fd, name):
    try:
        return os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _unchanged(fd, name, expected):
    now = _at(fd, name)
    if now is None or expected is None:
        return now is expected
    return _version(now) == _version(expected)


def _unlink_ours(fd, name, original):
    now = _at(fd, name)
    if now is not None and os.path.samestat(now, original):
        os.unlink(name, dir_fd=fd)


def _mark(key, name, st):
    return mac(key, b'raw-history-stage-inode-v1', packed([name, st.st_dev, st.st_ino]))


@dataclass
class _StageOptions:
    name: str
    write_guard: _Guard
    permit: Callable[[], bool]
    replay_key: bytes | None = None
    ready: os.stat_result | None = None


_stage_options: ContextVar[_StageOptions | None] = ContextVar('raw_history_stage_options', default=None)


@contextmanager
def staged(fd, data):
    """Exclusive creation; the ordinary two-argument seam still yields a synced name."""
    options = _stage_options.get()
    name = options.name if options else 'part-' + uuid.uuid4().hex
    with ExitStack() as life:
        with options.write_guard() if options else nullcontext():
            if options and not options.permit():
                raise _Refused
            try:
                out = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
            except FileExistsError as err:
                if options:
                    raise _Refused from err
                raise
            life.callback(os.close, out)
            original = os.fstat(out)
            life.callback(_unlink_ours, fd, name, original)
            if options and options.replay_key is not None:
                # A copied name, contents or xattr is not a receipt for this inode.
                # Filesystems without user xattrs still support a live pinned switch;
                # on restart an unmarked remnant is never adopted or removed.
                try:
                    os.setxattr(out, _MARK, _mark(options.replay_key, name, original), os.XATTR_CREATE)
                except OSError as err:
                    if err.errno != errno.EOPNOTSUPP:
                        raise
            # Unbuffered: neither fsync nor close can issue a deferred userspace write
            # after the privacy authority has been released.
            if os.write(out, data) != len(data):
                raise OSError('short journal stage write')
            written = os.fstat(out)
        os.fsync(out)
        if os.pread(out, len(data) + 1, 0) != data or _version(os.fstat(out)) != _version(written):
            raise _Refused
        if options is not None:
            options.ready = written
        yield name


@contextmanager
def _fresh(fd, data, write_guard, permit, *, name=None, replay_key=None):
    # Scope options only to __enter__, not to caller callbacks; wrappers of the
    # established staged(fd, bytes) seam neither lose guards nor need new kwargs.
    options = _StageOptions(name or 'part-' + uuid.uuid4().hex, write_guard, permit, replay_key)
    with ExitStack() as life:
        token = _stage_options.set(options)
        try:
            path = life.enter_context(staged(fd, data))
        finally:
            _stage_options.reset(token)
        if path != options.name or options.ready is None:
            raise _Refused
        yield path, options.ready


def _envelope(key, record, header, body):
    meta = packed(header)
    if len(meta) + 65 > MAX_HEADER or not 0 < len(body) <= MAX_BODY:
        raise _Refused
    signed = meta + b'\n' + body
    return mac(key, b'raw-history-record-v1:' + record.encode('ascii'), signed).hex().encode() + signed


def append(fd, key, record, header, body, permit, *, publish_guard: _Guard = nullcontext,
           write_guard: _Guard = nullcontext, replace_if=None):
    """Immutable unless replace_if names the exact authenticated (header, body) preimage.

    Caller owns archive/version policy. Prepare and authenticate outside app guards;
    check permit under write_guard before raw writes and under publish_guard before
    renaming. The pinned preimage must still name that same unchanged inode.
    """
    names, count, used = inventory(fd)
    if not _RECORD.fullmatch(record) or (record in names) != (replace_if is not None):
        return False
    try:
        envelope = _envelope(key, record, header, body)
        if count >= MAX_RECORDS or used + len(envelope) > MAX_BYTES:
            return False  # charge the whole new stage while the old record still exists
        with ExitStack() as life:
            old = None
            if replace_if is not None:
                if type(replace_if) is not tuple or len(replace_if) != 2:
                    return False
                expected = _envelope(key, record, *replace_if)
                src = os.open(record, _read_flags(), dir_fd=fd)
                life.callback(os.close, src)
                old = os.fstat(src)
                if (not stat.S_ISREG(old.st_mode) or not _private(old) or old.st_nlink != 1 or
                        old.st_size != len(expected) or os.read(src, len(expected) + 1) != expected):
                    return False
            tmp, ready = life.enter_context(_fresh(fd, envelope, write_guard, permit))
            with publish_guard():
                if not permit() or not _unchanged(fd, record, old) or not _unchanged(fd, tmp, ready):
                    return False
                # The authenticated vault's exclusive flock covers all receipt writers.
                os.rename(tmp, record, src_dir_fd=fd, dst_dir_fd=fd)
        os.fsync(fd)
        return True
    except _Refused:
        return False


def _read_receipt(fd, key, record):
    src = os.open(record, _read_flags(), dir_fd=fd)
    with os.fdopen(src, 'rb') as f:
        st = os.fstat(src)
        if not stat.S_ISREG(st.st_mode) or not _private(st) or st.st_nlink != 1 or st.st_size > MAX_HEADER + MAX_BODY:
            raise ValueError('invalid record')
        data = f.read(st.st_size + 1)
    if len(data) != st.st_size or len(data) < 66:
        raise ValueError('incomplete record')
    tag, signed = data[:64], data[64:]
    expected = mac(key, b'raw-history-record-v1:' + record.encode('ascii'), signed).hex().encode()
    if not hmac.compare_digest(tag, expected):
        raise ValueError('unauthenticated record')
    at = signed.index(b'\n', 0, MAX_HEADER - 64)
    body = signed[at+1:]
    if not 0 < len(body) <= MAX_BODY:
        raise ValueError('invalid body size')
    return tag, json.loads(signed[:at]), body


def read_record(fd, key, record):
    _, header, body = _read_receipt(fd, key, record)
    return header, body


def identity(st):
    return [st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size]


def open_predecessor(path, *, dir_fd=None):
    """Pin the actual predecessor before the primary write; absence is a typed proof."""
    try:
        src = os.open(path, _read_flags(), dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    try:
        st = os.fstat(src)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_BODY:
            raise ValueError('unavailable predecessor')
        return src, identity(st)
    except BaseException:
        os.close(src)
        raise


def proof(before):
    if before is None:
        return None
    src, expected = before
    with os.fdopen(os.dup(src), 'rb') as f:
        f.seek(0)
        data = f.read(expected[-1] + 1)
    if len(data) != expected[-1] or identity(os.fstat(src)) != expected:
        raise ValueError('changed predecessor')
    return [*expected, hashlib.sha256(data).hexdigest()]


def close_predecessor(before):
    if before is not None:
        os.close(before[0])


def _replay_slot(fd, record, body):
    if record is None:
        return None, None
    scope = _vault_scope.get()
    if scope is None or scope[0] != fd or not _RECORD.fullmatch(record):
        raise _Refused
    key = scope[1]
    tag, _, original = _read_receipt(fd, key, record)
    if original != body:
        raise _Refused
    # The receipt MAC includes its source name, exact header and entire body. A
    # later authenticated envelope at the same name cannot claim its old stage.
    return 'replay-' + tag.decode('ascii'), key


def _pinned_stage(life, fd, name, key, body, linked):
    """Authenticate an interrupted stage without modifying it, even on refusal."""
    earlier = _at(fd, name)
    if earlier is None:
        return None
    if not stat.S_ISREG(earlier.st_mode) or not _private(earlier):
        raise _Refused
    try:
        src = os.open(name, _read_flags(), dir_fd=fd)
    except FileNotFoundError:
        return None
    except OSError as err:
        if err.errno in (errno.ELOOP, errno.EACCES):
            raise _Refused from err
        raise
    life.callback(os.close, src)
    st = os.fstat(src)
    if (_version(st) != _version(earlier) or not stat.S_ISREG(st.st_mode) or not _private(st)
            or st.st_size != len(body) or
            not (st.st_nlink == 1 or (st.st_nlink == 2 and linked is not None and os.path.samestat(st, linked)))):
        raise _Refused
    try:
        tag = os.getxattr(src, _MARK)
    except OSError as err:
        if err.errno in (errno.ENODATA, errno.EOPNOTSUPP):
            raise _Refused from err
        raise
    if (not hmac.compare_digest(tag, _mark(key, name, st)) or os.read(src, len(body) + 1) != body or
            _version(os.fstat(src)) != _version(st)):
        raise _Refused
    return src, st


def restore(root, fd, destination, before, body, permit, *, record=None, publish_guard: _Guard = nullcontext,
            write_guard: _Guard = nullcontext, on_installed=None):
    """Replay an authenticated body; caller coordinates canonical writers and owns receipt ACK.

    With record=, use the active authenticated vault. Only a new stage needs space
    and write_guard; it uses the same two permit checks as append. Resume/confirmation
    need only the publication permit. on_installed() runs at the guarded switch (or
    exact-file confirmation), *before* durable directory confirmation. No raw read,
    write or fsync uses publish_guard. Only True authorizes the caller's ACK.
    """
    if not 0 < len(body) <= MAX_BODY:
        return False
    try:
        digest = hashlib.sha256(body).digest()
        name, key = _replay_slot(fd, record, body)
        with ExitStack() as life:
            current = open_predecessor(destination, dir_fd=root)
            life.callback(close_predecessor, current)
            prior = os.fstat(current[0]) if current is not None else None
            seen = proof(current)
            installed = seen is not None and seen[-2:] == [len(body), digest.hex()]
            if not installed and seen != before:
                return False

            saved = None
            if name is not None:
                try:
                    saved = _pinned_stage(life, fd, name, key, body, prior if installed else None)
                except _Refused:
                    if not installed:
                        return False
                    # An unrelated or incomplete stage has no say in an installed ACK.
            ready = None
            if installed and current is not None:
                os.fsync(current[0])  # previous canonical write may have been uncertain
            elif saved is not None:
                os.fsync(saved[0])  # may have died after the last write but before fsync
                ready = saved[1]
            else:
                _, count, used = inventory(fd)
                # Once either reserve is in use, don't start another body. Resuming
                # an exact stage or confirming an installed file consumed no slot.
                if count > MAX_RECORDS or used > MAX_BYTES:
                    return False
                name, ready = life.enter_context(_fresh(fd, body, write_guard, permit, name=name, replay_key=key))

            with publish_guard():
                if not permit() or not _unchanged(root, destination, prior):
                    return False
                if not installed:
                    if name is None or ready is None or not _unchanged(fd, name, ready):
                        return False
                    if current is None:
                        try:
                            os.link(name, destination, src_dir_fd=fd, dst_dir_fd=root, follow_symlinks=False)
                        except FileExistsError:
                            return False
                    else:
                        os.replace(name, destination, src_dir_fd=fd, dst_dir_fd=root)
                if on_installed is not None:
                    on_installed()
                if saved is not None:
                    # link() legitimately changed ctime. Before unlinking a pre-existing
                    # name, distinguish our own link from modification during preparation.
                    if not installed or _unchanged(fd, name, saved[1]):
                        _unlink_ours(fd, name, saved[1])
            os.fsync(root)
            return True
    except _Refused:
        return False
