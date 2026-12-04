"""Preserve an older failed save before switching its source operation to a newer one."""
import os

from . import raw_history_files as files


def retained_name(key, archive_header):
    return files.mac(key, b'raw-history-retained-v1', files.packed(archive_header)).hex() + '.rec'


def append(fd, key, record, header, body, permit, *, publish_guard, write_guard, admit_old):
    """Caller holds the vault lock; admit_old(old_header, old_body) must return True to copy."""
    guards = dict(publish_guard=publish_guard, write_guard=write_guard)
    names, count, used = files.inventory(fd)
    if record not in names:
        return files.append(fd, key, record, header, body, permit, **guards)

    old, previous = files.read_record(fd, key, record)
    # Incoming proof is from the live caller. Compare canonical JSON to avoid
    # treating a bool/float in an authenticated predecessor as the same integer.
    if (type(old) is not list or len(old) != 5 or type(header) is not list or len(header) != 5
            or files.packed(old[:3]) != files.packed(header[:3]) or type(old[3]) is not int
            or type(header[3]) is not int or not 0 <= old[3] <= header[3]):
        return False
    if old[3] == header[3]:
        if files.packed(old) != files.packed(header) or previous != body:
            return False
        os.fsync(fd)  # the previous publication's directory flush may have failed
        with publish_guard():
            return permit()
    if old[4] is not None or header[4] is not None:
        return False  # never infer a signed finish for another publication

    retained = ['retained-v1', record, old]
    archive = retained_name(key, retained)
    missing = archive not in names
    archive_meta, new_meta = (65 + len(files.packed(h)) for h in (retained, header))
    archive_bytes = archive_meta + len(previous) if missing else 0
    # The old primary is still present while the replacement stages. Count both
    # new envelopes at peak, including archive metadata and all abandoned stages.
    if (max(archive_meta, new_meta) > files.MAX_HEADER or not 0 < len(body) <= files.MAX_BODY
            or count + (2 if missing else 1) > files.MAX_RECORDS
            or used + archive_bytes + new_meta + len(body) > files.MAX_BYTES):
        return False
    if admit_old(old, previous) is not True:
        return False
    if missing:
        if not files.append(fd, key, archive, retained, previous, permit, **guards):
            return False
    else:
        saved, data = files.read_record(fd, key, archive)
        if files.packed(saved) != files.packed(retained) or data != previous:
            return False
        os.fsync(fd)  # a visible archive is not necessarily a confirmed one
    return files.append(fd, key, record, header, body, permit, replace_if=(old, previous), **guards)
