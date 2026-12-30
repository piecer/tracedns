#!/usr/bin/env python3
"""
히스토리 관리 모듈
"""
import os
import ipaddress
import json
import math
import logging
import stat
import tempfile
from urllib.parse import quote, unquote

from models import RAW_A_FIELDS, RAW_A_LIMIT
from monitor.diagnostics import diagnostic_reason
from monitor.ens_watch import normalize_loaded_watch, valid_watch_attempt, valid_watch_evidence

logger = logging.getLogger(__name__)
MAX_HISTORY_EVENTS = 1000


def trim_history_events(events):
    """Return a bounded copy containing the newest history events."""
    if not isinstance(events, list):
        return []
    return list(events[-MAX_HISTORY_EVENTS:])


def history_file_path(history_dir, domain):
    """Return a reversible filename that cannot escape ``history_dir``."""
    key = quote(str(domain), safe=".-_|")
    return os.path.join(history_dir, f"{key}.json")



def ensure_history_dir(path):
    """
    히스토리 디렉토리를 생성합니다 (없으면).
    
    Args:
        path (str): 생성할 디렉토리 경로
    """
    try:
        os.makedirs(path, mode=0o700, exist_ok=True)
    except Exception as e:
        logger.warning('Cannot create history directory; reason=%s', diagnostic_reason(e))


def _sync_directory(history_dir):
    directory = os.open(history_dir, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _quarantine(history_dir, filename):
    # Reserve, never overwrite an earlier copy. Stay under NAME_MAX even for
    # the longest escaped target names. Neither logs nor errors need the name.
    prefix = filename if len(os.fsencode(filename)) <= 230 else 'history.json'
    fd, backup = tempfile.mkstemp(dir=history_dir, prefix=prefix + '.corrupt-')
    os.close(fd)
    try:
        os.replace(os.path.join(history_dir, filename), backup)
    except OSError:
        os.unlink(backup)
        raise
    _sync_directory(history_dir)
    logger.error('Corrupt history preserved; quarantine_id=%s', backup.rsplit('.corrupt-', 1)[1])


def _unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError('duplicate key')
    return obj


def _reject_constant(_value):
    raise ValueError('invalid JSON constant')


def _check_json_values(value):
    # json.load accepts exponent overflow and escaped, unpaired surrogates.
    # Neither can be safely round-tripped through our UTF-8 JSON writer.
    if isinstance(value, str):
        value.encode('utf-8')
    elif isinstance(value, float) and not math.isfinite(value):
        raise ValueError('invalid JSON number')
    elif isinstance(value, dict):
        for key, child in value.items():
            key.encode('utf-8')
            _check_json_values(child)
    elif isinstance(value, list):
        for child in value:
            _check_json_values(child)


def _check_timestamp(ts):
    if type(ts) not in (int, float) or (type(ts) is float and not math.isfinite(ts)):
        raise ValueError('invalid timestamp')


def _check_raw_a(snapshot, event_type):
    fields = snapshot.keys() & RAW_A_FIELDS
    if not fields:  # Legacy snapshots have no retained response, not an empty one.
        return
    method = snapshot.get('a_decode')
    if (snapshot.get('type', event_type) != 'A' or event_type not in (None, 'A')
            or not isinstance(method, str) or method.strip().lower() in ('', 'none')
            or type(snapshot.get('raw_a_ts')) is not int or not 0 <= snapshot['raw_a_ts'] < 2**53):
        raise ValueError('invalid raw A provenance')
    if fields == {'raw_a_ts', 'raw_a_omitted', 'raw_a_count'}:
        count = snapshot['raw_a_count']
        if snapshot['raw_a_omitted'] is True and type(count) is int and RAW_A_LIMIT < count < 2**53:
            return
    if fields == {'raw_a_ts', 'raw_a_values'}:
        values = snapshot['raw_a_values']
        if (isinstance(values, list) and len(values) <= RAW_A_LIMIT
                and all(isinstance(v, str) and str(ipaddress.IPv4Address(v)) == v for v in values)
                and len(set(values)) == len(values)):
            return
    raise ValueError('invalid raw A retention state')


def _check_snapshot(snapshot, target, *, event_type=None, old_side=False):
    if not isinstance(snapshot, dict) or not isinstance(snapshot.get('type', ''), str):
        raise ValueError('invalid history snapshot')
    _check_timestamp(snapshot.get('ts', 0))
    # DNS type changes reuse the same target. Only the new side inherits the
    # enclosing event's type; the old side can still have its A decoder.
    _check_raw_a(snapshot, 'A' if old_side else event_type)
    normalize_loaded_watch(target, snapshot)
    if not valid_watch_evidence(target, snapshot, event_type=event_type):
        raise ValueError('inconsistent ENS watch evidence')
    for key in ('values', 'decoded_ips', 'decoded_endpoints'):
        values = snapshot.get(key, [])
        if not isinstance(values, list) or not all(isinstance(item, str) for item in values):
            raise ValueError('invalid record list')


def _decode_history(data, target):
    _check_json_values(data)
    if isinstance(data, dict):
        if data.keys() - {'current', 'meta', 'events'}:
            raise ValueError('unsupported history fields')
        current = data.get('current', {})
        meta = data.get('meta', {})
        if not isinstance(meta, dict) or not isinstance(current, dict):
            raise ValueError('invalid history state')
        if ('ens_watch_attempt' in meta or 'ens_watch_source' in meta) and not valid_watch_attempt(meta):
            raise ValueError('invalid ENS watch attempt')
        for field in ('first_seen', 'last_changed'):
            if field in meta:
                _check_timestamp(meta[field])
        count = meta.get('events_discarded', 0)
        if type(count) is not int or count < 0:
            raise ValueError('invalid discard count')
        for snapshot in current.values():
            _check_snapshot(snapshot, target)
        events = data.get('events')
    else:
        events = data  # legacy list
    if not isinstance(events, list):
        raise ValueError('invalid history format')
    for event in events:
        _check_snapshot(event, target)
        for key in ('old', 'new'):
            if key in event:
                _check_snapshot(event[key], target, event_type=event.get('type'), old_side=key == 'old')
    return history_document(data)


def _finish_history_move(history_dir, previous):
    # The new link must be durable before the last old name is removed.
    _sync_directory(history_dir)
    os.unlink(previous)
    _sync_directory(history_dir)


def _history_sources(history_dir, names):
    # Retire aliases before touching a damaged canonical file. Otherwise a
    # failed quarantine could make an old alias authoritative on next startup.
    inventory = {name: os.lstat(os.path.join(history_dir, name)) for name in names if name.endswith('.json')}
    if any(not stat.S_ISREG(info.st_mode) for info in inventory.values()):
        raise OSError('Unsafe history file')
    sources = {}
    for filename, info in inventory.items():
        try:
            target = unquote(filename[:-5], errors='strict')
            canonical = os.path.basename(history_file_path(history_dir, target))
        except UnicodeError:
            _quarantine(history_dir, filename)
            continue
        if filename != canonical and canonical in inventory:
            if os.path.samestat(info, inventory[canonical]):
                # Interrupted link/unlink migration, not a second snapshot.
                _finish_history_move(history_dir, os.path.join(history_dir, filename))
            else:
                _quarantine(history_dir, filename)
            continue
        if target in sources:
            raise OSError('Ambiguous history filenames')
        sources[target] = filename, info
    return sources


def load_history_files(history_dir):
    """Restore canonical and legacy snapshots. Never treat I/O errors as empty history."""
    history = {}
    try:
        names = os.listdir(history_dir)
    except FileNotFoundError:
        return history
    for target, (filename, expected) in _history_sources(history_dir, names).items():
        path = os.path.join(history_dir, filename)
        try:
            flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
            with os.fdopen(os.open(path, flags), encoding='utf-8') as stream:
                if not os.path.samestat(expected, os.fstat(stream.fileno())):
                    raise OSError('History file changed during startup')
                entry = _decode_history(json.load(stream, object_pairs_hook=_unique_object,
                                                  parse_constant=_reject_constant), target)
        except (ValueError, RecursionError):
            _quarantine(history_dir, filename)
            continue
        canonical = history_file_path(history_dir, target)
        if path != canonical:
            # Writers and removal address only the canonical path. Link first
            # so even a late arrival cannot be overwritten during migration.
            os.link(path, canonical, follow_symlinks=False)
            _finish_history_move(history_dir, path)
        history[target] = entry
    return history


def history_document(history_obj):
    """The one canonical payload, shared by the ordinary writer and its retry."""
    if isinstance(history_obj, list):
        ts = [e['ts'] for e in history_obj if isinstance(e, dict) and 'ts' in e]
        history_obj = {'meta': {'first_seen': min(ts, default=0), 'last_changed': max(ts, default=0)},
                       'events': history_obj}
    if not isinstance(history_obj, dict):
        history_obj = {}
    current = history_obj.get('current', {})
    meta = history_obj.get('meta', {})
    events = history_obj.get('events', [])
    kept = trim_history_events(events)
    if isinstance(events, list) and len(events) > len(kept):
        meta = {**meta, 'events_discarded': meta.get('events_discarded', 0) + len(events) - len(kept)}
    return {'meta': meta, 'events': kept,
            'current': current if isinstance(current, dict) else {}}


def history_identity(path):
    """An optimization hint, never sufficient without an exact document comparison."""
    try:
        info = os.stat(path, follow_symlinks=False)
    except OSError:
        return None
    if stat.S_ISREG(info.st_mode):
        return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    return None


def matches_saved_history(path, history, predecessor, confirmed):
    """Compare the pinned, size-limited predecessor outside the publication lock."""
    if predecessor is None or confirmed is None or history_identity(path) != confirmed:
        return False
    fd, _ = predecessor
    try:
        if not os.path.samestat(os.fstat(fd), os.stat(path, follow_symlinks=False)):
            return False
        raw = os.pread(fd, confirmed[2] + 1, 0)
        if len(raw) != confirmed[2]:
            return False
        # Stream the candidate: a small predecessor does not bound the next event.
        saved = raw.decode('utf-8')
        offset = 0
        encoder = json.JSONEncoder(indent=2, ensure_ascii=False, allow_nan=False)
        for chunk in encoder.iterencode(history_document(history)):
            if not saved.startswith(chunk, offset):
                return False
            offset += len(chunk)
        return offset == len(saved) and history_identity(path) == confirmed
    except (AttributeError, OSError, TypeError, ValueError, RecursionError):
        return False


def persist_history_entry(history_dir, domain, history_obj, *, commit=None, detailed=False):
    """
    도메인의 히스토리를 파일에 저장합니다.
    history_obj는 dict 형태 ({'meta':..., 'events':..., 'current':...})를 기대.
    레거시 리스트가 넘어오면 호환 처리합니다.
    
    Args:
        history_dir (str): 히스토리 파일을 저장할 디렉토리
        domain (str): 도메인명
        history_obj (dict or list): 저장할 히스토리 객체
    """
    tmp_fn = None
    replaced = False

    def outcome(status):
        return status if detailed else status == 'saved'

    try:
        ensure_history_dir(history_dir)
        fn = history_file_path(history_dir, domain)
        to_write = history_document(history_obj)
        # Preparation is private; the owner fences the final replace against
        # concurrent target revocation without holding its lock during encoding.
        with tempfile.NamedTemporaryFile('w', encoding='utf-8', dir=history_dir,
                                         prefix='.history-', suffix='.tmp', delete=False) as f:
            tmp_fn = f.name
            # Match startup and retry encoding: never publish a file that
            # would be quarantined on restart for a non-finite number.
            json.dump(to_write, f, indent=2, ensure_ascii=False, allow_nan=False)
            f.flush()
            os.fsync(f.fileno())
        if commit is not None:
            replaced = bool(commit(tmp_fn, fn))
            if not replaced:
                return outcome('failed')
        else:
            os.replace(tmp_fn, fn)
            replaced = True
        _sync_directory(history_dir)
        return outcome('saved')
    except Exception:
        logger.warning('History persistence %s', 'uncertain' if replaced else 'failed')
        return outcome('uncertain' if replaced else 'failed')
    finally:
        if tmp_fn is not None:
            try:
                os.unlink(tmp_fn)
            except OSError:
                pass
