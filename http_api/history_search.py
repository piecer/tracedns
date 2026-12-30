"""Paged, read-only search of the history behind one current results list."""
from dataclasses import dataclass
import json
import re
import uuid

from monitor.runtime_state import get_state_version, state_lock
from .utils import send_json

MAX_TARGETS = 128
MAX_EVENTS = 2048
MAX_MATCHES = 50
MAX_RESPONSE = 1024 * 1024
MAX_SCAN_BYTES = 4 * MAX_RESPONSE


@dataclass(frozen=True)
class Scope:
    key: str
    version: int
    revision: int
    names: tuple[str, ...]


def _revision(ctx):
    return ctx.shared_config.get('_config_revision', ctx.shared_config.get('config_revision', 0))


def _browser_order(name):
    # Object.keys enumerates canonical array indices before other string keys.
    if re.fullmatch(r'0|[1-9][0-9]{0,9}', name) and int(name) < 4294967295:
        return int(name)
    return 4294967295


def with_scope(ctx, payload, version):
    """Keep a single ordered key vector per handler, never a history or per-user cache."""
    revision = _revision(ctx)
    with ctx.cache_lock:
        prior = ctx.results_cache.get('history_scope')
        if prior and (prior.version, prior.revision) == (version, revision):
            return dict(payload, history_scope=prior.key)
    names = tuple(sorted(payload['results_agg'], key=_browser_order))
    scope = Scope(uuid.uuid4().hex, version, revision, names)
    with ctx.cache_lock:
        prior = ctx.results_cache.get('history_scope')
        if prior and (prior.version, prior.revision) == (version, revision):
            scope = prior
        elif not prior or (version, revision) > (prior.version, prior.revision):
            ctx.results_cache['history_scope'] = scope
    return dict(payload, history_scope=scope.key)


def _live(ctx, scope):
    return get_state_version() == scope.version and _revision(ctx) == scope.revision


def _capture(ctx, scope, start, offset):
    # Same borrowed immutable event references as the normal history reader.
    # Do not encode, search, sanitize or send a response while holding this lock.
    chunks = []
    left = MAX_EVENTS
    with ctx.config_lock, state_lock():
        if not _live(ctx, scope):
            return None
        for index in range(start, min(len(scope.names), start + MAX_TARGETS)):
            name = scope.names[index]
            entry = ctx.history.get(name, {})
            events = entry.get('events', []) if isinstance(entry, dict) else None
            if not isinstance(events, list):
                events = [None]  # malformed target, not a successful empty search
            if offset and offset >= len(events):
                raise ValueError('Invalid cursor')
            batch = events[offset:offset + left]
            chunks.append((index, name, offset, batch, len(events)))
            left -= len(batch)
            if not left:
                break
            offset = 0
    return chunks


def _wire(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(',', ':')).encode('utf-8')


def _measure(value, left=MAX_RESPONSE - 1024):
    """Count compact UTF-8 JSON before copying a potentially oversized event."""
    if left < 1:
        raise ValueError('Event exceeds budget')
    if isinstance(value, (dict, list)):
        size = 2 + max(0, len(value) - 1)
        if isinstance(value, dict):
            for key, child in value.items():
                if not isinstance(key, str):
                    raise ValueError('Invalid event key')
                size += _measure(key, left - size) + 1
                size += _measure(child, left - size)
        else:
            for child in value:
                size += _measure(child, left - size)
    elif isinstance(value, str):
        if len(value) + 2 > left:
            raise ValueError('Oversize event text')
        size = len(json.encoder.encode_basestring(value).encode('utf-8'))
    else:
        size = len(json.dumps(value, allow_nan=False))
    if size > left:
        raise ValueError('Event exceeds budget')
    return size


def _matches(row, query):
    for source in (row.get('new'), row.get('old'), row):
        if isinstance(source, dict):
            values = source.get('values') or []
            if not isinstance(values, list):
                raise ValueError('Invalid history values')
            if any(query in str(item) for item in values):
                return True
    return False


def _bounded_batches(handler, chunks):
    # Build the configuration scrubber once per window, not once per event.
    batches = []
    left = MAX_SCAN_BYTES
    for _, name, _, batch, _ in chunks:
        rows = []
        batches.append(rows)
        for event in batch:
            try:
                if not isinstance(event, dict):
                    raise ValueError('Invalid event')
                size = _measure(event)
                if 'domain' in event:
                    # Charge both the original and projected size conservatively.
                    size += max(0, _measure(name) - _measure(event['domain']))
                else:
                    size += len('"domain":') + bool(event) + _measure(name)
                if size > MAX_RESPONSE - 1024:
                    raise ValueError('Oversize event')
                if size > left:
                    break
                left -= size
                rows.append({**event, 'domain': name})
            except (TypeError, ValueError, RecursionError):
                rows.append(None)
                left -= MAX_RESPONSE
                break
        if len(rows) < len(batch) or left <= 0:
            break
    return handler.sanitize_response(batches, 200) if hasattr(handler, 'sanitize_response') else batches


def _scan(handler, scope, chunks, query, start):
    matches = []
    scanned = failures = targets = 0
    response_left = MAX_RESPONSE - 1024  # bounded envelope and integer fields
    cursor, position = start, 0
    for (index, _, offset, _, length), rows in zip(chunks, _bounded_batches(handler, chunks)):
        targets += 1
        position = offset
        for row in rows:
            if len(matches) == MAX_MATCHES:
                break
            try:
                if row is None:
                    raise ValueError('Incomplete history')
                if _matches(row, query):
                    needed = _measure(row) + 1
                    if needed > MAX_RESPONSE - 1024:
                        raise ValueError('Oversize match')
                    if needed > response_left:
                        break
                    response_left -= needed
                    matches.append(row)
                position += 1
                scanned += 1
            except (TypeError, ValueError, RecursionError):
                failures += 1
                position = length
                break
        if position < length:
            break
        cursor, position = index + 1, 0
        if len(matches) == MAX_MATCHES:
            break
    return {'scope': scope.key, 'matches': matches, 'failed_targets': failures,
            'total_targets': len(scope.names), 'completed_targets': cursor,
            'scanned_targets': targets, 'scanned_events': scanned,
            'next_cursor': f'{cursor}.{position}' if cursor < len(scope.names) else None}


def handle_history_search(ctx, handler, qs):
    query = qs.get('q', [''])[0]
    raw = qs.get('cursor', ['0.0'])[0]
    if (not 1 <= len(query) <= 1024 or not qs.get('scope') or
            not re.fullmatch(r'[0-9]{1,10}\.[0-9]{1,10}', raw)):
        return send_json(handler, {'error': 'Expected scope, query and valid cursor'}, 400)
    with ctx.cache_lock:
        scope = ctx.results_cache.get('history_scope')
    changed = {'error': 'Results changed; repeat the search'}
    if scope is None or qs['scope'][0] != scope.key:
        return send_json(handler, changed, 409)
    start, offset = map(int, raw.split('.'))
    try:
        if start >= len(scope.names) and (start or offset):
            raise ValueError('Invalid cursor')
        chunks = _capture(ctx, scope, start, offset)
    except ValueError:
        return send_json(handler, {'error': 'Invalid cursor'}, 400)
    if chunks is None:
        return send_json(handler, changed, 409)
    page = _scan(handler, scope, chunks, query, start)
    # Matches were sanitized before matching. Envelope fields are only server
    # counters, a random generation ID and a positional continuation.
    body = _wire(page)
    if len(body) > MAX_RESPONSE:
        return send_json(handler, {'error': 'History page too large'}, 422)
    with ctx.config_lock, state_lock():
        valid = _live(ctx, scope)
    if not valid:
        return send_json(handler, changed, 409)
    handler.send_response(200)
    handler.send_header('Content-Type', 'application/json; charset=utf-8')
    handler.send_header('Content-Length', str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)
