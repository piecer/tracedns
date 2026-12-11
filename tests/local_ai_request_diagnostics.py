"""Passive test-body request errors, not HTTP-tail or worker retirement proof.

Only this invocation's logging handler is installed. Existing store observation
is borrowed for a snapshot, never entered, restored, or extended. No success
path tracing, clocks, SQL, privacy hooks, retries, or native resource ownership.
"""
from functools import wraps
import inspect
import json
import logging
import os
from pathlib import Path
import re
import sys
import tempfile

from local_ai_error_diagnostics import _SQLITE_NAMES, error_record
from local_ai_privacy_diagnostics import settings_source_manifest
from local_ai_store_diagnostics import _OPERATIONS
from security.http import LOGGER

_LIMIT = 16
_MAX_COUNT = 1000000000
_MAX_REPORT_BYTES = 131072
_TEMPLATE = 'Request failed; request_id=%s'
_REQUEST_ID = re.compile('[0-9a-f]{32}')
_NAME = re.compile('[A-Za-z_][A-Za-z0-9_.<>-]*')
_FILE = re.compile('[A-Za-z0-9_][A-Za-z0-9_.-]*\\.py')
_BOUNDARIES = frozenset(('task', 'lease', 'finish', 'drain'))
_POOL_KEYS = frozenset(('records', 'count', 'truncated', 'capture_failed', 'contended'))
_ERROR_KEYS = frozenset(('type', 'sqlite_errorcode', 'sqlite_errorname',
                         'sqlite_errorcode_valid', 'sqlite_errorname_valid',
                         'capture_failed', 'frames_truncated', 'frames'))
_REPORT_LOGGER = logging.getLogger(__name__)


def _incomplete():
    try:
        _REPORT_LOGGER.warning('request_failure_evidence_incomplete')
    except BaseException:
        pass  # Even the fallback logger cannot replace the original outcome.


def _name(value, pattern):
    # Reject the entire identifier, not a prefix that could disclose private
    # data. ASCII and a closed grammar also bound JSON escaping expansion.
    if type(value) is str and 0 < len(value) <= 96 and value.isascii() and pattern.fullmatch(value):
        return value
    return None


def _empty_pool(*, failed=False, contended=False, count=0):
    return {'records': [], 'count': count, 'truncated': contended or count > 0,
            'capture_failed': failed, 'contended': contended}


def _project_error(raw, *, store=False):
    """Copy only bounded scalar/frame metadata, preserving normal key order."""
    allowed = _ERROR_KEYS | {'operation'} if store else _ERROR_KEYS
    failed = False
    if type(raw) is not dict or len(raw) > len(allowed):
        raw, failed = {}, True
    elif not raw.keys() <= allowed:
        failed = True
    for key in ('capture_failed', 'frames_truncated', 'sqlite_errorcode_valid', 'sqlite_errorname_valid'):
        if type(raw.get(key)) is not bool:
            failed = True
    failed = failed or raw.get('capture_failed') is True
    kind = _name(raw.get('type'), _NAME)
    failed = failed or kind is None
    result = {}
    if store:
        operation = raw.get('operation')
        if type(operation) is not str or operation not in _OPERATIONS:
            operation, failed = None, True
        result['operation'] = operation
    result['type'] = kind

    code, name = raw.get('sqlite_errorcode'), raw.get('sqlite_errorname')
    code_valid = (raw.get('sqlite_errorcode_valid') is True and
                  type(code) is int and 0 <= code <= 65535)
    name_valid = (code_valid and type(name) is str and raw.get('sqlite_errorname_valid') is True and
                  _name(name, _NAME) is not None and _SQLITE_NAMES.get(name) == code)
    if code_valid:
        result['sqlite_errorcode'] = code
    if name_valid:
        result['sqlite_errorname'] = name
    if (raw.get('sqlite_errorcode_valid') is True) != code_valid or ('sqlite_errorcode' in raw) != code_valid:
        failed = True
    if (raw.get('sqlite_errorname_valid') is True) != name_valid or ('sqlite_errorname' in raw) != name_valid:
        failed = True

    frames = raw.get('frames')
    if type(frames) is not list:
        frames, failed = [], True
    projected = []
    for frame in frames[:_LIMIT]:
        if type(frame) is not dict or len(frame) != 3 or frame.keys() != {'file', 'function', 'line'}:
            frame, failed = {}, True
        file = _name(frame.get('file'), _FILE)
        function = _name(frame.get('function'), _NAME)
        line = frame.get('line')
        if type(line) is not int or not 0 < line <= 1000000:
            line = None
        if file is None or function is None or line is None:
            failed = True
        projected.append({'file': file, 'function': function, 'line': line})
    result.update(sqlite_errorcode_valid=code_valid, sqlite_errorname_valid=name_valid,
                  capture_failed=failed,
                  frames_truncated=raw.get('frames_truncated') is True or len(frames) > _LIMIT,
                  frames=projected)
    return result


def _store_snapshot(app):
    """Bound a copy of the existing snapshot; never mutate its owner or rows."""
    try:
        raw = app.store_diagnostics.snapshot()
        owner_failed = getattr(app, 'store_capture_failed', True) is not False
        if type(raw) is not dict or len(raw) != len(_POOL_KEYS) or raw.keys() != _POOL_KEYS:
            return _empty_pool(failed=True), True
        failed = any(type(raw.get(flag)) is not bool
                     for flag in ('truncated', 'capture_failed', 'contended'))
        failed = failed or raw['capture_failed'] is True
        count = raw['count']
        if type(count) is not int or not 0 <= count <= _MAX_COUNT:
            count, failed = 0, True
        rows = raw['records']
        if type(rows) is not list:
            rows, failed = [], True
        records = [_project_error(row, store=True) for row in rows[:_LIMIT]]
        failed = failed or any(row['capture_failed'] for row in records) or count < len(rows)
        contended = raw['contended'] is True
        snapshot = {'records': records, 'count': count,
                    'truncated': raw['truncated'] is True or contended or
                                 count > len(records) or len(rows) > _LIMIT,
                    'capture_failed': failed, 'contended': contended}
        return snapshot, owner_failed or failed
    except BaseException:
        return _empty_pool(failed=True), True


class _RequestErrors(logging.Handler):
    """Own only plain metadata. Never wait behind another diagnostic writer."""
    def __init__(self):
        super().__init__(level=logging.ERROR)
        self.accepting = True
        self.records = []
        self.count = 0
        self.capture_failed = False
        self.contended = False

    def handle(self, record):
        # Handler.handle normally acquires its RLock in blocking mode. Override
        # that boundary itself, not only the list append underneath it.
        try:
            if (not self.accepting or record.name != LOGGER.name or
                    type(record.msg) is not str or record.msg != _TEMPLATE or
                    type(record.args) is not tuple or len(record.args) != 1):
                return False
            request_id = record.args[0]
            if type(request_id) is not str or len(request_id) != 32 or not _REQUEST_ID.fullmatch(request_id):
                return False
            error = sys.exc_info()[1]  # Never trust a stale LogRecord.exc_info.
            if error is None:
                return False
            lock = self.lock
            if lock is None or not lock.acquire(False):
                self.contended = True
                return False
            try:
                if not self.accepting:
                    return False
                self.count = min(_MAX_COUNT, self.count + 1)
                if len(self.records) < _LIMIT:
                    row = _project_error(error_record(error))
                    row.update(request_id=request_id, request_id_valid=True)
                    if row['capture_failed']:
                        self.capture_failed = True
                    # Removal does not wait for an already-running logging
                    # callback, nor claim its request or native worker retired.
                    if self.accepting:
                        self.records.append(row)
            finally:
                lock.release()
            return True
        except BaseException:
            self.capture_failed = True
            return False

    def snapshot(self):
        lock = self.lock
        if lock is None or not lock.acquire(False):
            self.contended = True
            return _empty_pool(failed=self.capture_failed, contended=True, count=self.count)
        try:
            records = [{**row, 'frames': [dict(frame) for frame in row['frames']]}
                       for row in self.records]
            return {'records': records, 'count': self.count,
                    'truncated': self.count > len(records) or self.contended,
                    'capture_failed': self.capture_failed, 'contended': self.contended}
        finally:
            lock.release()


def _detach(handler):
    handler.accepting = False
    try:
        LOGGER.removeHandler(handler)  # Never restore a saved foreign-handler list.
    finally:
        handler.close()  # Python logging metadata only; owns no stream or worker.


def _write_sources(output, sources):
    wire = json.dumps(sources, allow_nan=False, ensure_ascii=True)
    with (output / 'sources.json').open('x', encoding='utf-8') as target:
        target.write(wire + '\n')


def _write_report(output, document):
    wire = json.dumps(document, allow_nan=False, ensure_ascii=True)
    if len(wire) + 1 > _MAX_REPORT_BYTES:
        # Combined request/store pools share one wire ceiling. Drop complete
        # frame collections if their combined valid metadata exceeds it; never
        # slice an identifier or publish an oversized/partial JSON document.
        document['capture_failed'] = True
        for name in ('request_errors', 'store_diagnostics'):
            pool = document[name]
            for row in pool['records']:
                if row['frames']:
                    row['frames'] = []
                    row['frames_truncated'] = True
                    pool['truncated'] = True
        wire = json.dumps(document, allow_nan=False, ensure_ascii=True)
    if len(wire) + 1 > _MAX_REPORT_BYTES:
        raise ValueError('request evidence exceeds fixed wire limit')
    with (output / 'request-errors.json').open('x', encoding='utf-8') as target:
        target.write(wire + '\n')


def request_failure_evidence(test):
    """Observe only the callable body while preserving its exact invocation."""
    signature = inspect.signature(test)

    @wraps(test)
    def observed(*args, **kwargs):
        app = output = sources = handler = None
        attached = capture_failed = False
        case: dict[str, str | bool | None] = {'boundary': None, 'after': None}
        outcome = 'raised'
        try:
            try:
                bound = signature.bind(*args, **kwargs).arguments
                app = bound['app']
                boundary, after = bound['boundary'], bound['after']
                if type(boundary) is str and len(boundary) <= 6 and boundary in _BOUNDARIES:
                    case['boundary'] = boundary
                else:
                    capture_failed = True
                if type(after) is bool:
                    case['after'] = after
                else:
                    capture_failed = True
                configured = os.environ.get('UI_APP_EVIDENCE')
                root = Path(configured) if configured is not None else Path(bound['tmp_path']) / 'evidence'
                root.mkdir(parents=True, exist_ok=True)
                output = Path(tempfile.mkdtemp(prefix='request-errors-', dir=root))
            except BaseException:
                capture_failed = True
            if output is not None:
                try:
                    candidate = settings_source_manifest()
                    _write_sources(output, candidate)
                    sources = candidate  # Bound only after successful source publication.
                except BaseException:
                    capture_failed = True
            try:
                handler = _RequestErrors()
                attached = True  # Own rollback BEFORE addHandler can have an effect.
                LOGGER.addHandler(handler)
            except BaseException:
                capture_failed = True
                if handler is not None:
                    handler.capture_failed = True
                if attached:
                    attached = False
                    try:
                        _detach(handler)
                    except BaseException:
                        capture_failed = True
            try:
                value = test(*args, **kwargs)
                outcome = 'returned'
                return value
            except AssertionError:
                outcome = 'assertion_failed'
                raise
        finally:
            if attached:
                attached = False
                try:
                    _detach(handler)
                except BaseException:
                    capture_failed = True
            try:
                try:
                    requests = handler.snapshot() if handler is not None else _empty_pool(failed=True)
                except BaseException:
                    requests = _empty_pool(failed=True)
                store, store_failed = _store_snapshot(app)
                try:
                    unchanged = sources is not None and sources == settings_source_manifest()
                except BaseException:
                    unchanged = False
                document = {'stage': 'test_body', 'request_coverage': 'body_window_only',
                            'request_tails_retired': False, 'case': case, 'outcome': outcome,
                            'capture_failed': capture_failed or requests['capture_failed'] or
                                              store_failed or not unchanged,
                            'sources_unchanged': unchanged, 'store_capture_failed': store_failed,
                            'request_errors': requests, 'store_diagnostics': store}
                if output is None:
                    _incomplete()
                else:
                    _write_report(output, document)
            except BaseException:
                _incomplete()
    return observed
