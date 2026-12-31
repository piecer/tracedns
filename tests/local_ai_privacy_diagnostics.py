"""Fixture-scoped, closed metadata only. Never retain frames or source values.

Native Reject construction is observed before sanitizers erase its stack. No
line tracer, clock on success, substituted exception class or product policy.
"""
import copy
import hashlib
import inspect
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack
from functools import wraps

from local_ai import privacy
from local_ai.contracts import ERROR_STATUS
from security import derived_redaction as native

_CODES = frozenset(('invalid', 'deadline', 'capacity', 'lock_busy', 'mutation', 'stopped'))
_HTTP_CODES = frozenset(ERROR_STATUS) | frozenset(('config_revision_conflict', 'config_save_failed',
                                               'config_storage_unavailable', 'config_revision_exhausted'))
_LIMIT = 16
_MAX_COUNT = 1000000000
_NATIVE_CODES = {}
# Encoding and Projector inherit their refusing slice from _Operation.
for _cls in (native.RedactionBudget, native.Builder, native._Operation, native.Encoding, native.Projector):
    for _name, _method in vars(_cls).items():
        if inspect.isfunction(_method):
            _NATIVE_CODES[inspect.unwrap(_method).__code__] = _cls.__name__ + '.' + _name


def _number(value, low, high):
    numeric = type(value) is int or type(value) is float
    return value if numeric and low <= value <= high and math.isfinite(value) else None


class _Records:
    """Count admitted writes (saturating); contention explicitly makes it partial."""
    def __init__(self):
        self._lock = threading.Lock()
        self._records = []
        self._count = 0
        self._capture_failed = False
        self._contended = False

    def _append(self, record):
        # Never wait behind another diagnostic writer while holding native locks.
        if not self._lock.acquire(False):
            self._contended = True
            return
        try:
            self._count = min(_MAX_COUNT, self._count + 1)
            if len(self._records) < _LIMIT:
                self._records.append(record)
        finally:
            self._lock.release()

    def snapshot(self):
        with self._lock:
            return {'records': copy.deepcopy(self._records), 'count': self._count,
                    'truncated': self._count > len(self._records) or self._contended,
                    'capture_failed': self._capture_failed, 'contended': self._contended}

    def _update(self, row, **fields):
        if not self._lock.acquire(False):
            self._contended = True
            return
        try:
            row.update(fields)
        finally:
            self._lock.release()


class PrivacyDiagnostics(_Records):
    def __init__(self):
        super().__init__()
        self._stack = ExitStack()
        self._local = threading.local()

    def _native(self, event, args, frame, line=None):
        site = frame if frame.f_code in self._codes else None
        check = builder = None
        for _ in range(32):
            if frame is None:
                break
            if frame.f_code is self._check_code or (check is None and frame.f_code is self._check_wrapper_code):
                check = frame
            if frame.f_code is self._slice_code or (builder is None and frame.f_code is self._slice_wrapper_code):
                builder = frame
            frame = frame.f_back
        if check is None:
            return  # Ignore unrelated redaction users in the same process.
        now = time.monotonic()
        deadline = _number(check.f_locals.get('deadline'), 0, 1e12)
        remaining = _number(deadline - now, -86400, 86400) if deadline is not None else None
        phase = 'check'
        acquired = condition = slice_remaining = None
        if builder is not None:
            values = builder.f_locals
            owner = values.get('self') if builder.f_code is self._slice_code else values.get('owner')
            phase = 'final_fence' if check.f_locals.get('fence') is owner else 'capture'
            acquired = values.get('acquired')
            condition = values.get('condition')
            acquired = acquired if type(acquired) is bool else None
            condition = condition if type(condition) is bool else None
            if type(owner) is native.Builder and acquired is True and condition is True:
                end = _number(vars(owner).get('slice_end'), 0, 1e12)
                slice_remaining = _number(end - now, -86400, 86400) if end is not None else None
        code = args[0] if type(args) is tuple and args and type(args[0]) is str and args[0] in _CODES else None
        record = {'event': event, 'code': code, 'phase': phase,
                      'function': self._codes.get(site.f_code) if site is not None else None,
                      'line': (line if type(line) is int and 0 < line <= 100000 else site.f_lineno) if site is not None else None,
                      'remaining_s': remaining, 'slice_remaining_s': slice_remaining,
                      'config_acquired': acquired, 'model_acquired': condition,
                      'capture_failed': False, 'capture_missing': site is None,
                      'native_kind': event}
        pending = getattr(self._local, 'pending', None)
        if pending is not None:
            pending['record'] = record
        else:
            self._append(record)

    def __enter__(self):
        try:
            return self._install()
        except BaseException:
            try:
                self._stack.close()
            except BaseException:
                self._capture_failed = True
            raise

    def _install(self):
        root = Path(__file__).resolve().parents[1]
        for module in (privacy, native):
            assert Path(module.__file__).resolve() == root / (module.__name__.replace('.', '/') + '.py')
        self._check_code = privacy._check.__code__
        original_check = privacy._check

        @wraps(original_check)
        def check_observed(payload, config, config_lock, read_model, deadline, max_bytes, **options):
            try:
                return original_check(payload, config, config_lock, read_model, deadline, max_bytes, **options)
            except BaseException:
                try:
                    self._native('check_failed', (), sys._getframe())
                except BaseException:
                    self._capture_failed = True
                raise

        self._check_wrapper_code = getattr(check_observed, '__code__')
        self._stack.callback(setattr, privacy, '_check', original_check)
        privacy._check = check_observed
        self._slice_code = inspect.unwrap(native.Builder.slice).__code__
        self._codes = _NATIVE_CODES
        original = native.Reject.__init__
        def observe(error, *args):
            original(error, *args)
            try:
                self._native('reject', args, sys._getframe(1))
            except BaseException:
                self._capture_failed = True
        self._stack.callback(setattr, native.Reject, '__init__', original)
        native.Reject.__init__ = observe
        original_slice = native.Builder.slice
        method = original_slice.__wrapped__

        @wraps(method)
        def body(owner):
            try:
                return method(owner)
            except BaseException as error:
                try:
                    # Reject construction already retained the pre-unwind site.
                    if type(error) is not native.Reject:
                        tb = error.__traceback__
                        site = None
                        line = None
                        for _ in range(32):
                            if tb is None:
                                break
                            if tb.tb_frame.f_code in self._codes:
                                site = tb.tb_frame
                                line = tb.tb_lineno
                            tb = tb.tb_next
                        kind = ('slice_full' if type(error) is native._SliceFull else
                                'UnicodeError' if isinstance(error, UnicodeError) else 'other')
                        self._native(kind, (), site or sys._getframe(), line)
                except BaseException:
                    self._capture_failed = True
                raise

        serialized = native._serialized(body)

        @wraps(original_slice)
        def slice_observed(owner):
            try:
                previous = getattr(self._local, 'pending', None)
                pending = self._local.pending = {}
            except BaseException:
                self._capture_failed = True
                return original_slice(owner)
            try:
                result = serialized(owner)
                try:
                    if type(result) is str and result in _CODES:
                        if 'record' not in pending:
                            self._native('terminal', (), sys._getframe())
                        record = pending.get('record')
                        if record is not None:
                            record['terminal_status'] = result
                            self._append(record)
                except BaseException:
                    self._capture_failed = True
                return result
            finally:
                try:
                    self._local.pending = previous
                except BaseException:
                    self._capture_failed = True

        self._slice_wrapper_code = slice_observed.__code__
        self._stack.callback(setattr, native.Builder, 'slice', original_slice)
        native.Builder.slice = slice_observed
        return self

    def __exit__(self, *exc):
        return self._stack.__exit__(*exc)


def _revision(config):
    value = config.get('config_revision') if type(config) is dict else None
    return value if type(value) is int and 0 <= value <= 9007199254740991 else None


class _JobRecords:
    """Separate first-N pools: queued polls cannot consume terminal/failure slots."""
    def __init__(self):
        self.pools = {name: _Records() for name in ('routine', 'terminal', 'failure')}

    def failed(self):
        for pool in self.pools.values():
            pool._capture_failed = True

    def record(self, kind, status, wire=None):
        payload = None
        if type(wire) is bytes and len(wire) <= 32768:
            try:
                payload = json.loads(wire)
            except (ValueError, UnicodeError, RecursionError):
                self.failed()
        row = {'requestKind': kind,
               'httpStatus': status if type(status) is int and 100 <= status <= 599 else None,
               'status': None, 'audit_status': None, 'errorCode': None,
               'resultPresent': None, 'capture_missing': True}
        if type(payload) is dict:
            state, audit = payload.get('status'), payload.get('audit_status')
            row['status'] = state if type(state) is str and state in (
                'queued', 'running', 'cancel_pending', 'completed', 'failed', 'cancelled') else None
            row['audit_status'] = audit if type(audit) is str and audit in ('pending', 'success', 'failed') else None
            code = payload.get('error') if 'status' in payload else payload.get('code')
            row['errorCode'] = code if type(code) is str and code in ERROR_STATUS else None
            result = payload.get('result')
            if 'result' in payload and (result is None or type(result) is dict):
                row['resultPresent'] = result is not None
            if 'status' in payload:
                row['capture_missing'] = not (
                    row['status'] is not None and row['audit_status'] is not None and
                    'error' in payload and (code is None or row['errorCode'] is not None) and
                    row['resultPresent'] is not None)
            else:
                row['capture_missing'] = row['errorCode'] is None
        failure = (row['capture_missing'] or row['httpStatus'] is None or
                   row['httpStatus'] >= 400 or row['status'] == 'failed' or
                   row['audit_status'] == 'failed' or row['errorCode'] is not None)
        pool = 'failure' if failure else 'terminal' if row['status'] in ('completed', 'cancelled') else 'routine'
        self.pools[pool]._append(row)

    def snapshot(self):
        return {name: pool.snapshot() for name, pool in self.pools.items()}


def _job_request(handler):
    from http_api.local_ai import JOB_PATH
    path, method = getattr(handler, 'path', None), getattr(handler, 'command', None)
    if type(path) is not str or type(method) is not str or len(path) > 64:
        return None
    if path.startswith('/api/v1/'):
        path = path[7:]
    if path == '/ai/jobs' and method == 'POST':
        return 'create'
    match = JOB_PATH.fullmatch(path)
    if match is not None:
        if method == 'GET' and not match[2]:
            return 'poll'
        if method == 'POST' and match[2]:
            return 'cancel'
    return None


def settings_source_manifest():
    """Bind settings fixtures/peers/scripts as well as the application sources.

    Fixed root names avoid sweeping caller configuration or untracked files.
    This manifest is independent of the different local-AI browser fixture.
    """
    root = Path(__file__).resolve().parents[1]
    names = (
        'dns_frontend.html', 'dns_frontend.js', 'dns_frontend.css', 'auth_frontend.js',
        'ui_target_identity.js',
        'ui_query_results.js',
        'static/relationship_map.js',
        'static/relationship_graph.js',
        'local_ai_frontend.js', 'local_ai_frontend.css', 'ai_settings.js',
        'delivery_health.js', 'delivery_diagnostics.js', 'delivery_resend.js',
        'view_feedback.js', 'teams_test.js', 'security_ui.js', 'login.html',
        'account.html', 'settings.html', 'static/history_view.js', 'static/domain_verify_view.js', 'cytoscape.min.js',
        'http_server.py', 'http_api_handlers.py', 'config_manager.py', 'history_manager.py',
        'models.py', 'alerts.py', 'lookup_context.py', 'regex_safety.py', 'detect_types.py',
        'decoder_registry.py', 'decoder_validation.py', 'a_decoder.py', 'txt_decoder.py',
        'dns_query.py', 'dht_query.py', 'ens_query.py', 'ens_decoder.py',
        'ens_ipv6_decoder.py', 'ens_static_mapping.py', 'sns_query.py', 'rpc_query.py',
        'mispupdate_code.py', 'vt_lookup.py', 'package.json', 'package-lock.json',
        'pyproject.toml', 'requirements.txt', 'requirements-ci.txt',
        'tests/test_ai_settings_api.py', 'tests/test_ai_settings_application_browser.py',
        'tests/test_ai_settings_catalog_readiness.py', 'tests/ai_settings_catalog_readiness_browser.cjs',
        'tests/ai_settings_decoder_draft.cjs',
        'tests/ai_settings_application_browser.js', 'tests/ai_settings_body_retirement_preload.js',
        'tests/test_http_auth_integration.py', 'tests/test_local_ai_application.py',
        'tests/test_local_ai_provider.py', 'tests/test_local_ai_openai_provider.py',
        'tests/test_stage3_core_runtime.py', 'tests/local_ai_privacy_diagnostics.py',
        'tests/local_ai_store_diagnostics.py', 'tests/local_ai_error_diagnostics.py',
        'tests/local_ai_request_diagnostics.py', 'tests/test_local_ai_request_diagnostics.py',
        'tests/test_ai_settings_round2_lifecycle.py', 'tests/test_ai_settings_failure_recovery.py',
        'tests/test_local_ai_live_settings.py', 'tests/test_local_ai_service.py',
        'tests/ai_settings_readiness.py', 'tests/test_ai_settings_readiness.py',
        'tests/test_privacy_slice_resume.py', 'scripts/ci/reliability.py', 'tests/ai_settings_stability.py',
        'tests/test_ai_settings_load_readiness.py', 'tests/test_ai_settings_readiness_requests.py',
        'tests/ai_settings_auth_recovery_browser.js', 'tests/test_ai_settings_auth_recovery.py',
        'tests/test_ai_settings_auth_recovery_readiness.py', 'tests/ai_settings_ui_fixture.py',
        'tests/test_ai_settings_body_retirement.py',
        'tests/ai_settings_load_refusal.py', 'tests/test_ai_settings_load_refusal.py',
        'tests/ai_settings_load_refusal_browser.js', 'tests/test_ai_settings_load_refusal_browser.py',
        'tests/ai_settings_privacy_refusal_browser.js',
        'tests/local_ai_publication_diagnostics.py', 'tests/test_local_ai_publication_diagnostics.py',
        'tests/test_ai_settings_failure_boundaries.py', 'tests/local_ai_app_fixture.py',
        'tests/test_ai_settings_ci_source_binding.py',
        'tests/test_local_ai_browser_readiness.py', 'tests/local_ai_initial_admission_refusal.py',
        'tests/test_local_ai_initial_admission_refusal.py',
        'tests/test_local_ai_initial_admission_refusal_browser.py',
    )
    paths = {root / name for name in names}
    for directory in ('local_ai', 'http_api', 'security', 'monitor', 'tracedns'):
        paths.update((root / directory).glob('*.py'))
    manifest = {}
    for path in sorted(paths):
        data = path.read_bytes()
        manifest[str(path.relative_to(root))] = {
            'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data),
            'mode': oct(path.stat().st_mode & 0o777)}
    return manifest


def _store_snapshot(app):
    try:
        observer = getattr(app, 'store_diagnostics', None)
        if observer is not None:
            return observer.snapshot()
    except BaseException:
        pass
    missing = _Records().snapshot()
    missing['capture_failed'] = True
    return missing


def settings_evidence(test):
    """Preserve the original callable/signature/assertions, even on observer faults.

    Only metadata is persisted: never stdout/stderr, bodies, headers or env.
    Each direct invocation owns an exclusive directory, including retirement
    tests that invoke the same scenario repeatedly.
    """
    @wraps(test)
    def observed(app, tmp_path, scenario):
        stack = None
        output = None
        sources = None
        capture_failed = False
        outcome = 'raised'
        try:
            try:
                from http_api import ai_settings, local_ai
                stack = ExitStack()
                privacy_records = PrivacyDiagnostics()
                encodes, http = _Records(), _Records()
                jobs = _JobRecords()
                local = threading.local()
                root = Path(os.environ.get('UI_APP_EVIDENCE', str(tmp_path / 'evidence')))
                root.mkdir(parents=True, exist_ok=True)
                output = Path(tempfile.mkdtemp(prefix='settings-' + tmp_path.name + '-', dir=root))
                sources = settings_source_manifest()
                with (output / 'sources.json').open('x') as target:
                    json.dump(sources, target, indent=2, allow_nan=False)
                # Parse only the actual adapter's native bounded job wire. The
                # settings receipt retains its separate existing 16KiB cap.
                checkout = Path(__file__).resolve().parents[1]
                assert Path(local_ai.__file__).resolve() == checkout / 'http_api/local_ai.py'
                assert local_ai.MAX_RESPONSE_BYTES == 32768
                stack.enter_context(privacy_records)
                encode = ai_settings.encode_receipt

                @wraps(encode)
                def encode_observed(ctx, payload, *, post):
                    row = None
                    try:
                        row = {'phase': 'commit' if ctx is app.core.service else 'response' if post else 'load',
                               'revision': _revision(app.config), 'outcome': 'entered'}
                        encodes._append(row)
                    except BaseException:
                        encodes._capture_failed = True
                    result = 'raised'
                    try:
                        wire = encode(ctx, payload, post=post)
                        result = 'returned'
                        return wire
                    finally:
                        try:
                            if row is not None:
                                encodes._update(row, outcome=result)
                        except BaseException:
                            encodes._capture_failed = True

                stack.callback(setattr, ai_settings, 'encode_receipt', encode)
                ai_settings.encode_receipt = encode_observed

                def http_row(handler, status):
                    return {'status': status if type(status) is int and 100 <= status <= 599 else None,
                            'shape': 'unavailable', 'code': None, 'outcome': 'headers',
                            'revision': _revision(app.config), 'capture_missing': True,
                            'committed': getattr(handler, '_ai_settings_committed', False) is True}

                if hasattr(app, 'handler'):
                    send_response = app.handler.send_response
                    owned_response = 'send_response' in vars(app.handler)

                    @wraps(send_response)
                    def response_observed(handler, code, message=None):
                        value = send_response(handler, code, message)
                        try:
                            kind = _job_request(handler)
                            if kind is not None and not getattr(local, 'job_writing', False):
                                jobs.record(kind, code)
                            if handler.path in ('/ai/settings', '/api/v1/ai/settings'):
                                row = http_row(handler, code)
                                http._append(row)
                                local.row = row
                        except BaseException:
                            http._capture_failed = True
                            jobs.failed()
                        return value

                    if owned_response:
                        stack.callback(setattr, app.handler, 'send_response', send_response)
                    else:
                        stack.callback(delattr, app.handler, 'send_response')
                    app.handler.send_response = response_observed

                def write_observed(write, handler, wire, status):
                    kind = None
                    try:
                        local.row = None
                        kind = _job_request(handler)
                        local.job_writing = kind is not None
                    except BaseException:
                        http._capture_failed = True
                        jobs.failed()
                    result = 'raised'
                    try:
                        value = write(handler, wire, status)
                        result = 'returned'
                        return value
                    finally:
                        try:
                            local.job_writing = False
                            if kind is not None:
                                jobs.record(kind, status, wire)
                        except BaseException:
                            jobs.failed()
                        try:
                            if handler.path in ('/ai/settings', '/api/v1/ai/settings'):
                                payload = None
                                try:
                                    if type(wire) is bytes and len(wire) <= 16384:
                                        payload = json.loads(wire)
                                except BaseException:
                                    http._capture_failed = True
                                shape, code = 'unavailable', None
                                if type(payload) is dict:
                                    shape = ('receipt' if type(payload.get('settings')) is dict and
                                             type(payload.get('revision')) is int else
                                             'error' if 'error' in payload else 'other_object')
                                    candidate = payload.get('code')
                                    code = candidate if type(candidate) is str and candidate in _HTTP_CODES else None
                                row = getattr(local, 'row', None)
                                if row is None:
                                    row = http_row(handler, status)
                                    http._append(row)
                                http._update(row, shape=shape, code=code, outcome=result,
                                             capture_missing=payload is None or (shape == 'error' and code is None))
                        except BaseException:
                            http._capture_failed = True

                def observe_write(write):
                    @wraps(write)
                    def bound(handler, wire, status):
                        return write_observed(write, handler, wire, status)
                    return bound

                for module in (local_ai, ai_settings):
                    original = module._write
                    bound = observe_write(original)
                    stack.callback(setattr, module, '_write', original)
                    module._write = bound
                finalizers = getattr(app, 'evidence_finalizers', None)
                if type(finalizers) is list and len(finalizers) < _LIMIT:
                    def finalize_store():
                        document = {'stage': 'after_workers',
                                    'cleanup_complete': app.cleanup_complete is True,
                                    'store_capture_failed': app.store_capture_failed is True,
                                    'store_diagnostics': _store_snapshot(app),
                                    'sources_unchanged': sources == settings_source_manifest()}
                        with (output / 'store-final.json').open('x') as target:
                            json.dump(document, target, indent=2, allow_nan=False)
                    finalizers.append(finalize_store)
                elif type(finalizers) is list:
                    capture_failed = True
            except BaseException:
                capture_failed = True
                try:
                    if stack is not None:
                        stack.close()
                except BaseException:
                    pass  # Still execute the test; the owning finally also closes.
            try:
                value = test(app, tmp_path, scenario)
                outcome = 'returned'
                return value
            except subprocess.TimeoutExpired:
                outcome = 'timeout'
                raise
            except AssertionError:
                outcome = 'assertion_failed'
                raise
        finally:
            try:
                if stack is not None:
                    stack.close()
                if output is not None:
                    document = {'outcome': outcome, 'revision': _revision(app.config),
                                'capture_failed': capture_failed,
                                'sources_unchanged': sources is not None and sources == settings_source_manifest(),
                                'store_capture_failed': getattr(app, 'store_capture_failed', True) is True,
                                'store_diagnostics': _store_snapshot(app),
                                'privacy_diagnostics': privacy_records.snapshot(),
                                'job_http': jobs.snapshot(),
                                'settings_encode': encodes.snapshot(), 'settings_http': http.snapshot()}
                    with (output / 'server.json').open('x') as target:
                        json.dump(document, target, indent=2, allow_nan=False)
            except BaseException:
                pass  # Evidence failure must never mask an existing failure/return.
    return observed
