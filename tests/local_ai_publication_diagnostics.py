"""Test-only bounded observations at the real final publication boundary.

No clocks, arguments, payloads, SQL, identifiers, exception prose or tracebacks
are retained. Observation never retries a native operation or replaces its error.
"""
from contextlib import ExitStack
import json
import threading

from local_ai.contracts import AIError, ERROR_STATUS

_CAP = 65535
_STATUSES = frozenset(('queued', 'running', 'cancel_pending', 'completed', 'failed', 'cancelled'))
_AUDITS = frozenset(('pending', 'success', 'failed'))
_COUNTS = ('final_check_enter', 'final_check_return', 'final_check_error',
           'generate_enter', 'generate_return', 'generate_error',
           'finish_completed', 'finish_failed', 'finish_cancelled', 'finish_OTHER',
           'finish_return', 'finish_error')


def _finite(value, allowed):
    return value if type(value) is str and value in allowed else 'OTHER'


def _code(value):
    return 'NONE' if value is None else _finite(value, ERROR_STATUS)


class PublicationDiagnostics:
    """Instance-only hooks with a reserved outcome slot and saturating counts.

    Install before admission; restore after the native worker has retired. All
    observer entry/record/report/restore faults are secondary to the test body.
    """

    def __init__(self, owner):
        self._owner = owner
        self._stack = ExitStack()
        self._lock = threading.Lock()
        self._counts = dict.fromkeys(_COUNTS, 0)
        self._errors = dict.fromkeys((*ERROR_STATUS, 'OTHER'), 0)
        self._outcome = {'capture': 'NOT_SEEN'}
        self._cleanup = 'NOT_FINALIZED'
        self.capture_failed = self.contended = self.saturated = False

    def _safe(self, operation, *args):
        try:
            return operation(*args)
        except BaseException:
            self.capture_failed = True

    def _record(self, key, error=None):
        if not self._lock.acquire(False):
            self.contended = True
            return
        try:
            self.saturated |= self._counts[key] == _CAP
            self._counts[key] = min(_CAP, self._counts[key] + 1)
            if error is not None:
                code = _finite(error.code, ERROR_STATUS) if type(error) is AIError else 'OTHER'
                self.saturated |= self._errors[code] == _CAP
                self._errors[code] = min(_CAP, self._errors[code] + 1)
        finally:
            self._lock.release()

    def _capture_outcome(self, job):
        # Never wait for a product lock just to diagnose the outcome.
        if not self._owner._lock.acquire(False):
            outcome = {'capture': 'BUSY'}
        else:
            try:
                outcome = {
                    'capture': 'OK', 'status': _finite(job.status, _STATUSES),
                    'audit': _finite(job.audit_status, _AUDITS), 'error': _code(job.error),
                    'retired_error': _code(job.retired_error), 'finishing': job.finishing is True,
                    'active': self._owner._active is job, 'task_present': job.task is not None,
                    'provider_present': job.provider is not None, 'result_present': job.result is not None,
                }
            finally:
                self._owner._lock.release()
        if not self._lock.acquire(False):
            self.contended = True
            return
        try:
            self._outcome = outcome
        finally:
            self._lock.release()

    def _observe(self, name, original):
        def observed(job, *args, **kwargs):
            if name == '_check':
                if not job.finishing:
                    return original(job, *args, **kwargs)
                enter, end = 'final_check_enter', 'final_check'
            elif name == '_generate':
                enter, end = 'generate_enter', 'generate'
            else:
                status = args[0] if args else kwargs.get('status')
                enter = 'finish_' + _finite(status, ('completed', 'failed', 'cancelled'))
                end = 'finish'
            self._safe(self._record, enter)
            try:
                result = original(job, *args, **kwargs)
            except BaseException as error:
                self._safe(self._record, end + '_error', error)
                raise
            else:
                self._safe(self._record, end + '_return')
                return result
            finally:
                if name == '_finish':
                    self._safe(self._capture_outcome, job)
        return observed

    def __enter__(self):
        bindings = vars(self._owner)
        try:
            for name in ('_check', '_generate', '_finish'):
                original = getattr(self._owner, name)
                observed = self._observe(name, original)
                if name in bindings:
                    self._stack.callback(bindings.__setitem__, name, bindings[name])
                else:
                    self._stack.callback(bindings.pop, name, None)
                setattr(self._owner, name, observed)
        except BaseException:
            self.capture_failed = True
            self._safe(self._stack.close)
        return self

    def __exit__(self, *exc):
        self._safe(self._stack.close)
        return False

    def finalize(self, cleanup_complete):
        """Restore only after fixture shutdown and actual worker retirement."""
        if self._cleanup == 'ERROR':
            return  # A failed restoration cannot become success on a later call.
        self._cleanup = 'INCOMPLETE'
        try:
            if cleanup_complete is not True:
                return
            workers = (self._owner._worker, self._owner._maintenance_worker)
            if any(worker is not None and worker.is_alive() for worker in workers):
                return
            # Successful fixture cleanup closes admission. Merely observing its
            # flag is insufficient: check both actual workers before unhooking.
            # No native close, join, retry or additional shutdown budget here.
            self._stack.close()
        except BaseException:
            self.capture_failed = True
            self._cleanup = 'ERROR'
        else:
            self._cleanup = 'RESTORED'

    def snapshot(self):
        if not self._lock.acquire(False):
            self.contended = True
            return {'capture_failed': self.capture_failed, 'contended': True,
                    'saturated': self.saturated, 'counts': {}, 'errors': {},
                    'outcome': {'capture': 'BUSY'}, 'cleanup': self._cleanup}
        try:
            return {'capture_failed': self.capture_failed, 'contended': self.contended,
                    'saturated': self.saturated, 'counts': dict(self._counts),
                    'errors': dict(self._errors), 'outcome': dict(self._outcome),
                    'cleanup': self._cleanup}
        finally:
            self._lock.release()

    def report(self, request, phase):
        def emit():
            request.node.add_report_section(phase, 'publication', json.dumps(self.snapshot(), sort_keys=True))
        self._safe(emit)
