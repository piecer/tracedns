"""Test-only instance hooks; retain metadata before public AI error translation."""
from contextlib import ExitStack
from functools import wraps

from local_ai_error_diagnostics import error_record

_OPERATIONS = ('authorize_session', 'authenticate', 'llm_provider_state',
               'begin_llm_provider', 'settle_llm_provider', 'reject_llm_provider',
               'audit_llm_lifecycle', 'ensure_llm_interlock')


class StoreDiagnostics:
    """Observe one store, restoring its exact owned/inherited bindings on exit.

    Records contain only fixed operation names and error_record metadata. No
    success-path SQL, clocks, retries, arguments, return values or error prose.
    Install before starting workers and exit after those workers have stopped.
    """
    def __init__(self, store):
        # Runtime import permits settings_evidence to import this class without
        # a module-initialization cycle through its shared bounded recorder.
        from local_ai_privacy_diagnostics import _Records

        self._store = store
        self._records = _Records()
        self._stack = ExitStack()
        self._entered = False

    def _observe(self, operation, original):
        @wraps(original)
        def observed(*args, **kwargs):
            try:
                return original(*args, **kwargs)
            except BaseException as error:
                try:
                    self._records._append({'operation': operation, **error_record(error)})
                except BaseException:
                    self._records._capture_failed = True
                raise
        return observed

    def __enter__(self):
        if self._entered:
            raise RuntimeError('StoreDiagnostics is already entered')
        bindings = vars(self._store)
        try:
            for name in _OPERATIONS:
                original = getattr(self._store, name)
                observed = self._observe(name, original)
                if name in bindings:
                    self._stack.callback(bindings.__setitem__, name, bindings[name])
                else:
                    self._stack.callback(bindings.pop, name, None)
                setattr(self._store, name, observed)
            self._entered = True
            return self
        except BaseException:
            self._stack.close()
            raise

    def __exit__(self, *exc):
        try:
            return self._stack.__exit__(*exc)
        finally:
            self._entered = False

    def snapshot(self):
        return self._records.snapshot()
