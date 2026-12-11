"""Invocation-owned negative schedule for native initial decoder admission.

Only the selected engine's decoder prepare thread can consume the one-shot
pause. The original Builder, budget, clock, slice and exception remain native.
Snapshots retain closed metadata, never requests, keys, identifiers, exception
objects, frames, SQL, headers or environment values.

Construct after the actual handler. install() owns its MonkeyPatch; there is no
borrowed patch context. Keep the helper reachable through HTTP and background
producer retirement. close() neither closes nor joins product owners, and must
leave its hooks installed when retirement cannot yet be proved.
"""
import threading
import time
from typing import TypeAlias, cast

import pytest

from local_ai import privacy
from security import derived_redaction as native


_COUNT_CAP = 65535
_COUNTS = ('fired', 'native_own_key_calls', 'waits', 'lifecycle_calls',
           'begin_provider_calls', 'generate_calls', 'provider_generate_calls',
           'jobs', 'queued', 'users', 'preparing', 'retirements')
_BYTES = ('worker_bytes', 'metadata_bytes', 'hold_worker_bytes', 'hold_metadata_bytes')
_BOOLS = ('armed', 'same_owners', 'preparing_thread', 'deadline_unchanged',
          'slice_end_unchanged', 'whole_remaining_positive', 'slice_expired',
          'fence_deferred', 'builder_retired', 'budget_closed', 'budget_active',
          'active', 'interlock_absent', 'interlock_blocked')
_FAILURES = ('install_failed', 'restore_failed', 'observation_failed', 'peer_probe_failed')
_Scalar: TypeAlias = bool | int | str | None
_SnapshotValue: TypeAlias = _Scalar | list[str]


class InitialAdmissionPrivacyRefusal:
    def __init__(self, config, config_lock, model, service, store):
        self._config, self._config_lock, self._model = config, config_lock, model
        self._service, self._store = service, store
        self._engine, self._provider = service._engine, service._provider
        self._peer_locks = (config_lock, model._condition, service._lock)
        self._lock = threading.RLock()
        self._control = threading.RLock()
        self._local = threading.local()
        self._pause = threading.Event()
        self._patch = pytest.MonkeyPatch()
        self._bindings = []
        self._attempted = self._restored = False
        self._inflight = 0
        self._probe_thread: threading.Thread | None = None
        self._builder: native.Builder | None = None
        self._budget: native.RedactionBudget | None = None
        self._deadline: float | None = None
        self._slice_end: float | None = None
        self._builder_type = native.Builder
        self._slice_full_type = native._SliceFull
        self._clock = time.monotonic
        self._slice_seconds = native.SLICE
        self._require_secret_free = privacy.require_secret_free
        self._identity_ok = self._budget_limits_ok = False
        self._capture_failed = False
        self._failures: dict[str, bool] = dict.fromkeys(_FAILURES, False)
        self._record: dict[str, _Scalar] = dict.fromkeys((*_COUNTS, *_BYTES), 0)
        self._record.update(dict.fromkeys(_BOOLS, False))
        self._record.update(phase=None, native_code=None, terminal_status=None,
                            cleanup='NOT_FINALIZED')

    def _fail(self, code):
        try:
            with self._lock:
                self._failures[code] = True
        except BaseException:
            self._capture_failed = True

    def _safe(self, operation, *args):
        try:
            return operation(*args)
        except BaseException:
            self._fail('observation_failed')
            return None

    def _update(self, **values: _Scalar):
        with self._lock:
            self._record.update(values)

    def _enter(self):
        with self._lock:
            if self._restored:
                return False
            self._inflight += 1
            return True

    def _leave(self, entered):
        if entered:
            with self._lock:
                self._inflight -= 1

    def _count(self, name):
        with self._lock:
            count = cast(int, self._record[name])
            if count == _COUNT_CAP:
                self._failures['observation_failed'] = True
            else:
                self._record[name] = count + 1

    def _observe(self, name, original):
        def observed(*args, **kwargs):
            entered = self._safe(self._enter)
            if entered:
                self._safe(self._count, name)
            try:
                return original(*args, **kwargs)
            finally:
                self._safe(self._leave, entered)
        return observed

    def _prepare_hook(self, original):
        def preparing(request, *args, **kwargs):
            entered = self._safe(self._enter)
            previous = getattr(self._local, 'preparing', None)
            try:
                if entered:
                    self._local.preparing = (threading.current_thread()
                                             if type(request) is dict and request.get('kind') == 'decoder_suggest'
                                             else None)
                return original(request, *args, **kwargs)
            finally:
                # Original prepare has unwound the native privacy ExitStack.
                # Observe retirement here, never assert inside the sanitizer.
                self._safe(self._capture_builder)
                self._local.preparing = previous
                self._safe(self._leave, entered)
        return preparing

    def _select(self, owner):
        with self._lock:
            service, engine = self._service, self._engine
            if service is None or engine is None:
                return False
            if (not self._record['armed'] or self._record['fired']
                    or getattr(self._local, 'preparing', None) is not threading.current_thread()
                    or type(owner) is not self._builder_type
                    or service._engine is not engine
                    or owner.config is not self._config or owner.lock is not self._config_lock
                    or owner.model is not self._model or owner.status != 'more'
                    or owner.catalog is not None or owner.token is not None
                    or owner.root_scans != 1 or not owner._running or owner._fence_deferred):
                return False
            ctx = engine._ctx
            if (ctx.shared_config is not self._config or ctx.config_lock is not self._config_lock
                    or ctx.read_model is not self._model):
                return False
            self._builder, self._budget = owner, owner.budget
            self._deadline, self._slice_end = owner.budget.deadline, owner.slice_end
            self._record.update(armed=False, fired=1, same_owners=True, preparing_thread=True,
                                phase='initial_root', deadline_unchanged=True, slice_end_unchanged=True)
            return True

    def _timing(self, owner):
        now = self._clock()
        with self._lock:
            budget, deadline, slice_end = self._budget, self._deadline, self._slice_end
            if budget is None or deadline is None or slice_end is None:
                self._failures['observation_failed'] = True
                return
            self._record['deadline_unchanged'] = (self._record['deadline_unchanged'] is True
                                                  and owner.budget is budget and budget.deadline == deadline)
            self._record['slice_end_unchanged'] = (self._record['slice_end_unchanged'] is True
                                                   and owner.slice_end == slice_end)
            self._record['slice_expired'] = now >= slice_end
            self._record['whole_remaining_positive'] = now < deadline

    def _wait_once(self):
        slice_end = self._slice_end
        if slice_end is None:
            self._fail('observation_failed')
            return
        self._count('waits')
        # The unchanged native slice is at most 2ms. This one real-clock pause
        # deliberately spends it; no polling, fake clock, extension or retry.
        self._pause.wait(max(0, slice_end - self._clock()) + .003)

    def _own_key_hook(self, original):
        def own_key(owner, *args, **kwargs):
            entered = self._safe(self._enter)
            selected = entered and self._safe(self._select, owner)
            try:
                if not selected:
                    return original(owner, *args, **kwargs)
                self._safe(self._wait_once)
                self._safe(self._timing, owner)
                self._safe(self._count, 'native_own_key_calls')
                try:
                    result = original(owner, *args, **kwargs)
                except self._slice_full_type as error:
                    code = 'slice_full' if type(error) is self._slice_full_type else 'other'
                    self._safe(self._native_outcome, code)
                    raise
                except BaseException:
                    self._safe(self._native_outcome, 'other')
                    raise
                else:
                    self._safe(self._native_outcome, 'other')
                    return result
            finally:
                self._safe(self._leave, entered)
        return own_key

    def _native_outcome(self, code):
        self._update(native_code=code)

    def _setattr(self, owner, name, replacement):
        namespace = vars(owner)
        local = name in namespace
        self._bindings.append((owner, name, local, namespace.get(name)))
        if not local:
            # MonkeyPatch.setattr alone restores an inherited bound method as
            # an instance attribute. Seed it through setitem so undo's item
            # phase subsequently restores the exact original absence as well.
            self._patch.setitem(namespace, name, getattr(owner, name))
        self._patch.setattr(owner, name, replacement)

    def install(self, *, audit_lifecycle=None):
        with self._control:
            if self._attempted or self._restored:
                raise AssertionError('one initial admission schedule per invocation')
            self._attempted = True
            try:
                store, service, provider, engine = self._store, self._service, self._provider, self._engine
                if store is None or service is None or provider is None or engine is None:
                    raise AssertionError('initial admission schedule needs live owner bindings')
                audit = store.audit_llm_lifecycle if audit_lifecycle is None else audit_lifecycle
                if not callable(audit):
                    raise TypeError('lifecycle audit callback must be callable')
                # Compose the callback without installing a second restoration
                # preimage over this same slot; its lifetime belongs to us.
                self._setattr(store, 'audit_llm_lifecycle',
                              self._observe('lifecycle_calls', audit))
                self._setattr(store, 'begin_llm_provider',
                              self._observe('begin_provider_calls', store.begin_llm_provider))
                self._setattr(service, '_generate',
                              self._observe('generate_calls', service._generate))
                self._setattr(provider, 'generate',
                              self._observe('provider_generate_calls', provider.generate))
                self._setattr(self._builder_type, 'own_key',
                              self._own_key_hook(self._builder_type.own_key))
                self._setattr(engine, 'prepare', self._prepare_hook(engine.prepare))
                self._update(armed=True)
            except BaseException:
                self._fail('install_failed')
                self._safe(self._disarm)
                # Safe immediate rollback for inert owners; otherwise retain
                # the partial patch owner through the fixture's native drain.
                self.close()
                raise
        return self

    def _disarm(self):
        self._update(armed=False)

    def _capture_builder(self):
        with self._lock:
            owner, budget = self._builder, self._budget
        if owner is None:
            return
        if budget is None:
            self._fail('observation_failed')
            return
        counters = budget.counters()
        retired = (not owner._running and not owner._fence_deferred
                   and owner.config is owner.lock is owner.model is owner.catalog is owner._lease is None
                   and owner.token is None and not owner.frames and not owner.found
                   and owner.pending is owner.plan is owner.result is owner.finalize_gen is None
                   and not owner._pinned and not owner._dependencies)
        values = {name: counters[name] for name in _BYTES}
        if any(type(value) is not int or not 0 <= value <= native.WORKER + native.METADATA
               for value in values.values()):
            self._fail('observation_failed')
            return
        with self._lock:
            self._budget_limits_ok = (budget.worker_capacity == native.WORKER
                                      and budget.metadata_capacity == native.METADATA
                                      and 0 < counters['visits'] <= native.VISITS)
            self._record.update(values, builder_retired=retired,
                                budget_closed=counters['closed'], budget_active=counters['active'],
                                fence_deferred=owner._fence_deferred,
                                terminal_status='deadline' if owner.status == 'deadline' else 'other')
            self._record['deadline_unchanged'] = (self._record['deadline_unchanged'] is True
                                                  and owner.budget is budget and budget.deadline == self._deadline)
            self._record['slice_end_unchanged'] = (self._record['slice_end_unchanged'] is True
                                                   and owner.slice_end == self._slice_end)

    def _capture_service(self):
        with self._lock:
            service = self._service
        if service is None:
            return
        with service._lock:
            values = {'jobs': len(service._jobs), 'queued': len(service._queue),
                      'active': service._active is not None, 'users': len(service._users),
                      'preparing': len(service._preparing), 'retirements': len(service._retirements)}
        for name in ('jobs', 'queued', 'users', 'preparing', 'retirements'):
            if values[name] > _COUNT_CAP:
                self._fail('observation_failed')
                values[name] = _COUNT_CAP
        self._update(**values)

    def _capture_interlock(self):
        with self._lock:
            store = self._store
        if store is None:
            return
        state = store.llm_provider_state()
        self._update(interlock_absent=(state['blocked'] is False and state['job_id'] is None
                                       and state['outcome'] == 'absent'),
                     interlock_blocked=state['blocked'] is not False)

    def _capture_identity(self):
        with self._lock:
            service, engine = self._service, self._engine
            if service is None:
                return
            if engine is None:
                self._identity_ok = False
                self._failures['observation_failed'] = True
                return
            ctx = engine._ctx
            self._identity_ok = (service._engine is engine
                                 and service._store is self._store
                                 and service._provider is self._provider
                                 and ctx.shared_config is self._config and ctx.config_lock is self._config_lock
                                 and ctx.read_model is self._model
                                 and native.Builder is privacy.Builder is privacy._BUILDER is self._builder_type
                                 and native._SliceFull is self._slice_full_type
                                 and privacy.require_secret_free is self._require_secret_free
                                 and time.monotonic is self._clock and native.SLICE == self._slice_seconds == .002)
            if not self._identity_ok:
                self._failures['observation_failed'] = True

    def snapshot(self) -> dict[str, _SnapshotValue]:
        self._safe(self._capture_identity)
        self._safe(self._capture_builder)
        self._safe(self._capture_service)
        self._safe(self._capture_interlock)
        with self._lock:
            record: dict[str, _SnapshotValue] = dict(self._record)
            record['failures'] = [name for name in _FAILURES
                                  if self._failures[name] or (name == 'observation_failed' and self._capture_failed)]
            return record

    def _probe_locks(self):
        with self._lock:
            if self._probe_thread is not None and self._probe_thread.is_alive():
                self._failures['peer_probe_failed'] = True
                return False
        results = []
        locks = self._peer_locks

        def probe():
            try:
                for lock in locks:
                    acquired = lock.acquire(False)
                    try:
                        results.append(acquired)
                    finally:
                        if acquired:
                            lock.release()
            except BaseException:
                self._fail('peer_probe_failed')

        thread = threading.Thread(target=probe, name='initial-admission-privacy-lock-probe', daemon=True)
        self._probe_thread = thread
        try:
            thread.start()
            thread.join(2)
        except BaseException:
            self._fail('peer_probe_failed')
            return False
        if thread.is_alive() or results != [True, True, True]:
            self._fail('peer_probe_failed')
            return False
        self._probe_thread = None
        return True

    def assert_refused(self):
        record = self.snapshot()
        assert record['failures'] == [] and record['cleanup'] != 'ERROR', record
        assert record['fired'] == record['native_own_key_calls'] == record['waits'] == 1, record
        assert record['phase'] == 'initial_root', record
        assert record['native_code'] == 'slice_full' and record['terminal_status'] == 'deadline', record
        assert self._identity_ok and self._budget_limits_ok, record
        assert all(record[name] for name in ('same_owners', 'preparing_thread', 'deadline_unchanged',
                                             'slice_end_unchanged', 'whole_remaining_positive', 'slice_expired',
                                             'builder_retired', 'budget_closed', 'interlock_absent')), record
        assert not any(record[name] for name in ('armed', 'fence_deferred', 'budget_active',
                                                'active', 'interlock_blocked')), record
        assert all(record[name] == 0 for name in ('lifecycle_calls', 'begin_provider_calls', 'generate_calls',
                                                 'provider_generate_calls', 'jobs', 'queued', 'users',
                                                 'preparing', 'retirements', *_BYTES)), record
        assert self._probe_locks(), 'initial admission owner locks did not retire'
        assert self.snapshot()['failures'] == []

    def _producers_retired(self):
        with self._lock:
            if self._inflight or (self._probe_thread is not None and self._probe_thread.is_alive()):
                return False
            service, model = self._service, self._model
        if service is None:
            return True
        if model is None:
            self._fail('observation_failed')
            return False
        if not service._lock.acquire(False):
            return False
        try:
            busy = bool(service._starting or service._applying or service._preparing or service._retirements
                        or service._users or service._queue or service._active is not None
                        or (service._started and not service._stopped))
            workers = (service._worker, service._maintenance_worker)
            resolver = service._resolver
        finally:
            service._lock.release()
        if busy or any(thread is not None and thread.is_alive() for thread in workers):
            return False
        if resolver is not None and resolver.retained_workers():
            return False
        if not model._condition.acquire(False):
            return False
        try:
            thread = model._thread
            busy = thread is not None and (not model._stopped or thread.is_alive())
        finally:
            model._condition.release()
        return not busy

    def _bindings_restored(self):
        for owner, name, local, value in self._bindings:
            namespace = vars(owner)
            if (name in namespace) != local or (local and namespace[name] is not value):
                return False
        return True

    def _release_references(self):
        # Borrowed locks are kept only for a post-close peer-lock assertion;
        # they own neither product workers nor configuration/source payloads.
        self._config = self._config_lock = self._model = None
        self._service = self._store = self._engine = self._provider = None
        self._builder = self._budget = self._deadline = self._slice_end = None
        self._bindings.clear()

    def close(self):
        try:
            with self._control:
                with self._lock:
                    if self._restored:
                        return
                    if self._record['cleanup'] == 'ERROR':
                        return  # Retain the failed restoration owner; never retry silently.
                if not self._producers_retired():
                    self._update(cleanup='INCOMPLETE')
                    return
                self.snapshot()  # Freeze real terminal metadata before dropping source references.
                with self._lock:
                    if self._inflight:
                        self._record['cleanup'] = 'INCOMPLETE'
                        return
                    try:
                        self._patch.undo()
                        if not self._bindings_restored():
                            self._failures['restore_failed'] = True
                            self._record['cleanup'] = 'ERROR'
                            return
                    except BaseException:
                        self._failures['restore_failed'] = True
                        self._record['cleanup'] = 'ERROR'
                        # An acknowledgement can fail after successful native
                        # undo. Preserve ERROR, but retire already-restored refs.
                        if self._bindings_restored():
                            self._restored = True
                            self._record['armed'] = False
                            self._release_references()
                        return
                    self._restored = True
                    self._record['armed'] = False
                    self._record['cleanup'] = 'RESTORED'
                    self._release_references()
        except BaseException:
            self._fail('restore_failed')
            self._safe(self._close_error)

    def _close_error(self):
        self._update(cleanup='ERROR')
