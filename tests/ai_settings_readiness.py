"""Fixture-only settings schedules, not a production availability guarantee.

Only the exact read-model worker's capture callback is parked. It has not yet
acquired config/model locks or created any source/receipt budget. Foreground
checks, CAS, hard invalidations and all provider owners remain native. The idle
AI workers do not exist before the enabling Save; readiness never waits for them.
On multi-CPU Linux, launch the controlled browser away from receipt encoding.
This removes one competitor, not arbitrary host preemption or native refusals.
"""
from contextlib import contextmanager
from dataclasses import dataclass, field
import json
import os
import sys
import threading
import time

import pytest


@contextmanager
def _thread_cpus(original, target):
    # Linux pid 0 means only the calling thread. Never widen its allowed set.
    if not target or not target <= original:
        raise ValueError('target CPUs must be a nonempty subset of the original affinity')
    primary = None
    try:
        os.sched_setaffinity(0, target)
        yield
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            os.sched_setaffinity(0, original)
        except OSError:
            if primary is None:
                raise
            try:
                note = getattr(primary, 'add_note', None)
                if note is not None:
                    note('secondary thread affinity restoration failure')
            except BaseException:
                pass  # A secondary annotation cannot replace a launch/encode failure.


@dataclass
class _Window:
    entered: threading.Event = field(default_factory=threading.Event)
    release: threading.Event = field(default_factory=threading.Event)
    resumed: threading.Event = field(default_factory=threading.Event)
    failed: bool = False


class SettingsReadiness:
    def __init__(self, app):
        self.app = app
        self.model = app.core.service.read_model
        self.service = app.handler.local_ai
        self._owners = (self.model._thread, self.model._condition, self.service._condition)
        self._lock = threading.Lock()
        self._window = None
        self._history = []
        self._requests = []
        self._request_count = 0
        self._request_capture_failed = False
        self._receipt_cpu = None
        self._patch = pytest.MonkeyPatch()

    @contextmanager
    def browser_cpu_scope(self):
        # The real HTTP server is already running. Node and its descendants
        # inherit the launch thread's mask; existing server threads do not.
        allowed = os.sched_getaffinity(0) if sys.platform.startswith('linux') else set()
        if len(allowed) < 2:
            yield
            return
        reserved = max(allowed)
        with _thread_cpus(allowed, allowed - {reserved}):
            with self._lock:
                assert self._receipt_cpu is None
                self._receipt_cpu = reserved
            try:
                yield
            finally:
                with self._lock:
                    self._receipt_cpu = None

    def __enter__(self):
        from http_api import ai_settings
        capture = self.model._capture
        encode = ai_settings.encode_receipt

        def encode_observed(ctx, payload, *, post):
            # Observe before the real encoder creates its budget. Never copy
            # payloads, replace its result, or make observation a native gate.
            cpu = None
            try:
                if (ctx.shared_config is self.app.config and ctx.config_lock is self.app.core.cfg.lock
                        and ctx.read_model is self.model):
                    if not self._lock.acquire(False):
                        self._request_capture_failed = True
                    else:
                        try:
                            window = self._window
                            parked = window is not None and window.entered.is_set() and not window.release.is_set()
                            if parked:
                                cpu = self._receipt_cpu
                            self._request_count = min(self._request_count + 1, 1000000)
                            if type(post) is not bool or len(self._requests) >= 32:
                                self._request_capture_failed = True
                            else:
                                self._requests.append({
                                    'scope': next((i + 1 for i, value in enumerate(self._history)
                                                   if value is window), None),
                                    'operation': ('save_commit' if ctx is self.app.core.service
                                                  else 'save_response') if post else 'load',
                                    'model_parked': parked,
                                    'bindings_unchanged': self._bindings_unchanged(),
                                })
                        finally:
                            self._lock.release()
            except BaseException:
                self._request_capture_failed = True
            if cpu is not None:
                # Migrate before the real encoder starts its wall-clock budget.
                with _thread_cpus(os.sched_getaffinity(0), {cpu}):
                    return encode(ctx, payload, post=post)
            return encode(ctx, payload, post=post)

        def capture_ready(previous):
            window = None
            if threading.current_thread() is self.model._thread:
                with self._lock:
                    window = self._window
                    if window is not None:
                        window.entered.set()
            if window is None:
                return capture(previous)
            try:
                # Deadlock guard only; no product deadline or interval changes.
                if not window.release.wait(100):
                    window.failed = True
                    raise AssertionError('settings readiness release timed out')
                return capture(previous)
            finally:
                window.resumed.set()

        try:
            self._patch.setattr(self.model, '_capture', capture_ready)
            self._patch.setattr(ai_settings, 'encode_receipt', encode_observed)
        except BaseException:
            self._patch.undo()
            raise
        return self

    def _bindings_unchanged(self):
        return (self.app.core.service.read_model is self.model
                and self.app.handler.local_ai is self.service
                and self.app.core.service.local_ai is self.service
                and self._owners == (self.model._thread, self.model._condition,
                                     self.service._condition))

    def snapshot(self):
        with self._lock:
            window = self._window
            history = tuple(self._history)
            requests = [dict(row) for row in self._requests]
            request_count = self._request_count
        return {
            'model_parked': window is not None and window.entered.is_set() and not window.release.is_set(),
            'bindings_unchanged': self._bindings_unchanged(),
            'begun': len(history),
            'resumed': sum(window.resumed.is_set() for window in history),
            'requests': requests,
            'request_count': request_count,
            'failures': (['capture_release_timeout'] if any(window.failed for window in history) else [])
                        + (['request_observation_incomplete'] if self._request_capture_failed else []),
        }

    def begin(self):
        with self._lock:
            assert self._window is None, 'one settings save scope at a time'
            window = _Window()
            self._window = window
            self._history.append(window)
        try:
            assert window.entered.wait(5), 'actual model capture must reach unlocked gate'
            state = self.snapshot()
            assert state['model_parked'] and state['bindings_unchanged'] and not state['failures'], state
            return {'action': 'begin', **state}
        except BaseException:
            try:
                self.end()
            except BaseException:
                pass  # Preserve the failed readiness observation/setup.
            raise

    def end(self):
        with self._lock:
            window, self._window = self._window, None
            if window is not None:
                window.release.set()
        if window is not None and window.entered.is_set():
            assert window.resumed.wait(5), 'actual model capture must resume before jobs'
            assert not window.failed, 'settings readiness release timed out'
        # No observational callback here: failed begin observation must still
        # release and preserve its original exception.
        return {'action': 'end', 'failures': []}

    def __exit__(self, kind, value, traceback):
        try:
            self.end()
        except BaseException:
            if kind is None:
                raise
        finally:
            self._patch.undo()


class SettingsPrivacyRefusal:
    """One real-clock strict response refusal, after the native commit encode.

    Expire the original and one resumed 2ms slice. Neither a clock nor the
    refusal is fabricated. The single POST must still commit only once.
    """
    def __init__(self, app, phase):
        assert phase in ('initial', 'final', 'final-key')
        self.app, self.phase = app, phase
        self._patch = pytest.MonkeyPatch()
        self._local = threading.local()
        self._builders = []
        self._budget = None
        self._deadline = None
        self.record = {'phase': phase, 'commit_encodes': 0, 'response_encodes': 0,
                       'fired': 0, 'native_code': None, 'same_owners': False,
                       'deadline_unchanged': False, 'whole_remaining_positive': False}
        self.response = None
        self.response_written = threading.Event()

    def __enter__(self):
        from http_api import ai_settings, local_ai
        from local_ai import privacy
        from security import derived_redaction as native
        encode, create = ai_settings.encode_receipt, privacy.Builder
        # Expiry during key copying in the final fence raises _SliceFull,
        # unlike the Reject raised by the deadline check in roots().
        method = 'own_key' if self.phase == 'final-key' else 'roots'
        original = getattr(native.Builder, method)
        write = local_ai._write

        def write_observed(handler, wire, status):
            result = write(handler, wire, status)
            if handler.command == 'POST' and handler.path == '/ai/settings':
                body = json.loads(wire)
                key = self.app.config.get('local_ai', {}).get('api_key')
                assert self.response is None, 'one native settings response only'
                self.response = {'status': status, 'code': body.get('code'),
                                 'receipt_absent': 'settings' not in body and 'revision' not in body,
                                 'key_absent': not key or key.encode() not in wire}
                self.response_written.set()
            return result

        def encode_observed(ctx, payload, *, post):
            if not post:
                return encode(ctx, payload, post=post)
            if ctx is self.app.core.service:
                result = encode(ctx, payload, post=post)
                self.record['commit_encodes'] += 1
                return result
            self.record['response_encodes'] += 1
            assert self.record['response_encodes'] == 1
            self._local.selected = True
            try:
                return encode(ctx, payload, post=post)
            finally:
                self._local.selected = False

        def builder(*args, **kwargs):
            owner = create(*args, **kwargs)
            if getattr(self._local, 'selected', False):
                self._builders.append(owner)
            return owner

        def exhaust_slices(owner, *args, **kwargs):
            index = 0 if self.phase == 'initial' else 1
            selected = (getattr(self._local, 'selected', False)
                        and len(self._builders) > index and owner is self._builders[index]
                        and self.record['fired'] < 2)
            if not selected:
                return original(owner, *args, **kwargs)
            self.record['fired'] += 1
            self.record['same_owners'] = (owner.config is self.app.config
                                          and owner.lock is self.app.core.cfg.lock
                                          and owner.model is self.app.core.service.read_model)
            if self.record['fired'] == 1:
                self._budget = owner.budget
                self._deadline = owner.budget.deadline
            assert self._budget is owner.budget and self._deadline == owner.budget.deadline
            deadline = owner.budget.deadline
            slice_end = owner.slice_end
            assert native.SLICE == .002 and slice_end <= deadline
            assert owner.catalog is owner.token is None
            threading.Event().wait(max(0, slice_end - time.monotonic()) + .003)
            self.record['deadline_unchanged'] = owner.budget.deadline == deadline
            self.record['whole_remaining_positive'] = time.monotonic() < deadline
            assert time.monotonic() >= slice_end
            try:
                return original(owner, *args, **kwargs)
            except (native.Reject, native._SliceFull) as error:
                if type(error) is native._SliceFull:
                    self.record['native_code'] = 'slice_full'
                else:
                    self.record['native_code'] = 'deadline' if error.args == ('deadline',) else 'other'
                raise

        try:
            self._patch.setattr(ai_settings, 'encode_receipt', encode_observed)
            self._patch.setattr(privacy, 'Builder', builder)
            self._patch.setattr(native.Builder, method, exhaust_slices)
            self._patch.setattr(local_ai, '_write', write_observed)
        except BaseException:
            self._patch.undo()
            raise
        return self

    def assert_refused(self):
        from security import derived_redaction as native
        assert self.response_written.wait(5), 'actual HTTP response write must complete'
        assert self.response == {'status': 503, 'code': 'privacy_unavailable',
                                 'receipt_absent': True, 'key_absent': True}
        assert self.record == {
            'phase': self.phase, 'commit_encodes': 1, 'response_encodes': 1,
            'fired': 2, 'native_code': 'slice_full' if self.phase == 'final-key' else 'deadline',
            'same_owners': True,
            'deadline_unchanged': True, 'whole_remaining_positive': True,
        }, self.record
        assert len(self._builders) == (1 if self.phase == 'initial' else 2)
        assert self._builders[-1].status == 'deadline'
        for owner in self._builders:
            assert owner.budget is self._budget
            assert not owner._fence_deferred and not owner._running
            assert owner.config is owner.model is owner.lock is owner._lease is None
            assert owner.catalog is None and not owner.frames
        assert self._budget is not None
        counters = self._budget.counters()
        assert not counters['active']
        assert counters['worker_bytes'] == counters['metadata_bytes'] == 0
        assert counters['hold_worker_bytes'] == counters['hold_metadata_bytes'] == 0
        assert counters['closed'] and 0 < counters['visits'] <= native.VISITS == 16384
        assert self._budget.worker_capacity == native.WORKER == 16777216
        assert self._budget.metadata_capacity == native.METADATA == 1048576

    def __exit__(self, *args):
        self._patch.undo()
