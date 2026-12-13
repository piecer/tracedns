"""One native GET capture refusal, not a historical scheduler reproduction.

Use OUTSIDE SettingsReadiness. Only the selected request's initial/final real
Builder exhausts both slices at walk_locked entry. No clock, owner, limit,
exception or response is replaced. Public evidence is bounded metadata only.
An incomplete encode/write retains this private patch owner and fails closed.
"""
from __future__ import annotations

import json
from pathlib import Path
import threading
import time
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from security.derived_redaction import Builder, RedactionBudget


# One incomplete invocation must block another installation, not stack hooks.
_RETAINED = None
_LIMITS = (.002, .020, 16384, 32, 256, 65536, 1048576, 16777216)


class SettingsLoadPrivacyRefusal:
    def __init__(self, app, phase):
        assert phase in ('initial', 'final')
        self.app, self.phase = app, phase
        self.model, self.service = app.core.service.read_model, app.handler.local_ai
        self.config, self.config_lock = app.config, app.core.cfg.lock
        self._ctx = self.service._engine._ctx
        self._owners = (self.model._thread, self.model._condition, self.service._condition)
        self._patch = pytest.MonkeyPatch()
        self._local = threading.local()
        self._selection_lock = threading.Lock()
        self._pause = threading.Event()
        self._encode_done = threading.Event()
        self.response_written = threading.Event()
        self._request_thread = None
        self._builders: list[Builder] = []
        self._budget: RedactionBudget | None = None
        self._deadline: float | None = None
        self._slice_end: float | None = None
        self._attempted = self._restored = False
        self._observation_failed = False
        self.response = None
        self.record = {
            'phase': phase, 'load_encodes': 0, 'commit_encodes': 0,
            'post_response_encodes': 0, 'builders': 0, 'fired': 0,
            'waits': 0, 'native_walk_calls': 0, 'writes': 0,
            'same_owners': False, 'request_thread': False,
            'catalog_token_frames_present': False,
            'deadline_unchanged': False, 'slice_end_unchanged': False,
            'limits_unchanged': False, 'whole_remaining_positive': False,
            'slice_expired': False, 'walk_returned_no_progress': False,
            'native_code': None, 'cleanup': 'NOT_FINALIZED',
        }

    def _count(self, name):
        # This control accepts exactly one request and at most two Builders.
        self.record[name] = min(3, self.record[name] + 1)

    def _same_owners(self):
        return (self.app.config is self.config and self.app.core.cfg.lock is self.config_lock
                and self.app.core.service.read_model is self.model
                and self.app.handler.local_ai is self.service
                and self.app.core.service.local_ai is self.service
                and self.service._engine._ctx is self._ctx
                and self._owners == (self.model._thread, self.model._condition,
                                     self.service._condition))

    def __enter__(self):
        from http_api import ai_settings, local_ai
        from local_ai import privacy
        from security import derived_redaction as native

        assert _RETAINED is None, 'previous native Load observer has not retired'
        assert not self._attempted, 'one Load refusal scope per helper'
        self._attempted = True
        root = Path(__file__).resolve().parents[1]
        for module in (ai_settings, local_ai, privacy, native):
            assert module.__file__ is not None
            assert Path(module.__file__).resolve() == root / (module.__name__.replace('.', '/') + '.py')
        encode, create, walk, write = (ai_settings.encode_receipt, privacy.Builder,
                                       native.Builder.walk_locked, local_ai._write)
        assert create is native.Builder is privacy._BUILDER
        clock = time.monotonic

        def limits():
            return (native.SLICE, native.ACQUIRE, native.VISITS, native.DEPTH,
                    native.SECRETS, native.SECRET_BYTES, native.METADATA, native.WORKER)

        assert limits() == _LIMITS

        def encoded(ctx, payload, *, post):
            same = (ctx.shared_config is self.config and ctx.config_lock is self.config_lock
                    and ctx.read_model is self.model)
            if not same:
                return encode(ctx, payload, post=post)
            if post is not False:
                with self._selection_lock:
                    self._count('commit_encodes' if ctx is self.app.core.service else 'post_response_encodes')
                return encode(ctx, payload, post=post)
            with self._selection_lock:
                self._count('load_encodes')
                selected = (self.record['load_encodes'] == 1 and ctx is self._ctx
                            and threading.current_thread() is not self.model._thread)
            if not selected:
                self._observation_failed = True
                return encode(ctx, payload, post=post)
            self._request_thread = threading.current_thread()
            self._local.selected = True
            try:
                return encode(ctx, payload, post=post)
            finally:
                # The native privacy ExitStack has unwound before this signal.
                self._local.selected = False
                self._encode_done.set()

        def created(*args, **kwargs):
            owner = create(*args, **kwargs)
            try:
                if getattr(self._local, 'selected', False):
                    self._count('builders')
                    if len(self._builders) < 2:
                        self._builders.append(owner)
                        if self._budget is None:
                            self._budget, self._deadline = owner.budget, owner.budget.deadline
                    else:
                        self._observation_failed = True
            except BaseException:
                # Always return the original owner so native _register owns its
                # cleanup even when metadata collection itself fails.
                self._observation_failed = True
            return owner

        def walking(owner):
            index = 0 if self.phase == 'initial' else 1
            selected = (getattr(self._local, 'selected', False)
                        and threading.current_thread() is self._request_thread
                        and len(self._builders) > index and owner is self._builders[index]
                        and self.record['fired'] < 2)
            if not selected:
                return walk(owner)
            self._count('fired')
            budget, deadline = self._budget, self._deadline
            if budget is None or deadline is None:
                self._observation_failed = True
                return walk(owner)
            self.record['same_owners'] = (self._same_owners() and type(owner) is native.Builder
                and owner.config is self.config and owner.lock is self.config_lock
                and owner.model is self.model and owner.budget is self._budget)
            self.record['request_thread'] = (self._request_thread is not self.model._thread
                and self._request_thread not in (self.service._worker, self.service._maintenance_worker))
            self.record['catalog_token_frames_present'] = bool(
                owner.catalog is not None and owner.token is not None and owner.frames
                and owner.status == 'more' and owner._running and not owner._fence_deferred)
            self._slice_end = owner.slice_end
            progress = owner._progress
            valid = (self.record['same_owners'] and self.record['request_thread']
                     and self.record['catalog_token_frames_present'] and limits() == _LIMITS
                     and clock is time.monotonic and owner.quantum == 512
                     and owner.budget.deadline == self._deadline
                     and 0 <= self._slice_end - clock() <= native.SLICE
                     and self._slice_end < deadline)
            if valid:
                self._count('waits')
                # One bounded wait per admitted slice, never a second request.
                self._pause.wait(max(0, self._slice_end - clock()) + .003)
            else:
                self._observation_failed = True
            self._count('native_walk_calls')
            result = walk(owner)  # Original call exactly once, including invalid controls.
            now = clock()
            self.record.update(
                deadline_unchanged=(owner.budget is budget and budget.deadline == deadline),
                slice_end_unchanged=owner.slice_end == self._slice_end,
                limits_unchanged=(limits() == _LIMITS and clock is time.monotonic
                                  and owner.quantum == 512
                                  and owner.budget.worker_capacity == native.WORKER
                                  and owner.budget.metadata_capacity == native.METADATA),
                whole_remaining_positive=now < deadline,
                slice_expired=now > self._slice_end,
                walk_returned_no_progress=bool(owner.frames) and owner._progress == progress,
            )
            if not all(self.record[k] for k in ('deadline_unchanged', 'slice_end_unchanged',
                       'limits_unchanged', 'whole_remaining_positive', 'slice_expired',
                       'walk_returned_no_progress')):
                self._observation_failed = True
            return result

        def written(handler, wire, status):
            selected = (type(handler) is self.app.handler and handler.local_ai is self.service
                        and handler.shared_config is self.config
                        and handler.command == 'GET' and handler.path == '/ai/settings'
                        and threading.current_thread() is self._request_thread)
            if not selected:
                return write(handler, wire, status)
            self._count('writes')
            result = write(handler, wire, status)  # Observe only AFTER actual native send_error output.
            try:
                if type(wire) is not bytes or len(wire) > 16384:
                    self._observation_failed = True
                else:
                    body = json.loads(wire)
                    self.response = {
                        'status': 503 if status == 503 else None,
                        'code': 'privacy_unavailable' if body.get('code') == 'privacy_unavailable' else None,
                        'receipt_absent': not {'settings', 'revision', 'runtime'} & set(body),
                        'closed_error_envelope': set(body) == {'error', 'code', 'request_id'}
                            and body.get('error') == 'privacy_unavailable',
                    }
            except BaseException:
                self._observation_failed = True  # Never retain or replace native error prose.
            finally:
                self.response_written.set()
            return result

        try:
            self._patch.setattr(ai_settings, 'encode_receipt', encoded)
            self._patch.setattr(privacy, 'Builder', created)
            self._patch.setattr(native.Builder, 'walk_locked', walking)
            self._patch.setattr(local_ai, '_write', written)
        except BaseException as error:
            # Also handles an install hook that mutates a slot before raising.
            self.__exit__(type(error), error, error.__traceback__)
            raise
        return self

    def _retired(self):
        if not self._encode_done.is_set() or self.record['load_encodes'] != 1:
            return False
        for owner in self._builders:
            if (owner._running or owner._fence_deferred or owner.frames
                    or owner.config is not None or owner.model is not None or owner.lock is not None
                    or owner.catalog is not None or owner._lease is not None or owner._pinned
                    or owner.found or owner.pending is not None or owner.plan is not None
                    or owner.result is not None or owner.finalize_gen is not None or owner._dependencies):
                return False
        if self._budget is not None:
            # Nonblocking: an incomplete native owner cannot hang observer teardown.
            if not self._budget._lock.acquire(False):
                return False
            try:
                counters = self._budget.counters()
            finally:
                self._budget._lock.release()
            if (not counters['closed'] or counters['active'] or any(counters[name] for name in
                    ('worker_bytes', 'metadata_bytes', 'hold_worker_bytes', 'hold_metadata_bytes'))):
                return False
        return self.record['builders'] == len(self._builders) <= 2

    def assert_refused(self):
        from security import derived_redaction as native

        assert self._encode_done.wait(5), 'native Load encode incomplete'
        assert self.response_written.wait(5), 'native Load error write incomplete'
        assert not self._observation_failed, 'Load refusal observation incomplete'
        assert self.response == {'status': 503, 'code': 'privacy_unavailable',
                                 'receipt_absent': True, 'closed_error_envelope': True}
        for name in ('load_encodes', 'writes'):
            assert self.record[name] == 1, self.record
        for name in ('fired', 'waits', 'native_walk_calls'):
            assert self.record[name] == 2, self.record
        assert self.record['commit_encodes'] == self.record['post_response_encodes'] == 0
        assert self.record['builders'] == len(self._builders) == (1 if self.phase == 'initial' else 2)
        for name in ('same_owners', 'request_thread', 'catalog_token_frames_present',
                     'deadline_unchanged', 'slice_end_unchanged', 'limits_unchanged',
                     'whole_remaining_positive', 'slice_expired', 'walk_returned_no_progress'):
            assert self.record[name] is True, self.record
        self.record['native_code'] = 'deadline' if self._builders[-1].status == 'deadline' else 'other'
        assert self.record['native_code'] == 'deadline', self.record
        assert self._retired(), 'native Load owners/budget not retired'
        assert self._same_owners()
        assert self._budget is not None
        assert all(owner.budget is self._budget for owner in self._builders)
        assert self._budget.deadline == self._deadline
        assert self._builders[-1].slice_end == self._slice_end
        assert self._budget.worker_capacity == native.WORKER == 16777216
        assert self._budget.metadata_capacity == native.METADATA == 1048576
        assert 0 < self._budget.counters()['visits'] <= native.VISITS == 16384

    def __exit__(self, kind, value, traceback):
        global _RETAINED
        if self._restored:
            return False
        try:
            if self.record['load_encodes']:
                # Guard retirement of both encode and the subsequent HTTP write;
                # encode completion alone does not grant restoration ownership.
                complete = self._encode_done.wait(5) and self.response_written.wait(5)
                if not complete or not self._retired():
                    self.record['cleanup'] = 'INCOMPLETE'
                    _RETAINED = self
                    raise AssertionError('native Load encode/write incomplete; observer hooks retained')
            self._patch.undo()
            self._restored = True
            self.record['cleanup'] = 'RESTORED'
        except BaseException:
            if self.record['cleanup'] != 'INCOMPLETE':
                self.record['cleanup'] = 'ERROR'
                _RETAINED = self
            if kind is None:
                raise
            note = getattr(value, 'add_note', None)
            if note is not None:
                try:
                    note('Load refusal cleanup incomplete; private observer hooks retained')
                except BaseException:
                    pass  # Even a secondary annotation failure cannot replace the primary.
        return False
