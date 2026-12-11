"""Controlled schedules: real owners, locks, callbacks and strict privacy checks."""
import json
from pathlib import Path
import threading
import time

import pytest

from test_ai_settings_api import app as app


def peer_locks(app):
    """Same-thread RLock reentry is not evidence of an unlocked callback."""
    locks = (app.core.cfg.lock, app.core.service.read_model._condition,
             app.handler.local_ai._condition)
    acquired = []

    def probe():
        for lock in locks:
            held = lock.acquire(False)
            acquired.append(held)
            if held:
                lock.release()

    thread = threading.Thread(target=probe)
    thread.start()
    thread.join(5)
    assert not thread.is_alive()
    return acquired


def test_actual_capture_ready_before_enable_and_native_save_resumes(app):
    from ai_settings_readiness import SettingsReadiness
    model, service = app.core.service.read_model, app.handler.local_ai
    owners = (model, model._thread, model._condition, service, service._condition)
    capture = model._capture
    assert service._worker is service._maintenance_worker is None
    with SettingsReadiness(app) as ready:
        state = ready.begin()
        assert state['model_parked'] and state['bindings_unchanged']
        assert service._worker is service._maintenance_worker is None
        assert peer_locks(app) == [True, True, True]
        authority = model.publication_authority()
        code, body = app.client.call('POST', '/ai/settings', {'revision': 0, 'settings': app.native})
        assert code == 200, body
        assert body['revision'] == 1 and body['runtime'] == {'applied': True, 'state': 'ready'}
        assert model.publication_authority() == (authority[0], authority[1] + 2)
        assert ready.snapshot()['model_parked']
        assert not app.native_requests
        assert json.loads(Path(app.core.service.config_path).read_text())['config_revision'] == 1
        assert app.client.call('GET', '/auth/me')[0] == 200
        code, conflict = app.client.call('POST', '/ai/settings', {'revision': 0, 'settings': app.native})
        assert code == 409 and conflict['code'] == 'config_revision_conflict'
        assert app.config['config_revision'] == 1
        assert ready.snapshot()['model_parked']
        ready.end()
        assert ready.snapshot()['resumed'] == 1
        assert not ready.snapshot()['model_parked']
        assert owners == (model, model._thread, model._condition, service, service._condition)
    assert model._capture is capture


def test_parked_capture_does_not_serialize_native_revocation_or_peer_locks(app):
    from ai_settings_readiness import SettingsReadiness
    from security import derived_redaction as native
    model = app.core.service.read_model
    with SettingsReadiness(app) as ready:
        ready.begin()
        assert peer_locks(app) == [True, True, True]
        budget = native.RedactionBudget(deadline=time.monotonic() + 1)
        owner = native.Builder(app.config, app.core.cfg.lock, model, budget=budget)
        try:
            assert owner.slice() == 'captured'
            authority = model.publication_authority()
            model.invalidate(hard=True)
            assert model.publication_authority() == (authority[0], authority[1] + 1)
            assert owner.seal_slice() == 'mutation'
            assert ready.snapshot()['model_parked']
        finally:
            owner.discard()
            budget.close()
        assert peer_locks(app) == [True, True, True]
        # A real peer-held lock is still refused, not made available by readiness.
        held, release = threading.Event(), threading.Event()

        def hold():
            with model._condition:
                held.set()
                assert release.wait(5)

        thread = threading.Thread(target=hold)
        thread.start()
        try:
            assert held.wait(5)
            assert peer_locks(app) == [True, False, True]
            budget = native.RedactionBudget(deadline=time.monotonic() + 1)
            owner = native.Builder(app.config, app.core.cfg.lock, model, budget=budget)
            try:
                assert owner.slice() == 'lock_busy'
            finally:
                owner.discard()
                budget.close()
        finally:
            release.set()
            thread.join(5)
        assert not thread.is_alive()
        ready.end()
        assert ready.snapshot()['resumed'] == 1


@pytest.mark.parametrize('fault', ['body', 'begin-observer', 'install'])
def test_readiness_exception_cleanup_keeps_original_failure_and_callback(app, monkeypatch, fault):
    from ai_settings_readiness import SettingsReadiness
    model = app.core.service.read_model
    capture = model._capture
    error = RuntimeError('fixture-controlled-failure')
    ready = SettingsReadiness(app)
    if fault == 'begin-observer':
        def fail():
            raise error
        monkeypatch.setattr(ready, 'snapshot', fail)
    elif fault == 'install':
        original = ready._patch.setattr
        def fail_after_install(*args, **kwargs):
            original(*args, **kwargs)
            raise error
        monkeypatch.setattr(ready._patch, 'setattr', fail_after_install)
    with pytest.raises(RuntimeError) as caught:
        with ready:
            ready.begin()
            raise error
    assert caught.value is error
    assert model._capture is capture
    assert ready._window is None
    assert all(window.resumed.is_set() for window in ready._history if window.entered.is_set())
    assert model._thread.is_alive()
    assert peer_locks(app) == [True, True, True]


def test_actual_callback_exception_resumes_same_native_worker(app, monkeypatch):
    from ai_settings_readiness import SettingsReadiness
    model = app.core.service.read_model
    capture, worker = model._capture, model._thread
    armed, fired = threading.Event(), threading.Event()

    def capture_once(previous):
        result = capture(previous)
        if armed.is_set() and not fired.is_set():
            fired.set()
            raise RuntimeError('fixture-capture-failure')
        return result

    monkeypatch.setattr(model, '_capture', capture_once)
    with SettingsReadiness(app) as ready:
        ready.begin()
        armed.set()
        ready.end()
        assert fired.is_set()
        # The next actual callback follows native exception publication, not
        # merely this wrapper's finally block and not an arbitrary sleep.
        ready.begin()
        assert model.read()[1]['error_code'] == 'build_failed'
        assert model._thread is worker and worker.is_alive()
        ready.end()
        assert ready.snapshot()['resumed'] == 2
    assert model._capture is capture_once


@pytest.mark.parametrize('phase', ['initial', 'final'])
def test_real_http_committed_settings_strict_slice_refusal(app, phase):
    from ai_settings_readiness import SettingsPrivacyRefusal, SettingsReadiness
    with SettingsReadiness(app) as ready, SettingsPrivacyRefusal(app, phase) as refusal:
        ready.begin()
        try:
            status, body = app.client.call('POST', '/ai/settings', {'revision': 0, 'settings': app.native})
            assert status == 503 and body['code'] == 'privacy_unavailable', body
            assert 'settings' not in body and 'revision' not in body
            assert app.config['config_revision'] == 1
            assert json.loads(Path(app.core.service.config_path).read_text())['config_revision'] == 1
            assert app.native_requests == []
            assert app.handler.local_ai._jobs == {}
            refusal.assert_refused()
            assert peer_locks(app) == [True, True, True]
        finally:
            ready.end()
        assert ready.snapshot()['resumed'] == 1
