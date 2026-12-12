"""Native GET no-progress refusal remains strict under a ready schedule."""
import importlib.util
from pathlib import Path

import pytest

from test_ai_settings_api import app as app
from test_ai_settings_readiness import peer_locks


@pytest.mark.parametrize('phase', ['initial', 'final'])
def test_native_load_refuses_expired_walk_without_writes(app, phase):
    assert importlib.util.find_spec('ai_settings_load_refusal') is not None, (
        'missing reusable native Load no-progress refusal control'
    )
    from ai_settings_load_refusal import SettingsLoadPrivacyRefusal
    from ai_settings_readiness import SettingsReadiness
    from http_api import ai_settings, local_ai
    from local_ai import privacy
    from security import derived_redaction as native

    originals = (ai_settings.encode_receipt, privacy.Builder,
                 native.Builder.walk_locked, local_ai._write)
    model, service = app.core.service.read_model, app.handler.local_ai
    owners = (model, model._thread, model._condition, service, service._condition)
    capture = model._capture
    # The refusal owner surrounds readiness, so inner hook restoration cannot
    # overwrite an outer refusal observer retained for a live encode/write.
    with SettingsLoadPrivacyRefusal(app, phase) as refusal:
        with SettingsReadiness(app) as ready:
            ready.begin()
            try:
                assert peer_locks(app) == [True, True, True]
                status, body = app.client.call('GET', '/ai/settings')
                assert status == 503 and body['code'] == 'privacy_unavailable'
                assert not {'settings', 'revision', 'runtime'} & set(body)
                refusal.assert_refused()
                assert app.config['config_revision'] == 0
                assert not Path(app.core.service.config_path).exists()
                assert not app.native_requests and not service._jobs
                assert service._worker is service._maintenance_worker is None
                assert owners == (model, model._thread, model._condition,
                                  app.handler.local_ai, service._condition)
                assert peer_locks(app) == [True, True, True]
            finally:
                ready.end()
            state = ready.snapshot()
            assert state['begun'] == state['resumed'] == 1
            assert state['request_count'] == 1 and not state['failures']
            assert state['requests'] == [{'scope': 1, 'operation': 'load',
                'model_parked': True, 'bindings_unchanged': True}]
    assert originals == (ai_settings.encode_receipt, privacy.Builder,
                         native.Builder.walk_locked, local_ai._write)
    assert model._capture is capture and model._thread.is_alive()
    assert peer_locks(app) == [True, True, True]


@pytest.mark.parametrize('slot', [1, 2, 3, 4])
def test_load_refusal_partial_install_restores_after_effect(app, monkeypatch, slot):
    """Cleanup acceptance: each installed slot can raise after mutation."""
    from ai_settings_load_refusal import SettingsLoadPrivacyRefusal
    from http_api import ai_settings, local_ai
    from local_ai import privacy
    from security import derived_redaction as native

    originals = (ai_settings.encode_receipt, privacy.Builder,
                 native.Builder.walk_locked, local_ai._write)
    refusal = SettingsLoadPrivacyRefusal(app, 'initial')
    install = refusal._patch.setattr
    primary = RuntimeError('synthetic-install-failure')
    installed = []

    def after_effect(*args, **kwargs):
        install(*args, **kwargs)
        installed.append(len(installed) + 1)
        if len(installed) == slot:
            raise primary

    monkeypatch.setattr(refusal._patch, 'setattr', after_effect)
    with pytest.raises(RuntimeError) as caught:
        with refusal:
            pytest.fail('failed installation must not enter the body')
    assert caught.value is primary and len(installed) == slot
    assert refusal.record['cleanup'] == 'RESTORED'
    assert refusal.record['load_encodes'] == refusal.record['fired'] == 0
    assert originals == (ai_settings.encode_receipt, privacy.Builder,
                         native.Builder.walk_locked, local_ai._write)
    assert peer_locks(app) == [True, True, True]


@pytest.mark.parametrize('phase', ['initial', 'final'])
def test_load_refusal_body_failure_preserves_primary_and_restores(app, phase):
    """A failed body still retires the original nested readiness/GET owners."""
    from ai_settings_load_refusal import SettingsLoadPrivacyRefusal
    from ai_settings_readiness import SettingsReadiness
    from http_api import ai_settings, local_ai
    from local_ai import privacy
    from security import derived_redaction as native

    originals = (ai_settings.encode_receipt, privacy.Builder,
                 native.Builder.walk_locked, local_ai._write)
    model = app.core.service.read_model
    capture, worker = model._capture, model._thread
    primary = RuntimeError('synthetic-body-failure')
    refusal = SettingsLoadPrivacyRefusal(app, phase)
    ready = SettingsReadiness(app)
    with pytest.raises(RuntimeError) as caught:
        with refusal, ready:
            ready.begin()
            status, body = app.client.call('GET', '/ai/settings')
            assert status == 503 and body['code'] == 'privacy_unavailable'
            refusal.assert_refused()
            raise primary
    assert caught.value is primary
    assert refusal.record['cleanup'] == 'RESTORED'
    assert originals == (ai_settings.encode_receipt, privacy.Builder,
                         native.Builder.walk_locked, local_ai._write)
    state = ready.snapshot()
    assert state['begun'] == state['resumed'] == state['request_count'] == 1
    assert state['bindings_unchanged'] and not state['model_parked'] and not state['failures']
    assert model._capture is capture and model._thread is worker and worker.is_alive()
    assert app.config['config_revision'] == 0
    assert not Path(app.core.service.config_path).exists()
    assert not app.native_requests and not app.handler.local_ai._jobs
    assert peer_locks(app) == [True, True, True]
