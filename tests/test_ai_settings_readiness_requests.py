"""Per-request readiness receipts, not an aggregate-window-only proof."""
from test_ai_settings_api import app as app


def test_actual_get_and_post_encodes_belong_to_their_ready_windows(app):
    from ai_settings_readiness import SettingsReadiness
    from http_api import ai_settings
    original = ai_settings.encode_receipt
    with SettingsReadiness(app) as ready:
        assert ready.snapshot().get('requests') == [], 'missing per-request readiness observation'
        ready.begin()
        try:
            status, body = app.client.call('GET', '/ai/settings')
            assert status == 200 and body['revision'] == 0
        finally:
            ready.end()
        ready.begin()
        try:
            status, body = app.client.call('POST', '/ai/settings', {'revision': 0, 'settings': app.native})
            assert status == 200 and body['revision'] == 1
        finally:
            ready.end()
        ready.begin()
        try:
            status, body = app.client.call('GET', '/ai/settings')
            assert status == 200 and body['revision'] == 1
        finally:
            ready.end()
        expected = [{'scope': scope, 'operation': operation,
                     'model_parked': True, 'bindings_unchanged': True}
                    for scope, operation in ((1, 'load'), (2, 'save_commit'),
                                             (2, 'save_response'), (3, 'load'))]
        snapshot = ready.snapshot()
        assert snapshot['requests'] == expected
        assert snapshot['begun'] == snapshot['resumed'] == 3
        assert snapshot['request_count'] == 4 and not snapshot['failures']
        snapshot['requests'][0]['scope'] = 99
        assert ready.snapshot()['requests'] == expected, 'observation must be detached'
        assert not app.native_requests and not app.handler.local_ai._jobs
    assert ai_settings.encode_receipt is original


def test_foreign_encode_passthrough_and_unscoped_own_encode_are_not_success_proof(app, monkeypatch):
    from types import SimpleNamespace
    from ai_settings_readiness import SettingsReadiness
    from http_api import ai_settings
    result, payload, calls = object(), object(), []
    def underlying(ctx, value, *, post):
        calls.append((ctx, value, post))
        return result
    monkeypatch.setattr(ai_settings, 'encode_receipt', underlying)
    foreign = SimpleNamespace(shared_config={}, config_lock=app.core.cfg.lock,
                              read_model=app.core.service.read_model)
    with SettingsReadiness(app) as ready:
        assert ready.snapshot().get('requests') == [], 'missing per-request readiness observation'
        assert ai_settings.encode_receipt(foreign, payload, post=False) is result
        assert ready.snapshot()['requests'] == []
        assert ai_settings.encode_receipt(app.core.service, payload, post=False) is result
        assert ready.snapshot()['requests'] == [{'scope': None, 'operation': 'load',
            'model_parked': False, 'bindings_unchanged': True}]
        assert calls == [(foreign, payload, False), (app.core.service, payload, False)]
    assert ai_settings.encode_receipt is underlying

