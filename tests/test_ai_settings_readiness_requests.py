"""Per-request readiness receipts, not an aggregate-window-only proof."""
import json
import os
import subprocess
import sys
import threading

import pytest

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


@pytest.mark.skipif(not sys.platform.startswith('linux'), reason='Linux per-thread CPU affinity')
def test_ready_browser_child_and_http_receipts_use_separate_cpus(app, monkeypatch):
    from ai_settings_readiness import SettingsReadiness
    from http_api import ai_settings

    original = os.sched_getaffinity(0)
    encode = ai_settings.encode_receipt
    seen = []

    def observe(ctx, payload, *, post):
        seen.append((post, os.sched_getaffinity(0)))
        return encode(ctx, payload, post=post)

    monkeypatch.setattr(ai_settings, 'encode_receipt', observe)
    with SettingsReadiness(app) as ready:
        with ready.browser_cpu_scope():
            child = subprocess.check_output([
                sys.executable, '-c', 'import os; print(sorted(os.sched_getaffinity(0)))',
            ], text=True, timeout=5)
            browser = set(json.loads(child))
            ready.begin()
            try:
                assert app.client.call('GET', '/ai/settings')[0] == 200
                assert app.client.call('POST', '/ai/settings', {'revision': 0, 'settings': app.native})[0] == 200
            finally:
                ready.end()
        assert os.sched_getaffinity(0) == original
        assert browser and browser <= original
        target = original - browser if len(original) > 1 else original
        assert len(target) == 1
        assert seen == [(False, target), (True, target), (True, target)]


@pytest.mark.skipif(not sys.platform.startswith('linux'), reason='Linux per-thread CPU affinity')
def test_browser_and_receipt_restore_their_own_affinity_on_error(app, monkeypatch):
    from ai_settings_readiness import SettingsReadiness
    from http_api import ai_settings

    original = os.sched_getaffinity(0)
    failure = RuntimeError('controlled receipt failure')
    seen = []

    def reject(ctx, value, *, post):
        seen.append(os.sched_getaffinity(0))
        raise failure

    def request():
        try:
            ai_settings.encode_receipt(app.core.service, {}, post=True)
        except RuntimeError as exc:
            seen.extend([exc is failure, os.sched_getaffinity(0)])

    monkeypatch.setattr(ai_settings, 'encode_receipt', reject)
    with SettingsReadiness(app) as ready:
        ready.begin()
        try:
            with pytest.raises(RuntimeError, match='controlled launch'):
                with ready.browser_cpu_scope():
                    raise RuntimeError('controlled launch')
            assert os.sched_getaffinity(0) == original
            # Start before narrowing the launch thread, like the real HTTP server.
            start = threading.Event()
            thread = threading.Thread(target=lambda: start.wait(5) and request())
            thread.start()
            try:
                with ready.browser_cpu_scope():
                    browser = os.sched_getaffinity(0)
                    start.set()
                    thread.join(5)
                    assert not thread.is_alive()
            finally:
                start.set()
                thread.join(5)
            assert seen == [original - browser or original, True, original]
        finally:
            ready.end()
    assert os.sched_getaffinity(0) == original


@pytest.mark.parametrize('body_fails', [False, True])
def test_affinity_cleanup_failure_does_not_mask_primary(monkeypatch, body_fails):
    from ai_settings_readiness import _thread_cpus

    primary = RuntimeError('receipt failed')
    secondary = OSError('restore failed')
    calls = []

    def set_mask(pid, cpus):
        calls.append((pid, cpus))
        if len(calls) == 2:
            raise secondary

    def failed_note(message):
        raise ValueError('annotation failed')

    monkeypatch.setattr(primary, 'add_note', failed_note, raising=False)
    monkeypatch.setattr(os, 'sched_setaffinity', set_mask, raising=False)
    with pytest.raises((RuntimeError, OSError)) as caught:
        with _thread_cpus({3, 5}, {5}):
            if body_fails:
                raise primary
    assert caught.value is (primary if body_fails else secondary)
    assert calls == [(0, {5}), (0, {3, 5})]


@pytest.mark.parametrize('scenario', ['request-error', 'save-refusal', 'load-refusal', 'auth'])
def test_child_exit_precedes_affinity_restore_failure(app, tmp_path, monkeypatch, scenario):
    from types import SimpleNamespace
    import ai_settings_readiness as schedule
    import test_ai_settings_application_browser as application
    import test_ai_settings_auth_recovery as auth
    import test_ai_settings_load_refusal_browser as load

    calls = []

    def set_mask(pid, cpus):
        calls.append((pid, cpus))
        if len(calls) == 2:
            raise OSError('secondary restore failure')

    def nonzero(command, **options):
        assert command[0] == 'node'
        return subprocess.run([sys.executable, '-c', 'print("child failed"); raise SystemExit(7)'],
                              capture_output=True, text=True, timeout=5)

    # Only replace the launcher's bindings. Exercise its real cleanup and exit checks.
    monkeypatch.setattr(schedule, 'sys', SimpleNamespace(platform='linux'))
    monkeypatch.setattr(schedule, 'os', SimpleNamespace(sched_getaffinity=lambda pid: {3, 5},
                                                       sched_setaffinity=set_mask))
    monkeypatch.delenv('AI_SETTINGS_NATIVE_SCHEDULE', raising=False)
    monkeypatch.delenv('UI_APP_EVIDENCE', raising=False)
    module, launch, args = {
        'request-error': (application, application.test_actual_ai_settings_application_browser, (scenario,)),
        'save-refusal': (application, application.test_actual_ai_settings_privacy_refusal_browser, ('final',)),
        'load-refusal': (load, load.test_actual_ai_settings_load_refusal_browser, ('final',)),
        'auth': (auth, auth.test_ai_settings_auth_recovery, ()),
    }[scenario]
    monkeypatch.setattr(module, 'subprocess', SimpleNamespace(run=nonzero))
    expected = 'Load refusal acceptance failed' if scenario == 'load-refusal' else 'child failed'
    with pytest.raises(AssertionError, match=expected):
        launch(app, tmp_path, *args)
    assert calls == [(0, {3}), (0, {3, 5})]
    if scenario == 'auth':
        evidence = json.loads((tmp_path / 'execution.json').read_text())
        assert evidence['exit'] == 7 and evidence['stdout'].strip() == 'child failed'


def test_affinity_rejects_ineligible_cpu_and_restores_on_acquisition_failure(monkeypatch):
    from ai_settings_readiness import _thread_cpus
    calls = []
    primary = OSError('affinity acquisition failed')

    def set_mask(pid, cpus):
        calls.append((pid, cpus))
        if len(calls) == 1:
            raise primary

    monkeypatch.setattr(os, 'sched_setaffinity', set_mask, raising=False)
    with pytest.raises(ValueError):
        with _thread_cpus({3}, {5}):
            pytest.fail('cannot expand a worker mask')
    assert not calls
    with pytest.raises(OSError) as caught:
        with _thread_cpus({3, 5}, {5}):
            pytest.fail('affinity acquisition failed')
    assert caught.value is primary
    assert calls == [(0, {5}), (0, {3, 5})]

