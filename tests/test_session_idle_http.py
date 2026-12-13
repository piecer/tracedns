"""Authenticated dashboard reads must not roll the idle deadline forward."""
from pathlib import Path
import subprocess

import pytest

from test_http_auth_integration import app as app

ACTIVITY = {'X-TraceDNS-Activity': '1'}


@pytest.fixture
def idle_app(app, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    store, client, _ = app
    now = [1000]
    store.clock = lambda: now[0]
    store.idle_seconds = 120
    return store, client, now


@pytest.mark.parametrize('prefix', ['', '/api/v1'])
def test_polling_with_session_csrf_still_expires_at_idle_deadline(idle_app, prefix):
    store, client, now = idle_app
    status, login = client.login()
    assert status == 200
    user_id = login['user']['id']
    initial = store.sessions(user_id)
    assert len(initial) == 1
    # Start at the write-coalescing threshold so even the first stray touch
    # is observable. The shared wrapper sends CSRF even on passive GETs.
    now[0] += 60
    assert client.call('GET', '/dns_frontend.html')[0] == 200
    for path in ('/results', '/ips?include_vt=0', '/domain-analysis?include_vt=0', '/config',
                 '/auth/me', '/auth/csrf', '/ai/status'):
        now[0] += 7
        assert client.call('GET', prefix + path)[0] == 200
    assert store.sessions(user_id) == initial
    now[0] = initial[0]['created'] + store.idle_seconds
    assert client.call('GET', prefix + '/results')[0] == 401
    assert client.call('GET', '/dns_frontend.html')[0] == 303
    assert client.call('GET', prefix + '/auth/csrf')[0] == 200
    assert client.cookies['td_pre']
    assert client.call('GET', prefix + '/auth/me')[0] == 401


@pytest.mark.parametrize('prefix', ['', '/api/v1'])
def test_only_explicit_csrf_bound_activity_renews_idle_not_absolute(idle_app, prefix):
    store, client, now = idle_app
    store.absolute_seconds = 180
    me = prefix + '/auth/me'
    assert client.call('GET', me, extra_headers=ACTIVITY)[0] == 401
    status, login = client.login()
    assert status == 200
    user_id = login['user']['id']
    session, = store.sessions(user_id)
    now[0] += 70
    for path in ('/ai/status', '/auth/csrf', '/results'):
        assert client.call('GET', prefix + path, extra_headers=ACTIVITY)[0] == 200
    assert client.call('GET', me, extra_headers=ACTIVITY, csrf=False)[0] == 403
    assert client.call('GET', me, extra_headers={**ACTIVITY, 'X-CSRF-Token': 'bad'})[0] == 403
    assert client.call('GET', me, extra_headers={**ACTIVITY, 'Origin': 'https://other.invalid'})[0] == 403
    assert store.sessions(user_id) == [session]

    assert client.call('GET', me, extra_headers=ACTIVITY)[0] == 200
    assert store.sessions(user_id) == [{**session, 'last_seen': now[0]}]
    now[0] = session['created'] + store.idle_seconds
    assert client.call('GET', prefix + '/results')[0] == 200
    now[0] = session['expires']
    assert client.call('GET', me, extra_headers=ACTIVITY)[0] == 401


def test_dashboard_input_and_unattended_refresh_in_chromium(idle_app, tmp_path):
    store, client, now = idle_app
    # The test owns both clocks. No production time override or control route.
    clock = tmp_path / 'store-clock'
    clock.write_text(str(now[0]))
    store.clock = lambda: int(clock.read_text())
    admin, = store.list_users()
    viewer = store.create_user('reader', 'temporary-password', 'viewer', actor=admin)
    store.change_password(viewer['id'], 'temporary-password', 'test-reader-password', actor=viewer)
    script = Path(__file__).with_name('session_idle_browser.js')
    result = subprocess.run(['node', str(script), f'http://127.0.0.1:{client.port}', str(clock)],
                            cwd=tmp_path, capture_output=True, text=True, timeout=45)
    assert result.returncode == 0, result.stdout + result.stderr
    assert store.sessions(viewer['id']) == []
