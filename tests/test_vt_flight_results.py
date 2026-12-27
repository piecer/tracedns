"""A waiting caller consumes its joined VT attempt, not a later cache value."""
from concurrent.futures import ThreadPoolExecutor
import threading
import time

import pytest

import vt_lookup as vt
import vt_transport


@pytest.mark.parametrize('owner_kind', ['legacy', 'deadline'])
@pytest.mark.parametrize('force', [False, True])
@pytest.mark.parametrize('succeeded', [False, True])
@pytest.mark.parametrize('replace_cache', [False, True])
def test_legacy_follower_keeps_joined_attempt_outcome(
        tmp_path, monkeypatch, owner_kind, force, succeeded, replace_cache):
    ip = '192.0.2.1'
    previous = {'malicious': 0}
    expected = {'malicious': 4} if succeeded else None
    expected_error = None if succeeded else ('rate_limited' if owner_kind == 'deadline' else 'unavailable')
    later = {'malicious': 8}
    entry = {'fetched_at': int(time.time()) if force else 0, 'report': previous}
    monkeypatch.setattr(vt, 'CACHE_FILE', str(tmp_path / 'vt.json'))
    monkeypatch.setattr(vt, '_CACHE', {ip: entry})
    monkeypatch.setattr(vt, '_CACHE_INFLIGHT', {})
    monkeypatch.setattr(vt, '_CACHE_DIRTY', False)
    monkeypatch.setattr(vt, '_CACHE_GENERATION', 0)
    monkeypatch.setattr(vt, '_CACHE_BATCH_DEPTH', 1)
    monkeypatch.setattr(vt, '_GLOBAL_API_KEY', 'synthetic-key')
    entered, release, followed = (threading.Event() for _ in range(3))
    calls = []
    native_flight = vt._Flight

    class ObservedFlight(native_flight):
        def wait(self, timeout=None):
            followed.set()
            ready = super().wait(timeout)
            if ready and replace_cache:
                # A newer completion can publish after this attempt signals but
                # before its waiting caller resumes. Its result belongs to it.
                with vt._CACHE_LOCK:
                    vt._CACHE[ip] = {'fetched_at': int(time.time()), 'report': later}
            return ready

    def fetch(*args):
        calls.append(args[0])
        entered.set()
        assert release.wait(5), 'owner was not released'
        return (expected, expected_error) if owner_kind == 'deadline' else expected

    monkeypatch.setattr(vt, '_Flight', ObservedFlight)
    monkeypatch.setattr(vt, '_fetch_from_vt', fetch)
    monkeypatch.setattr(vt_transport, 'fetch', fetch)
    first_diag, second_diag = {}, {}
    options = {'deadline': time.monotonic() + 5} if owner_kind == 'deadline' else {}
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(vt.get_ip_report, ip, force=force, diagnostics=first_diag, **options)
        try:
            assert entered.wait(2), 'owner did not reach transport'
            second = pool.submit(vt.get_ip_report, ip, force=force, diagnostics=second_diag)
            assert followed.wait(2), 'follower did not join the active attempt'
        finally:
            release.set()
        assert first.result(timeout=2) == expected
        assert second.result(timeout=2) == expected
    assert first_diag['error_code'] == expected_error
    assert second_diag['error_code'] == expected_error
    assert calls == [ip]
    assert not vt._CACHE_INFLIGHT
    assert not list(tmp_path.iterdir()), 'joined attempt unexpectedly flushed storage'
