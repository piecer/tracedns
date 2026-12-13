"""Opt-in sustained HTTP sample. No busy peer or delay in default collection."""
import hashlib
from pathlib import Path
import threading
import time

import pytest

from local_ai_privacy_diagnostics import settings_evidence
from test_ai_settings_api import app as app


@pytest.mark.parametrize('scenario', ['sustained'])
@settings_evidence
def test_sustained_settings_under_contention(app, tmp_path, scenario):
    # Exercise the same authenticated server and native background workers
    # across a minute, without pinning CPUs, parking owners or retrying a GET.
    stop, started = threading.Event(), threading.Event()
    deadline = time.monotonic() + 90
    elapsed = []

    def compete():
        block = bytes(65536)
        start = time.thread_time()
        while not stop.is_set() and time.monotonic() < deadline:
            hashlib.sha256(block).digest()
            started.set()
        elapsed.append(time.thread_time() - start)

    peer = threading.Thread(target=compete, name='settings-cpu-peer', daemon=True)
    peer.start()
    try:
        assert started.wait(5)
        start = time.monotonic()
        for index in range(13):
            # Fixed sample cadence, not a wait for an assumed product state.
            stop.wait(max(0, start + index * 5 - time.monotonic()))
            assert time.monotonic() < deadline and peer.is_alive()
            status, body = app.client.call('GET', '/ai/settings')
            assert status == 200, (index, status)
            assert body['revision'] == 0 and body['settings']['enabled'] is False
            assert body['runtime'] == {'applied': True, 'state': 'disabled'}
            assert peer.is_alive() and time.monotonic() < deadline
        assert not Path(app.core.service.config_path).exists()
        assert not app.native_requests and not app.handler.local_ai._jobs
    finally:
        stop.set()
        peer.join(2)
        assert not peer.is_alive()
    assert len(elapsed) == 1 and elapsed[0] > 0
