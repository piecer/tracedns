"""Actual native fetch cleanup, including a peer that never finishes its body."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ('domain_verify_vt.js', 'tests/domain_vt_cancel_transport_browser.js')


@pytest.mark.parametrize('mode', ['native', 'cancel-reject', 'cancel-hang'])
def test_cancel_closes_native_stalled_body_before_teardown(tmp_path, mode):
    before = {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    evidence = tmp_path / 'cancel-transport.json'
    result = subprocess.run(
        ['node', 'tests/domain_vt_cancel_transport_browser.js', mode, str(evidence)],
        cwd=ROOT, env=dict(os.environ), capture_output=True, text=True, timeout=25,
    )
    (tmp_path / 'stdout.txt').write_text(result.stdout)
    (tmp_path / 'stderr.txt').write_text(result.stderr)
    assert result.returncode == 0, result.stdout + result.stderr
    receipt = json.loads(evidence.read_text())
    assert receipt['passed'] and receipt['scope'] == 'native-chromium-cancel-transport'
    assert receipt['cancel_response_closed'] and receipt['cancel_request_failed']
    assert receipt['cancel_close_ms'] < 5500
    assert receipt['create_alive_after_retire']
    assert receipt['create_posts'] == receipt['cancel_posts'] == 1
    assert receipt['state']['published'] == ['old:pending', 'new:disabled']
    assert receipt['page_errors'] == []
    assert {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES} == before
