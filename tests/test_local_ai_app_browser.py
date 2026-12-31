"""Focused Chromium acceptance through real authenticated local-AI app routes."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

import pytest

from local_ai_app_fixture import application

ROOT = Path(__file__).resolve().parents[1]
CASES = ["delivery", "decoder", "pair", "refusal", "manual-check", "result-order",
         "unavailable", "stopped", "unsettled", "disabled", "audit-pending", "audit-failed",
         "cancel", "auth-retirement", "decoder-fences", "decoder-A", "decoder-ko", "delayed-create", "delayed-create-navigation",
         "provider-failed", "source-exclusions", "source-retirement-after-success",
         "failed-rerun-retains-history", "privacy-busy-rerun-retains-history", "same-source-eviction-create-404", "decoder-max-excerpt",
         "review-manual-preview-save", "review-delivery-missing", "review-delivery-wrong-citation",
         "review-decoder-coverage", "review-decoder-null-model"]

# Closed acceptance preconditions, not a native-availability repair. Native
# refusal/status cases never install readiness; accepted-prefix cases release
# the same live callbacks at their explicit browser result boundary.
CASE_SCHEDULES = {
    'delivery': 'controlled',
    'decoder': 'accepted-prefix',
    'pair': 'controlled',
    'refusal': 'native',
    'manual-check': 'controlled',
    'result-order': 'controlled',
    'unavailable': 'native',
    'stopped': 'native',
    'unsettled': 'native',
    'disabled': 'native',
    'audit-pending': 'controlled',
    'audit-failed': 'controlled',
    'cancel': 'controlled',
    'auth-retirement': 'accepted-prefix',
    'decoder-fences': 'controlled',
    'decoder-A': 'controlled',
    'decoder-ko': 'controlled',
    'delayed-create': 'controlled',
    'delayed-create-navigation': 'controlled',
    'provider-failed': 'controlled',
    'source-exclusions': 'native',
    'source-retirement-after-success': 'accepted-prefix',
    'failed-rerun-retains-history': 'controlled',
    'privacy-busy-rerun-retains-history': 'controlled',
    'same-source-eviction-create-404': 'accepted-prefix',
    'decoder-max-excerpt': 'controlled',
    'review-manual-preview-save': 'accepted-prefix',
    'review-delivery-missing': 'controlled',
    'review-delivery-wrong-citation': 'controlled',
    'review-decoder-coverage': 'controlled',
    'review-decoder-null-model': 'controlled',
}


def source_manifest():
    paths = [ROOT / name for name in ("dns_frontend.html", "dns_frontend.js", "dns_frontend.css",
             "auth_frontend.js", "delivery_health.js", "static/history_view.js", "static/domain_verify_view.js",
             "ui_target_identity.js",
             "ui_query_results.js",
             "static/relationship_map.js",
             "static/relationship_graph.js",
             "ai_settings.js", "domain_verify_vt.js",
             "local_ai_frontend.js", "local_ai_frontend.css", "http_server.py",
             "http_api_handlers.py", "tests/local_ai_app_fixture.py", "tests/local_ai_app_browser.js",
             "tests/test_local_ai_app_browser.py", "tests/test_local_ai_browser_readiness.py",
             "tests/local_ai_initial_admission_refusal.py", "tests/test_local_ai_initial_admission_refusal.py",
             "tests/test_local_ai_initial_admission_refusal_browser.py",
             "tests/test_local_ai_sources.py",
             "tests/test_local_ai_provider.py", "tests/test_stage3_core_runtime.py",
             "tests/local_ai_error_diagnostics.py", "tests/local_ai_privacy_diagnostics.py",
             "tests/local_ai_store_diagnostics.py")]
    for directory in ("local_ai", "http_api", "security", "monitor", "tracedns"):
        paths.extend((ROOT / directory).glob("*.py"))
    return {str(p.relative_to(ROOT)): {"sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
            "size": p.stat().st_size, "mode": oct(p.stat().st_mode & 0o777)} for p in sorted(set(paths))}


@pytest.mark.parametrize("case", CASES)
def test_application_browser(tmp_path, monkeypatch, case):
    schedule = CASE_SCHEDULES[case]
    assert schedule in ('controlled', 'accepted-prefix', 'native'), 'unknown browser schedule'
    if case == "same-source-eviction-create-404":
        from http_api import relationship_handlers as rh
        assert rh._IP_REL_JOB_MAX_TERMINAL == 32
        assert rh._IP_REL_JOB_MAX_RESULT_BYTES == 64 * 1024 * 1024
        assert rh._IP_REL_JOB_TTL_SECONDS == 3600
    output = Path(os.environ.get("UI_APP_EVIDENCE", str(tmp_path / "evidence"))) / case
    output.mkdir(parents=True, exist_ok=False)
    before = source_manifest()
    (output / "sources.json").write_text(json.dumps(before, indent=2))
    app = None
    primary = None
    try:
        with application(tmp_path / "app", monkeypatch, enabled=case != 'disabled',
                         history_schedule=schedule != 'native') as app:
            command = ["node", str(ROOT / "tests/local_ai_app_browser.js"),
                       app.origin, app.control, str(output), case, schedule]
            result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=100)
            (output / "stdout.txt").write_text(result.stdout)
            (output / "stderr.txt").write_text(result.stderr)
            (output / "execution.json").write_text(json.dumps({"command": command, "returncode": result.returncode,
                "schedule": schedule,
                "scope": "Real authenticated HTTP/service/engine/producers; controlled native peer, no model"}, indent=2))
            (output / "server.json").write_text(json.dumps(app.snapshot(), indent=2))
            # Make a nonzero browser result the primary failure before fixture
            # cleanup, just as a subprocess timeout already is.
            assert result.returncode == 0, result.stdout + result.stderr
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            if app is not None:
                (output / "cleanup.json").write_text(json.dumps(app.cleanup, indent=2))
            assert source_manifest() == before, "executed source must remain frozen"
        except BaseException as error:
            if primary is None:
                raise
            note = getattr(primary, 'add_note', None)
            if note is not None:
                note('secondary browser evidence failure: ' + type(error).__name__)
