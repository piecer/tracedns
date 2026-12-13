"""Exercise the actual Make test selections and coverage gates."""
import os
from pathlib import Path
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]
RELATIONSHIP = ("http_api/relationship_handlers.py", "http_api/relationship_scoring.py",
                "http_api/relationship_topology.py", "tracedns/relationship_presentation.py")
HISTORY_SECURITY = ("history_manager.py", "monitor/ip_history.py", "security/store.py", "security/http.py")


def recipe(target):
    return subprocess.check_output(
        ["make", "--no-print-directory", "-n", target, "PYTHON=python3"],
        cwd=ROOT, text=True, timeout=10,
    )


def test_fast_files_and_integration_remainder_leave_the_plain_suite_exhaustive():
    pytest = ["python3", "-m", "pytest", "-q"]
    assert recipe("test").split() == [*pytest, "tests"]
    fast = recipe("test-fast").split()
    assert fast[:len(pytest)] == pytest
    files = fast[len(pytest):]
    assert len(files) == len(set(files))
    assert {"tests/test_access_policy.py", "tests/test_history_retention.py", "tests/test_request_limits.py"} <= set(files)
    for file in files:
        assert Path(file).match("tests/test_*.py") and (ROOT / file).is_file()
        assert not any(word in file for word in ("browser", "integration", "frontend", "instrumentation"))
    # New files default to the remainder, not an implicit opt-out from testing.
    assert recipe("test-integration").split() == [*pytest, "tests", *[f"--ignore={file}" for file in files]]


def test_pr_pytest_lanes_partition_the_actual_full_collection():
    import re
    import shlex

    def collect(target):
        args = shlex.split(recipe(target).splitlines()[-1])
        assert args[:4] == ["python3", "-m", "pytest", "-q"]
        # Never run tests recursively or overwrite the outer lane's JUnit XML.
        env = {k: v for k, v in os.environ.items() if k != "PYTEST_ADDOPTS"}
        result = subprocess.run(
            [sys.executable, *args[1:], "--collect-only", "--color=no", "-p", "no:cacheprovider"],
            cwd=ROOT, env=env, capture_output=True, text=True, timeout=90,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        ids = [line for line in result.stdout.splitlines() if line.startswith("tests/") and "::" in line]
        assert ids and len(ids) == len(set(ids)), target
        assert re.search(rf"^{len(ids)}(?:/\d+)? tests? collected", result.stdout, re.MULTILINE), result.stdout[-500:]
        return set(ids)

    browser = collect("test-browser")
    concurrency = collect("test-concurrency")
    # Include indirect callers and only the real Chromium cases in mixed modules.
    assert {item.split("::")[-1].split("[")[0] for item in browser} == {
        "test_actual_ai_settings_application_browser", "test_actual_ai_settings_privacy_refusal_browser",
        "test_ai_settings_auth_recovery", "test_ai_settings_body_observer_drains_before_retirement",
        "test_decoder_waits_for_catalog_application", "test_decoder_success_path_reports_the_real_failed_envelope",
        "test_actual_ai_settings_load_refusal_browser", "test_ai_settings_component",
        "test_real_producer_browser_render_and_download", "test_actual_browser_progress_path",
        "test_actual_domain_verify_browser_progress_and_add_before_vt",
        "test_cancel_closes_native_stalled_body_before_teardown", "test_frontend_prepared_views",
        "test_application_browser", "test_initial_decoder_privacy_refusal_browser", "test_local_ai_panel",
        "test_dashboard_input_and_unattended_refresh_in_chromium", "test_browser_button_reaches_real_https_sink",
    }
    assert {"tests/test_privacy_slice_resume.py", "tests/test_http_concurrency.py",
            "tests/test_lookup_wakeup_progress.py", "tests/test_signal_retirement_schedule.py"} <= {
        item.partition("::")[0] for item in concurrency
    }
    remainder = collect("test-ci-integration")
    assert any(item.startswith("tests/test_ci_test_targets.py::") for item in remainder)
    lanes = (collect("test-fast"), concurrency, remainder, browser)
    full = collect("test")
    assert set.union(*lanes) == full
    assert sum(map(len, lanes)) == len(full), "PR selectors must be disjoint, including mixed-module cases"


def test_one_full_branch_run_feeds_two_independent_coverage_floors():
    command = recipe("botnet-coverage")
    modules = ",".join(file[:-3].replace("/", ".") for file in RELATIONSHIP + HISTORY_SECURITY)
    assert command.count("-m pytest") == 1
    assert f"coverage run --branch --source={modules} -m pytest -q tests;" in command
    for files in (RELATIONSHIP, HISTORY_SECURITY):
        assert f"coverage report --fail-under=80 {' '.join(files)}" in command


def test_pr_coverage_excludes_only_the_dedicated_browser_selection():
    browser = recipe("test-browser").splitlines()[-1].split()[4:]
    exclude = " ".join(f"--deselect={item}" for item in browser)
    assert browser and recipe("botnet-coverage-pr") == recipe("botnet-coverage").replace(
        "-m pytest -q tests;", f"-m pytest -q tests {exclude};"
    )


def test_reliability_delegates_once_to_the_bounded_runner():
    assert recipe("test-reliability").split() == ["python3", "scripts/ci/reliability.py"]


@pytest.mark.parametrize("target", ["botnet-coverage", "botnet-coverage-pr"])
@pytest.mark.parametrize("uncovered", [None, "http_api/relationship_scoring.py", "http_api/relationship_topology.py",
                                       "tracedns/relationship_presentation.py", "history_manager.py", "monitor/ip_history.py"])
def test_real_coverage_target_fails_either_floor_and_cleans_up(tmp_path, uncovered, target):
    # Tiny synthetic packages exercise the canonical shell, not the repository suite.
    (tmp_path / "Makefile").write_bytes((ROOT / "Makefile").read_bytes())
    for package in ("http_api", "tracedns", "monitor", "security", "tests"):
        (tmp_path / package).mkdir()
        (tmp_path / package / "__init__.py").touch()
    imports = []
    for file in RELATIONSHIP + HISTORY_SECURITY:
        imports.append("import " + file[:-3].replace("/", "."))
        body = "def missed():\n" + "    value = 1\n" * 8 if file == uncovered else "value = 1\n"
        (tmp_path / file).write_text(body)
    (tmp_path / "tests/test_probe.py").write_text("\n".join(imports) + "\ndef test_probe(): pass\n")
    env = {"PATH": os.defpath, "HOME": str(tmp_path), "TMPDIR": str(tmp_path), "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}
    result = subprocess.run(["make", target, f"PYTHON={sys.executable}"], env=env,
                            cwd=tmp_path, capture_output=True, text=True, timeout=30)
    output = result.stdout + result.stderr
    assert "1 passed" in output, output
    if uncovered:
        assert result.returncode != 0 and "Coverage failure" in output and uncovered in output, output
    else:
        assert result.returncode == 0, output
        assert all(file in output for file in RELATIONSHIP + HISTORY_SECURITY)
    assert not (tmp_path / ".coverage.botnet").exists()
