"""Exercise the actual Make test selections and coverage gates."""
import os
from pathlib import Path
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]
RELATIONSHIP = ("http_api/relationship_handlers.py", "http_api/relationship_scoring.py",
                "http_api/relationship_topology.py")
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


def test_one_full_branch_run_feeds_two_independent_coverage_floors():
    command = recipe("botnet-coverage")
    modules = ",".join(file[:-3].replace("/", ".") for file in RELATIONSHIP + HISTORY_SECURITY)
    assert command.count("-m pytest") == 1
    assert f"coverage run --branch --source={modules} -m pytest -q tests;" in command
    for files in (RELATIONSHIP, HISTORY_SECURITY):
        assert f"coverage report --fail-under=80 {' '.join(files)}" in command


@pytest.mark.parametrize("uncovered", [None, "http_api/relationship_scoring.py", "http_api/relationship_topology.py",
                                       "history_manager.py", "monitor/ip_history.py"])
def test_real_coverage_target_fails_either_floor_and_cleans_up(tmp_path, uncovered):
    # Tiny synthetic packages exercise the canonical shell, not the repository suite.
    (tmp_path / "Makefile").write_bytes((ROOT / "Makefile").read_bytes())
    for package in ("http_api", "monitor", "security", "tests"):
        (tmp_path / package).mkdir()
        (tmp_path / package / "__init__.py").touch()
    imports = []
    for file in RELATIONSHIP + HISTORY_SECURITY:
        imports.append("import " + file[:-3].replace("/", "."))
        body = "def missed():\n" + "    value = 1\n" * 8 if file == uncovered else "value = 1\n"
        (tmp_path / file).write_text(body)
    (tmp_path / "tests/test_probe.py").write_text("\n".join(imports) + "\ndef test_probe(): pass\n")
    env = {"PATH": os.defpath, "HOME": str(tmp_path), "TMPDIR": str(tmp_path), "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}
    result = subprocess.run(["make", "botnet-coverage", f"PYTHON={sys.executable}"], env=env,
                            cwd=tmp_path, capture_output=True, text=True, timeout=30)
    output = result.stdout + result.stderr
    assert "1 passed" in output, output
    if uncovered:
        assert result.returncode != 0 and "Coverage failure" in output and uncovered in output, output
    else:
        assert result.returncode == 0, output
        assert all(file in output for file in RELATIONSHIP + HISTORY_SECURITY)
    assert not (tmp_path / ".coverage.botnet").exists()
