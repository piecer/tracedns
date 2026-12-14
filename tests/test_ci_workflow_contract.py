"""CI wiring regression checks (no GitHub service or credentials needed)."""
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SECURITY_FILES = (
    "test_ens_decoder.py", "test_ens_static_mapping.py", "test_ens_sha256_hmac_xor.py",
    "test_ens_authenticated_integration.py", "test_ens_distribution_watch.py", "test_ens_watch_rpc.py",
    "test_dht_protocol_regressions.py",
    "test_dht_monitor.py", "test_dht_state_regressions.py", "test_ip_removal_grace.py",
    "test_reappearance_suppression.py", "test_regex_safety.py", "test_ip_list_external_lookup_policy.py",
)


def test_development_dependencies_are_an_overlay_for_either_runtime():
    def packages(filename):
        return set(re.findall(r"^[ \t]*(\w[\w.-]*)", (ROOT / filename).read_text().lower(), re.MULTILINE))

    development = {"pytest", "pytest-cov", "coverage", "pyyaml", "python-dotenv"}
    tools = {"ruff", "pip-audit"}
    for filename in ("requirements.txt", "requirements-ens.txt"):
        assert packages(filename).isdisjoint(development | tools)
        assert "-r requirements-dev.txt" not in (ROOT / filename).read_text().splitlines()
    assert development <= packages("requirements-dev.txt")
    assert packages("requirements-dev.txt").isdisjoint(tools)
    assert "-c constraints.txt" in (ROOT / "requirements-dev.txt").read_text().splitlines()
    assert tools <= packages("requirements-ci.txt")
    for target, extra in (("install", []), ("install-dev", ["-r", "requirements-dev.txt"])):
        command = subprocess.check_output(["make", "--no-print-directory", "-n", target, "PYTHON=python3"],
                                          cwd=ROOT, text=True, timeout=10)
        assert command.split() == ["python3", "-m", "pip", "install", "-r", "requirements.txt", *extra]


def test_ci_tests_and_audits_use_the_same_profile_plus_development_dependencies():
    import yaml
    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]
    for name in ("unit", "dependency-audit", "relationship-coverage", "browser"):
        steps = jobs[name]["steps"]
        install, = [s for s in steps if "python -m venv .venv" in s.get("run", "")]
        assert "if" not in install
        commands = install["run"].splitlines()
        if name in ("unit", "dependency-audit"):
            assert jobs[name]["strategy"]["matrix"] == {"python": ["3.11", "3.12"], "profile": ["base", "ens"]}
            assert "requirement=requirements.txt" in commands
            assert "if [[ '${{ matrix.profile }}' == ens ]]; then requirement=requirements-ens.txt; fi" in commands
            profile = '"$requirement"'
        else:
            profile = "requirements-ens.txt"
        # Browser fixtures import pytest helpers too. Do not silently drop these
        # dependencies from the audited inventory when splitting the runtime.
        assert f".venv/bin/python -m pip install -r {profile} -r requirements-dev.txt" in commands
        assert "requirements-ci.txt" not in install["run"] or name == "dependency-audit"


def test_ci_security_regression_uses_existing_corpus_verbose():
    result = subprocess.run(["make", "-n", "security-regression", "PYTHON=python3"], cwd=ROOT,
                            capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
    assert "-m pytest -v -ra" in result.stdout
    assert set(re.findall(r"tests/(test_\w+\.py)", result.stdout)) == set(SECURITY_FILES)


def test_ci_workflow_has_fail_closed_jobs_and_exact_action_pins():
    import yaml
    data = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    triggers = data.get("on", data.get(True))  # YAML 1.1 treats 'on' as true.
    assert set(triggers) == {"pull_request", "push", "schedule", "workflow_dispatch"}
    assert triggers["push"]["branches"] == ["master"]
    assert data["permissions"] == {"contents": "read"}
    jobs = data["jobs"]
    assert set(jobs) == {"unit", "relationship-coverage", "lint", "browser", "dependency-audit", "required-checks"}
    for job in jobs.values():
        assert not job.get("continue-on-error")
        assert job["timeout-minutes"] > 0
        for step in job["steps"]:
            assert not step.get("continue-on-error")
            if "uses" in step:
                assert re.fullmatch(r"actions/[a-z-]+@[0-9a-f]{40}", step["uses"])
    assert jobs["unit"]["strategy"]["matrix"]["python"] == ["3.11", "3.12"]
    assert any(step.get("uses", "").startswith("actions/setup-node@") for step in jobs["unit"]["steps"])
    for name, command in (("unit", "make test"), ("lint", "make lint"), ("browser", "npm run test:e2e")):
        commands = "\n".join(step.get("run", "") for step in jobs[name]["steps"])
        assert f"loopback_only.sh {command}" in commands
    assert "loopback_only.sh make security-regression" in str(jobs["unit"])
    assert "--with-deps chromium" in str(jobs["browser"])
    assert "audit_environment.sh" in str(jobs["dependency-audit"])
    assert "if" not in jobs["dependency-audit"]
    assert "secrets." not in str(data)
    # A root .ci-tools venv is not Ruff's excluded .venv and pollutes make lint.
    assert 'venv .ci-tools' not in str(data)
    assert 'RUNNER_TEMP' in str(jobs["lint"])


def test_pr_fast_diagonal_and_full_profiles_remain_independently_guarded():
    import yaml
    job = yaml.safe_load((ROOT / '.github/workflows/ci.yml').read_text())['jobs']['unit']
    # Positive selection only: unknown event names and future profiles stay full.
    assert job.get('env', {}).get('FAST_ONLY') == (
        "${{ github.event_name == 'pull_request' && "
        "((matrix.python == '3.11' && matrix.profile == 'ens') || "
        "(matrix.python == '3.12' && matrix.profile == 'base')) }}")
    assert job['env'].get('PR_SPLIT') == (
        "${{ github.event_name == 'pull_request' && "
        "((matrix.python == '3.11' && matrix.profile == 'base') || "
        "(matrix.python == '3.12' && matrix.profile == 'ens')) }}")
    steps = job['steps']
    full, = [s for s in steps if 'make test ' in s.get('run', '')]
    fast, = [s for s in steps if 'make test-fast' in s.get('run', '')]
    concurrency, = [s for s in steps if 'make test-concurrency' in s.get('run', '')]
    integration, = [s for s in steps if 'make test-ci-integration' in s.get('run', '')]
    browser, = [s for s in steps if 'playwright install' in s.get('run', '')]
    corpus, = [s for s in steps if 'make security-regression' in s.get('run', '')]
    assert full['if'] == browser['if'] == "env.FAST_ONLY != 'true' && env.PR_SPLIT != 'true'"
    assert fast['if'] == "env.FAST_ONLY == 'true' || env.PR_SPLIT == 'true'"
    assert concurrency['if'] == integration['if'] == "env.PR_SPLIT == 'true'"
    assert steps.index(fast) < steps.index(concurrency) < steps.index(integration)
    assert 'if' not in corpus and steps.index(corpus) > max(steps.index(full), steps.index(integration))
    assert '--junitxml=artifacts/fast.xml' in fast['env']['PYTEST_ADDOPTS']
    assert 'make test-browser' not in str(steps)


def test_ci_retains_relationship_coverage_gate():
    import yaml
    data = yaml.safe_load((ROOT / '.github/workflows/ci.yml').read_text())
    jobs = data['jobs']
    assert 'relationship-coverage' in jobs, 'coverage needs an independent job budget'
    job = jobs['relationship-coverage']
    assert 'if' not in job and 'needs' not in job
    assert job['timeout-minutes'] == jobs['unit']['timeout-minutes'] == 35
    assert job['runs-on'] == jobs['unit']['runs-on'] == 'ubuntu-24.04'
    steps = job['steps']
    full, = [s for s in steps if 'make botnet-coverage ' in s.get('run', '')]
    pr, = [s for s in steps if 'make botnet-coverage-pr ' in s.get('run', '')]
    browser, = [s for s in steps if 'make test-browser ' in s.get('run', '')]
    assert full['if'] == "github.event_name != 'pull_request'"
    assert browser['if'] == pr['if'] == "github.event_name == 'pull_request'"
    install, = [s for s in steps if 'playwright install' in s.get('run', '')]
    assert 'if' not in install and steps.index(install) < steps.index(browser) < steps.index(pr)
    assert 'npm ci' in install['run']
    assert not any('make botnet-coverage' in s.get('run', '') for s in jobs['unit']['steps'])
    python = next(s for s in steps if s.get('uses', '').startswith('actions/setup-python@'))
    assert python['with']['python-version'] == '3.12'
    assert any(s.get('uses', '').startswith('actions/setup-node@') for s in steps)
    commands = '\n'.join(s.get('run', '') for s in steps)
    assert 'requirements-bootstrap.txt' in commands and 'requirements-ens.txt' in commands
    assert '.venv/bin/python -m pip check' in commands and '--with-deps chromium' in commands
    upload = next(s for s in steps if s.get('uses', '').startswith('actions/upload-artifact@'))
    assert upload['if'] == 'always()'
    assert upload['with']['name'] == 'relationship-coverage'
    assert upload['with']['path'] == 'artifacts/' and upload['with']['if-no-files-found'] == 'error'


def test_ci_pytest_steps_use_loopback_and_isolated_evidence():
    import yaml
    jobs = yaml.safe_load((ROOT / '.github/workflows/ci.yml').read_text())['jobs']
    lanes = {
        'unit': {'test-fast': 'fast', 'test-concurrency': 'concurrency', 'test-ci-integration': 'integration',
                 'test': 'unit', 'security-regression': 'security-regression', 'test-reliability': 'reliability'},
        'relationship-coverage': {'test-browser': 'pytest-browser', 'botnet-coverage-pr': 'pr-coverage',
                                  'botnet-coverage': 'coverage'},
    }
    for name, targets in lanes.items():
        steps = [step for step in jobs[name]['steps'] if 'make ' in step.get('run', '')]
        assert len(steps) == len(targets)
        for target, stem in targets.items():
            command = f'bash scripts/ci/loopback_only.sh make {target} '
            step, = [step for step in steps if step['run'].startswith(command)]
            if target == 'test-reliability':
                assert step['if'] == ("github.event_name != 'pull_request' && "
                                      "matrix.python == '3.12' && matrix.profile == 'ens'")
            if target not in ('test-fast', 'security-regression'):
                assert step['env']['UI_APP_EVIDENCE'] == f'artifacts/{stem}-local-ai-app'
                command += 'UI_APP_EVIDENCE="$UI_APP_EVIDENCE" '
            assert step['run'] == command + f'2>&1 | tee artifacts/{stem}.log'
            opts = '' if target == 'security-regression' else '-ra '
            assert step['env']['PYTEST_ADDOPTS'] == opts + f'--junitxml=artifacts/{stem}.xml'


def test_ci_summarizes_failed_pytest_jobs_before_unconditional_upload():
    import yaml
    jobs = yaml.safe_load((ROOT / '.github/workflows/ci.yml').read_text())['jobs']
    for name in ('unit', 'relationship-coverage'):
        summary, upload = jobs[name]['steps'][-2:]
        assert summary.get('if') == 'failure()'
        assert summary['run'] == '.venv/bin/python scripts/ci/failure_summary.py artifacts >> "$GITHUB_STEP_SUMMARY"'
        assert upload['if'] == 'always()' and upload['uses'].startswith('actions/upload-artifact@')
        assert upload['with']['path'] == 'artifacts/' and upload['with']['if-no-files-found'] == 'error'


def test_ci_required_gate_rejects_every_non_success_dependency(tmp_path):
    import json
    import os
    import yaml
    data = yaml.safe_load((ROOT / '.github/workflows/ci.yml').read_text())
    assert 'required-checks' in data['jobs'], 'all independent jobs need an always-run final gate'
    gate = data['jobs']['required-checks']
    expected = {'unit', 'relationship-coverage', 'lint', 'browser', 'dependency-audit'}
    assert set(gate['needs']) == expected and gate['if'] == 'always()'
    step, = gate['steps']
    assert step['env']['NEEDS_JSON'] == '${{ toJSON(needs) }}'
    good = {name: {'result': 'success'} for name in expected}
    probes = [('success', json.dumps(good), True)]
    for name in sorted(expected):
        for state in ('failure', 'cancelled', 'skipped', None, True):
            bad = {**good, name: {'result': state}}
            probes.append((f'{name}-{state}', json.dumps(bad), False))
        probes.append((f'missing-{name}', json.dumps({k: v for k, v in good.items() if k != name}), False))
    probes.extend((('unknown', json.dumps({**good, 'unknown': {'result': 'success'}}), False),
                   ('invalid-json', '{', False), ('null', 'null', False), ('list', '[]', False)))
    for label, raw, accepted in probes:
        result = subprocess.run(['bash', '-e', '-o', 'pipefail', '-c', step['run']],
                                cwd=tmp_path, env={'PATH': os.defpath, 'NEEDS_JSON': raw},
                                capture_output=True, text=True, timeout=10)
        assert (result.returncode == 0) is accepted, (label, result.stdout, result.stderr)
