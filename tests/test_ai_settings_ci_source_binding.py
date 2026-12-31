"""Bind all new CI scheduling/observation helpers into retained evidence."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys

from local_ai_privacy_diagnostics import settings_source_manifest


ROOT = Path(__file__).resolve().parents[1]


def test_settings_evidence_binds_ci_readiness_and_publication_helpers():
    required = {
        'static/domain_verify_view.js',
        'ui_target_identity.js',
        'ui_query_results.js',
        'static/relationship_map.js',
        'static/relationship_graph.js',
        'tests/ai_settings_readiness.py',
        'tests/test_ai_settings_readiness.py',
        'tests/test_privacy_slice_resume.py',
        'tests/ai_settings_stability.py',
        'tests/ai_settings_decoder_draft.cjs',
        'scripts/ci/reliability.py',
        'tests/ai_settings_privacy_refusal_browser.js',
        'tests/local_ai_publication_diagnostics.py',
        'tests/test_local_ai_publication_diagnostics.py',
        'tests/test_ai_settings_failure_boundaries.py',
        'tests/local_ai_app_fixture.py',
        'tests/test_ai_settings_ci_source_binding.py',
        'tests/test_local_ai_browser_readiness.py',
        'tests/local_ai_initial_admission_refusal.py',
        'tests/test_local_ai_initial_admission_refusal.py',
        'tests/test_local_ai_initial_admission_refusal_browser.py',
        'tests/test_ai_settings_load_readiness.py',
        'tests/test_ai_settings_readiness_requests.py',
        'tests/ai_settings_auth_recovery_browser.js',
        'tests/test_ai_settings_auth_recovery.py',
        'tests/test_ai_settings_auth_recovery_readiness.py',
        'tests/ai_settings_ui_fixture.py',
        'tests/test_ai_settings_body_retirement.py',
        'tests/ai_settings_load_refusal.py',
        'tests/ai_settings_load_refusal_browser.js',
        'tests/test_ai_settings_load_refusal.py',
        'tests/test_ai_settings_load_refusal_browser.py',
    }
    manifest = settings_source_manifest()
    assert required <= set(manifest), sorted(required - set(manifest))
    for name in required:
        data = (ROOT / name).read_bytes()
        assert manifest[name]['sha256'] == hashlib.sha256(data).hexdigest()
        assert manifest[name]['size'] == len(data)
        assert int(manifest[name]['mode'], 8) == (ROOT / name).stat().st_mode & 0o777


def test_canonical_settings_collection_excludes_unarranged_native_control(tmp_path):
    """Exercise pytest collection, without starting an app, browser or peer."""
    module = 'tests/test_ai_settings_application_browser.py'
    expected = {
        f'{module}::test_actual_ai_settings_application_browser[{scenario}]'
        for scenario in ('delivery-en', 'delivery-ko', 'decoder', 'auth-error',
                         'request-error', 'rate-error', 'uncertain', 'reconfigure')
    } | {
        f'{module}::test_actual_ai_settings_privacy_refusal_browser[{scenario}]'
        for scenario in ('initial', 'final', 'final-key')
    }
    env = os.environ.copy()
    # Do not inherit the parent's selection or overwrite its JUnit receipt.
    for name in ('AI_SETTINGS_NATIVE_SCHEDULE', 'PYTEST_ADDOPTS'):
        env.pop(name, None)
    env['PYTEST_DISABLE_PLUGIN_AUTOLOAD'] = '1'
    command = [sys.executable, '-m', 'pytest', '--collect-only', '-q',
               '--color=no', '-p', 'no:cacheprovider']
    result = subprocess.run(command + [module], cwd=ROOT, env=env,
                            capture_output=True, text=True, timeout=30)
    (tmp_path / 'default-collection.log').write_text(result.stdout + result.stderr)
    assert result.returncode == 0, result.stdout + result.stderr
    collected = [line.strip() for line in result.stdout.splitlines()
                 if line.startswith(module + '::')]
    assert expected <= set(collected), 'original success and strict-refusal cases must remain collected'
    assert f'{module}::test_actual_ai_settings_native_unarranged_control' not in collected, (
        'default canonical collection must not require unarranged native successful saves'
    )
    assert len(collected) == len(set(collected)), collected

    # The existing explicit diagnostic entry remains selectable, not deleted
    # along with the accidental default control. Collection never executes it.
    diagnostic = f'{module}::test_actual_ai_settings_application_browser[auth-error]'
    result = subprocess.run(command + [diagnostic], cwd=ROOT,
                            env={**env, 'AI_SETTINGS_NATIVE_SCHEDULE': '1'},
                            capture_output=True, text=True, timeout=30)
    (tmp_path / 'native-diagnostic-collection.log').write_text(result.stdout + result.stderr)
    assert result.returncode == 0, result.stdout + result.stderr
    assert [line.strip() for line in result.stdout.splitlines()
            if line.startswith(module + '::')] == [diagnostic]


def test_request_failure_evidence_binds_lifecycle_and_actual_helper_sources():
    # Explicit names only: no caller files, repository-wide scan, or generated
    # artifact discovery. Include the target's real fixture/import chain.
    required = {
        'tests/local_ai_request_diagnostics.py',
        'tests/test_local_ai_request_diagnostics.py',
        'tests/test_ai_settings_round2_lifecycle.py',
        'tests/test_ai_settings_ci_source_binding.py',
        'tests/test_ai_settings_api.py',
        'tests/test_ai_settings_failure_boundaries.py',
        'tests/test_ai_settings_failure_recovery.py',
        'tests/test_http_auth_integration.py',
        'tests/test_local_ai_application.py',
        'tests/test_local_ai_live_settings.py',
        'tests/test_local_ai_service.py',
        'tests/test_local_ai_provider.py',
        'tests/test_stage3_core_runtime.py',
        'tests/local_ai_error_diagnostics.py',
        'tests/local_ai_store_diagnostics.py',
        'tests/local_ai_privacy_diagnostics.py',
        'security/http.py',
        'security/store.py',
    }
    manifest = settings_source_manifest()
    assert required <= set(manifest), sorted(required - set(manifest))
    for name in required:
        path = ROOT / name
        data = path.read_bytes()
        assert manifest[name] == {
            'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data),
            'mode': oct(path.stat().st_mode & 0o777),
        }


def test_passive_lifecycle_collection_preserves_every_original_parameter_id(tmp_path):
    module = 'tests/test_ai_settings_round2_lifecycle.py'
    target = module + '::test_rejected_started_fault_recovers_same_user_and_original_error'
    expected = [target + f'[{after}-{boundary}]'
                for after in ('False', 'True')
                for boundary in ('task', 'lease', 'finish', 'drain')]
    env = os.environ.copy()
    env.pop('PYTEST_ADDOPTS', None)
    env['PYTEST_DISABLE_PLUGIN_AUTOLOAD'] = '1'
    command = [sys.executable, '-m', 'pytest', '--collect-only', '-q',
               '--color=no', '-p', 'no:cacheprovider', target]
    result = subprocess.run(command, cwd=ROOT, env=env,
                            capture_output=True, text=True, timeout=30)
    (tmp_path / 'passive-lifecycle-collection.log').write_text(result.stdout + result.stderr)
    assert result.returncode == 0, result.stdout + result.stderr
    collected = [line.strip() for line in result.stdout.splitlines()
                 if line.startswith(module + '::')]
    assert collected == expected, 'decorating must not alter fixture binding, parameter order or IDs'
    assert len(collected) == len(set(collected))
