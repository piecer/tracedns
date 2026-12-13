"""Two independent real-clock samples, not a rerun of failed tests."""
import os
from pathlib import Path
import subprocess
import sys


CASES = (
    'tests/test_privacy_slice_resume.py',
    'tests/test_ai_settings_load_refusal.py::test_native_load_refuses_expired_walk_without_writes',
    'tests/test_ai_settings_readiness.py::test_real_http_committed_settings_strict_slice_refusal',
    'tests/test_ai_settings_application_browser.py::test_actual_ai_settings_application_browser[auth-error]',
)


def main():
    evidence = Path(os.environ.get('UI_APP_EVIDENCE', 'artifacts/reliability-local-ai-app'))
    # Specify the output on the command line so the second round cannot
    # overwrite the first report inherited through CI's PYTEST_ADDOPTS.
    for index, report in enumerate(('reliability.xml', 'reliability-2.xml'), 1):
        env = dict(os.environ, UI_APP_EVIDENCE=str(evidence / f'round-{index}'), AI_SETTINGS_NATIVE_SCHEDULE='1')
        sustained = ['tests/ai_settings_stability.py'] if index == 2 else []
        print(f'Reliability sample {index}/2', flush=True)
        result = subprocess.run([sys.executable, '-m', 'pytest', '-q',
                                 f'--junitxml=artifacts/{report}', *CASES, *sustained], env=env)
        if result.returncode:
            return result.returncode
    return 0


if __name__ == '__main__':
    sys.exit(main())
