"""The stability lane samples independent fixtures, never retries a failure."""
import os
from pathlib import Path
import subprocess
import sys
import xml.etree.ElementTree as ET

import pytest


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize('fail_at', [1, 2, None])
def test_bounded_reliability_keeps_each_round_and_stops_on_failure(tmp_path, fail_at):
    script = ROOT / 'scripts/ci/reliability.py'
    assert script.is_file(), 'missing bounded reliability runner'
    # Launch the actual CLI against a tiny, isolated pytest tree. The second
    # round must be a fresh interpreter; a passing retry cannot mask the first.
    tests = tmp_path / 'tests'
    tests.mkdir()
    (tests / 'test_ai_settings_application_browser.py').write_text('''import os, pytest
from pathlib import Path

@pytest.mark.parametrize('case', ['auth-error', 'unselected'])
def test_actual_ai_settings_application_browser(case):
    assert case == 'auth-error' and os.environ.get('AI_SETTINGS_NATIVE_SCHEDULE') == '1'
    (Path(os.environ['UI_APP_EVIDENCE']) / 'native').touch(exist_ok=False)
''')
    (tests / 'ai_settings_stability.py').write_text('''import os
from pathlib import Path

def test_sustained_settings_under_contention():
    path = Path(os.environ['UI_APP_EVIDENCE'])
    assert path.name == 'round-2'
    (path / 'sustained').touch(exist_ok=False)
''')
    for module, name in [('privacy_slice_resume', 'test_pause'),
                         ('ai_settings_load_refusal', 'test_native_load_refuses_expired_walk_without_writes'),
                         ('ai_settings_readiness', 'test_real_http_committed_settings_strict_slice_refusal')]:
        (tests / f'test_{module}.py').write_text(f'''from pathlib import Path
import os

def {name}():
    path = Path(os.environ["UI_APP_EVIDENCE"])
    path.mkdir(exist_ok=True, parents=True)
    with (path / "{module}").open("x") as f:
        f.write(str(os.getpid()))
    assert path.name != "round-{fail_at}"
''')
    env = dict(os.environ, PYTEST_DISABLE_PLUGIN_AUTOLOAD='1',
               PYTEST_ADDOPTS='-ra --junitxml=artifacts/reliability.xml',
               UI_APP_EVIDENCE='artifacts/reliability-local-ai-app')
    result = subprocess.run([sys.executable, str(script)], cwd=tmp_path, env=env,
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == int(fail_at is not None), result.stdout + result.stderr
    reports = sorted((tmp_path / 'artifacts').glob('*.xml'))
    assert [p.name for p in reports] == sorted(['reliability.xml', 'reliability-2.xml'][:fail_at])
    pids = set()
    for i in range(1, len(reports) + 1):
        path = tmp_path / 'artifacts/reliability-local-ai-app' / f'round-{i}'
        assert (path / 'native').is_file()
        assert (path / 'sustained').is_file() == (i == 2)
        assert len(list(path.iterdir())) == 3 + i
        pids.add((path / 'privacy_slice_resume').read_text())
        xml = tmp_path / 'artifacts' / ('reliability.xml' if i == 1 else 'reliability-2.xml')
        suite = ET.parse(xml).find('testsuite')
        assert suite is not None and suite.get('tests') == str(3 + i)
        assert suite.get('failures') == ('3' if i == fail_at else '0')
    assert len(pids) == len(reports)
