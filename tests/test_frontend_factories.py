"""Run actual frontend factories without a browser or source-slicing seams."""
from html.parser import HTMLParser
from pathlib import Path
import subprocess

import pytest

from scripts.check_maintainability import is_synchronous_classic

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize('module', [
    'delivery_health', 'ai_settings', 'history_view', 'domain_verify_view',
    'ui_target_identity', 'ui_query_results', 'relationship_map', 'relationship_graph',
])
def test_frontend_factory(module):
    result = subprocess.run(['node', '--test', f'tests/test_{module}_factory.js'],
                            cwd=ROOT, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr


def test_factory_definition_script_load_order():
    class Scripts(HTMLParser):
        def __init__(self):
            super().__init__()
            self.scripts = []

        def handle_starttag(self, tag, attrs):
            if tag == 'script':
                self.scripts.append(dict(attrs))

    parser = Scripts()
    parser.feed((ROOT / 'dns_frontend.html').read_text())
    paths = [script.get('src') for script in parser.scripts]
    for path in ('/delivery_health.js', '/ai_settings.js', '/static/history_view.js', '/static/domain_verify_view.js',
                 '/ui_target_identity.js', '/ui_query_results.js', '/static/query_history.js',
                 '/static/relationship_map.js', '/static/relationship_graph.js'):
        assert paths.count(path) == 1
        assert paths.index('/auth_frontend.js') < paths.index(path) < paths.index('/dns_frontend.js')
        script = parser.scripts[paths.index(path)]
        assert is_synchronous_classic(script), path
