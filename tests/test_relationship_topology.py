"""Graph topology owns all admitted edges, not just the bounded display heap."""
import importlib
import subprocess
import sys


def test_topology_import_needs_no_http_or_provider():
    result = subprocess.run([sys.executable, '-c', '''
import sys
from http_api import relationship_topology
assert not set(sys.modules).intersection({"http_api.relationship_handlers", "vt_lookup", "http_server"})
'''], capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr


def test_component_cohesion_includes_internal_and_merged_edges():
    topology = importlib.import_module('http_api.relationship_topology')
    components = topology.Components(['a', 'b', 'c', 'd', 'e'])
    for edge in [('a', 'b', 30), ('c', 'd', 40), ('d', 'a', 50), ('b', 'c', 80)]:
        components.add(*edge)
    result = components.summaries({}, vt_enabled=False, short_token=str)
    assert [(row['ips'], row['cohesion']) for row in result] == [(['a', 'b', 'c', 'd'], 50), (['e'], None)]
    assert all(row['vt_summary'] is None for row in result)


def test_work_budget_counts_duplicates_before_scoring():
    topology = importlib.import_module('http_api.relationship_topology')
    stats = topology.PairStats()
    seen = []
    exhausted = topology.visit_candidates(
        {'owner:example': ['a', 'b', 'c'], 'local-domain:test': ['a', 'b']},
        bucket_max=10, overflow='skip', candidate_limit=10, work_limit=2,
        bounded_members=lambda key, ips, limit: (ips, False), stats=stats,
        score=lambda a, b: seen.append((a, b)))
    assert exhausted is None
    assert seen == [('a', 'b')]
    assert stats.candidate_work_limit_reached and not stats.candidate_limit_reached
    assert stats.candidate_enumeration_count == 2 and stats.deduped_candidate_count == 1
