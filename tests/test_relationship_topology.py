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


def test_duplicate_at_unique_limit_still_consumes_work_before_next_new_pair():
    topology = importlib.import_module('http_api.relationship_topology')
    stats = topology.PairStats()
    seen = []
    topology.visit_candidates(
        {'local-domain:one': ['c', 'b', 'a'], 'asn:two': ['a', 'b', 'd']},
        bucket_max=10, overflow='skip', candidate_limit=3, work_limit=5,
        bounded_members=lambda key, ips, limit: (ips, False), stats=stats,
        score=lambda a, b: seen.append((a, b)))
    assert seen == [('b', 'c'), ('a', 'c'), ('a', 'b')]
    assert stats.candidate_limit_reached and not stats.candidate_work_limit_reached
    assert stats.candidate_enumeration_count == 4 and stats.deduped_candidate_count == 1


def test_seen_neighbors_match_tuple_reference_across_overlapping_buckets():
    from itertools import combinations

    topology = importlib.import_module('http_api.relationship_topology')
    ips = [f'ip-{i:03}' for i in range(265)]
    buckets = {'asn:1': ips[::2], 'asn:2': ips[20:][::-1], 'asn:3': ips, 'asn:4': ips[::-1]}
    offers = [tuple(sorted(pair)) for members in buckets.values() for pair in combinations(members, 2)]
    expected = list(dict.fromkeys(offers))
    stats = topology.PairStats()
    seen = []
    topology.visit_candidates(
        buckets, bucket_max=len(ips), overflow='skip', candidate_limit=len(expected), work_limit=len(offers),
        bounded_members=lambda key, ips, limit: (ips, False), stats=stats,
        score=lambda a, b: seen.append((a, b)))
    assert seen == expected
    assert not stats.candidate_limit_reached and not stats.candidate_work_limit_reached
    assert stats.candidate_count == len(expected)
    assert stats.candidate_enumeration_count == len(offers)
    assert stats.deduped_candidate_count == len(offers) - len(expected)


def test_sparse_chain_does_not_allocate_a_dense_matrix():
    # Isolate tracemalloc from the suite's own allocations and tracing hooks.
    result = subprocess.run([sys.executable, '-c', '''
import tracemalloc
from http_api.relationship_topology import PairStats, visit_candidates

def peak(n):
    ips = [f'2001:db8::{i:04x}' for i in range(n)]
    buckets = {f'local-domain:{i:05}.test': ips[i:i + 2] for i in range(n - 1)}
    stats = PairStats()
    tracemalloc.start()
    visit_candidates(buckets, bucket_max=450, overflow='truncate', candidate_limit=500000,
                     work_limit=2000000, bounded_members=lambda key, ips, limit: (ips, False),
                     stats=stats, score=lambda a, b: None)
    used = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert stats.candidate_count == stats.candidate_enumeration_count == n - 1
    return used

small, large = peak(2500), peak(10000)
assert large < 6 * small, (small, large)  # 4x as many endpoints, with one neighbor each.
'''], capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr
