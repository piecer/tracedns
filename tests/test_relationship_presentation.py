"""Relationship display values and the handler's late-bound presentation hooks."""
from copy import deepcopy
from pathlib import Path
import subprocess
import sys

import pytest

from http_api import relationship_handlers as rh


def test_presentation_runs_without_http_scoring_or_providers():
    code = '''
import sys

class NoAdapters:
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split('.')[0] in {'http_api', 'http_api_handlers', 'http_server', 'vt_lookup', 'local_ai'}:
            raise AssertionError(fullname)

sys.meta_path.insert(0, NoAdapters())
from tracedns import relationship_presentation as presentation

assert presentation._build_relationship_graph([], [], {})['edges'] == []
result = presentation._build_relationship_insights(
    {'clusters': [{'size': 3, 'top_jarm': [['token', 3]]}]},
    short_token=lambda value, *, head, tail: f'{value}:{head}:{tail}',
)
assert result['hints'][0]['detail'] == '3 cluster-IP observations share JARM token:10:6.'
'''
    result = subprocess.run(
        [sys.executable, '-B', '-S', '-c', code], cwd=Path(__file__).resolve().parents[1],
        capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize('package', ['tracedns/__init__.py', '__init__.py'])
def test_handler_reexports_graph_and_counter_in_both_package_layouts(package):
    # Load the legacy root package even when the checkout directory has another name.
    code = '''
import importlib.util
import sys

spec = importlib.util.spec_from_file_location('tracedns', sys.argv[1])
pkg = sys.modules['tracedns'] = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pkg)
from http_api import relationship_handlers as rh

prefix = 'tracedns.' if sys.argv[1] == '__init__.py' else ''
leaf = importlib.import_module(prefix + 'tracedns.relationship_presentation')
assert rh._top_counter is leaf._top_counter
assert rh._build_relationship_graph is leaf._build_relationship_graph
assert rh._build_relationship_insights({})['hints'] == []
'''
    result = subprocess.run(
        [sys.executable, '-B', '-S', '-c', code, package], cwd=Path(__file__).resolve().parents[1],
        capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0, result.stderr


def test_graph_preserves_selection_order_score_fallback_and_evidence_identity():
    pairs = [
        {'a': '', 'b': 'b'},
        {'a': 'b', 'b': 'a', 'score': 91, 'relationship_strength': '54', 'evidence': [{'type': 'same_asn'}]},
        {'a': 'c', 'b': 'd'},  # Does not fit; the next pair still does.
        {'a': 'c', 'b': 'a', 'score': '21', 'relationship_strength': 0},
        {'a': 'b', 'b': 'c'},
    ]
    clusters = [{'ips': ['a']}, None, {'ips': ['a', 'b']}]
    features = {'a': {'country': 'KR', 'asn': 64500, 'csp_label': 'Cloud'}}
    before = deepcopy((pairs, clusters, features))
    graph = rh._build_relationship_graph(pairs, clusters, features, edge_limit=2, node_limit=3)
    assert graph == {
        'nodes': [
            {'id': 'a', 'label': 'a', 'country': 'KR', 'asn': '64500', 'csp': 'Cloud', 'cluster_idx': 3, 'degree': 2},
            {'id': 'b', 'label': 'b', 'country': '-', 'asn': '-', 'csp': '', 'cluster_idx': 3, 'degree': 1},
            {'id': 'c', 'label': 'c', 'country': '-', 'asn': '-', 'csp': '', 'cluster_idx': 0, 'degree': 1},
        ],
        'edges': [
            {'id': 'e0', 'source': 'b', 'target': 'a', 'score': 54, 'relationship_strength': 54,
             'legacy_score': 91, 'evidence': [{'type': 'same_asn'}], 'same_cluster': True},
            {'id': 'e1', 'source': 'c', 'target': 'a', 'score': 21, 'relationship_strength': 21,
             'legacy_score': 21, 'evidence': [], 'same_cluster': False},
        ],
        'node_count': 3, 'edge_count': 2, 'total_pair_count': 5, 'node_limit': 3, 'edge_limit': 2,
    }
    assert graph['edges'][0]['evidence'] is pairs[1]['evidence']
    assert (pairs, clusters, features) == before


def test_graph_keeps_legacy_first_edge_even_with_zero_limits():
    pairs = [{'a': 'a', 'b': 'b'}, {'a': 'a', 'b': 'c'}]
    graph = rh._build_relationship_graph(pairs, [], {}, edge_limit=0, node_limit=0)
    assert (graph['edge_count'], graph['node_count']) == (1, 2)
    empty = rh._build_relationship_graph([], [], {})
    assert (empty['edge_limit'], empty['node_limit']) == (600, 400)


def test_insights_preserve_cluster_filtering_ties_and_hint_order():
    token = '0123456789-middle-abcdef'
    payload = {
        'clusters': [
            None, {'size': 1, 'top_cert': [['ignored', 99]]},
            {'size': '3', 'cohesion': '65', 'top_cert': [('z', 2)], 'top_jarm': [[token, 3]]},
            {'size': 3, 'cohesion': 75, 'top_cert': [['a', 2], ['ignored', 9]]},
            {'size': 2, 'cohesion': 'bad', 'top_cert': [['-', 3]], 'top_network': ['bad']},
        ],
        'valid_count': 8, 'pair_count': '2', 'top_pairs': 2,
    }
    before = deepcopy(payload)
    assert rh._build_relationship_insights(payload) == {
        'hints': [
            {'level': 'mid', 'title': 'Multi-cluster Layout', 'source': 'Cluster', 'signal': 'cluster_count',
             'detail': '3 clusters were identified, suggesting segmented infrastructure.'},
            {'level': 'high', 'title': 'High Cohesion Cluster', 'source': 'Cluster', 'signal': 'cohesion',
             'detail': '2 cluster(s) show cohesion ≥ 65.'},
            {'level': 'high', 'title': 'Cluster JARM Reuse', 'source': 'Cluster', 'signal': 'jarm',
             'detail': '3 cluster-IP observations share JARM 0123456789..abcdef.'},
            {'level': 'mid', 'title': 'Cluster Certificate Reuse', 'source': 'Cluster', 'signal': 'cert_sha256',
             'detail': '2 cluster-IP observations share cert a.'},
            {'level': 'info', 'title': 'Pair Result Limit Hit', 'source': 'Cluster', 'signal': 'top_pairs',
             'detail': 'Returned pairs reached the configured Top pairs limit (2).'},
        ],
        'characteristics': {
            'cluster_count': 3, 'pair_count': 2, 'largest_cluster_size': 3, 'largest_cluster_ratio': 0.375,
            'average_cohesion': 70.0, 'high_cohesion_clusters': 2, 'high_malicious_clusters': 0,
            'top_cluster_network': {'key': '', 'count': 0}, 'top_cluster_jarm': {'key': token, 'count': 3},
            'top_cluster_cert': {'key': 'a', 'count': 2},
        },
    }
    assert payload == before
    with pytest.raises(ValueError):
        rh._build_relationship_insights({'clusters': [{'size': 'bad'}]})


def test_insights_resolve_handler_helpers_at_each_use(monkeypatch):
    calls = []
    original = rh._top_counter

    def first(counter):
        calls.append(counter)
        monkeypatch.setattr(rh, '_top_counter', lambda counts: {'key': 'patched', 'count': 3})
        return original(counter)

    def format_jarm(value, *, head, tail):
        calls.append((value, head, tail))
        monkeypatch.setattr(rh, '_short_token', lambda value, *, head, tail: 'second')
        return 'first'

    monkeypatch.setattr(rh, '_top_counter', first)
    monkeypatch.setattr(rh, '_short_token', format_jarm)
    result = rh._build_relationship_insights({})
    assert calls == [{}, ('patched', 10, 6)]
    assert [hint['detail'] for hint in result['hints']] == [
        '3 cluster-IP observations share JARM first.',
        '3 cluster-IP observations share cert second.',
    ]


def test_handler_looks_up_both_builders_when_assembling_response(monkeypatch):
    handler = rh._CapturingRelationshipHandler({'ips': ['192.0.2.1'], 'include_vt': False})

    def insights(payload):
        def graph(pairs, clusters, features):
            assert pairs is payload['pairs']
            assert clusters is payload['clusters']
            assert features is payload['ip_features']
            return {'custom': True}

        monkeypatch.setattr(rh, '_build_relationship_graph', graph)
        return {'hints': ['hint'], 'characteristics': {'custom': True}}

    monkeypatch.setattr(rh, '_build_relationship_insights', insights)
    rh.handle_ip_relationship_analysis(handler)
    assert handler.response['insights'] == ['hint']
    assert handler.response['characteristics'] == {'custom': True}
    assert handler.response['graph'] == {'custom': True}
