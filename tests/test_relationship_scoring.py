"""Characterize scoring outputs and enforce the dependency-free import boundary."""
import copy
import importlib
import subprocess
import sys
from pathlib import Path

import pytest


@pytest.fixture(params=['http_api.relationship_handlers', 'http_api.relationship_scoring'])
def scoring(request):
    return importlib.import_module(request.param)


def test_scoring_helpers_preserve_legacy_values(scoring):
    assert scoring._ipv4_prefix24('192.000.2.1') == '192.000.2.0/24'
    assert scoring._ipv4_prefix24('not.an.ip.value') == 'not.an.ip.0/24'
    assert scoring._ipv4_prefix24('2001:db8::1') is None
    assert scoring._ipv4_prefix24('1.2.3') is None
    for value in (None, '', ' - ', 'N/A', 'unknown', 'none', 'null', 'other/unknown'):
        assert scoring._is_missing_feature_value(value)
    assert not scoring._is_missing_feature_value('other')
    assert scoring._is_missing_feature_value('other', csp=True)
    assert scoring._normalize_hash(' AB12 ', expected_length=4) == 'ab12'
    assert scoring._normalize_hash('zz12', expected_length=4) == ''
    assert scoring._normalize_hash('abc', expected_length=4) == ''
    assert scoring._short_token(None) == '-'
    assert scoring._short_token('  abc  ') == 'abc'
    assert scoring._short_token('abcdefghijk', head=2, tail=3) == 'ab..ijk'


def test_score_evidence_order_family_caps_and_inputs_are_unchanged(scoring):
    features = {
        'asn': '64500', 'as_owner': 'Example', 'as_owner_norm': 'example',
        'jarm': 'a' * 62, 'cert_sha256': 'B' * 64,
        'local_dns': {'domains': ['z.example', 'a.example'],
                      'decoders': ['TXT:custom'], 'change_timestamps': [100, 200]},
        'misp': {'event_id': '42', 'campaigns': ['campaign']},
    }
    original = copy.deepcopy(features)
    expected = [
        {'type': 'shared_observed_domain', 'value': 'a.example,z.example', 'weight': 28},
        {'type': 'shared_decoder_provenance', 'value': 'TXT:custom', 'weight': 12},
        {'type': 'coincident_dns_change', 'value': '0s', 'weight': 12},
        {'type': 'shared_misp_event', 'value': '42', 'weight': 20},
        {'type': 'shared_misp_campaign', 'value': 'campaign', 'weight': 5},
        {'type': 'same_asn', 'value': '64500', 'weight': 25},
        {'type': 'same_owner', 'value': 'Example', 'weight': 20},
        {'type': 'same_jarm', 'value': 'aaaaaaaaaaaa..aaaaaaaa', 'weight': 34},
        {'type': 'same_cert_sha256', 'value': 'bbbbbbbbbbbb..bbbbbbbb', 'weight': 36},
    ]
    score, evidence = scoring._compare_features('1.1.1.1', '8.8.8.8', features, features)
    assert (score, evidence) == (100, expected)
    assessment = scoring._build_pair_assessment(evidence)
    semantics = [
        ('local_dns', 'tracedns', 'high'), ('local_dns', 'tracedns', 'medium'),
        ('local_dns', 'tracedns', 'medium'), ('misp_context', 'misp', 'medium'),
        ('misp_context', 'misp', 'high'), ('infrastructure', 'virustotal', 'medium'),
        ('infrastructure', 'virustotal', 'medium'), ('tls', 'virustotal', 'high'),
        ('tls', 'virustotal', 'high'),
    ]
    assert assessment == {
        'verdict': 'same_botnet_likely', 'evidence_score': 100,
        'botnet_evidence_score': 70, 'botnet_evidence_signals': ['shared_misp_campaign'],
        'raw_evidence_score': 192,
        'family_scores': {'infrastructure': 35, 'local_dns': 40, 'misp_context': 25, 'tls': 45},
        'independent_sources': ['misp', 'tracedns', 'virustotal'], 'independent_source_count': 3,
        'evidence': [{**item, 'family': family, 'source': source, 'specificity': specificity}
                     for item, (family, source, specificity) in zip(expected, semantics)],
    }
    assert features == original
    assert evidence == expected


@pytest.mark.parametrize(('kwargs', 'expected'), [
    ({'enabled': False}, (True, 'gate_disabled')),
    ({'evidence': [{'type': 'same_jarm'}]}, (True, 'strong_signal')),
    ({'evidence': [{'type': 'same_owner'}, {'type': 'same_asn'}]}, (True, 'multi_mid_signals')),
    ({'score': 55}, (True, 'high_score_fallback')),
    ({'score': 54}, (False, 'weak_pair_filtered')),
    ({'score': 10, 'fallback_score': 10, 'strong_min': 0, 'mid_min': 0},
     (True, 'high_score_fallback')),
])
def test_pair_gate_preserves_reasons(scoring, kwargs, expected):
    args = {'score': 0, 'evidence': [], 'min_score': 40, **kwargs}
    assert scoring._pair_gate_decision(**args) == expected


def test_assessment_unknown_and_invalid_weights_preserve_schema(scoring):
    raw = [None, {'type': 'unknown', 'weight': 'bad'}, {'type': 'same_asn', 'weight': -1}]
    assert scoring._build_pair_assessment(raw) == {
        'verdict': 'insufficient_evidence', 'evidence_score': 0, 'botnet_evidence_score': 0,
        'botnet_evidence_signals': [], 'raw_evidence_score': 0, 'family_scores': {},
        'independent_sources': ['virustotal'], 'independent_source_count': 1,
        'evidence': [
            {'type': 'unknown', 'weight': 'bad', 'family': 'other', 'source': 'unknown', 'specificity': 'low'},
            {'type': 'same_asn', 'weight': -1, 'family': 'infrastructure',
             'source': 'virustotal', 'specificity': 'medium'},
        ],
    }


@pytest.mark.parametrize('module_name', [
    'http_api.relationship_scoring', 'local_ai.evidence', 'local_ai.facts_summary',
])
def test_fresh_import_does_not_load_job_or_provider_modules(module_name):
    code = r'''
import importlib
import importlib.abc
import sys

module_name = sys.argv[1]
forbidden = ('http_api.relationship_handlers', 'vt_lookup')
if module_name == 'http_api.relationship_scoring':
    forbidden += ('local_ai',)

class NoIOImports(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if any(fullname == name or fullname.startswith(name + '.') for name in forbidden):
            raise AssertionError('I/O dependency imported: ' + fullname)

sys.meta_path.insert(0, NoIOImports())

def deny_effects(event, args):
    if event in ('socket.connect', 'socket.bind', 'subprocess.Popen', 'os.system', 'os.mkdir'):
        raise AssertionError('import-time side effect: ' + event)
    if event == 'open':
        path, mode, flags = args
        if isinstance(mode, str) and any(char in mode for char in 'wax+'):
            raise AssertionError('import-time file write: ' + str(path))

sys.addaudithook(deny_effects)
module = importlib.import_module(module_name)
assert not any(name == root or name.startswith(root + '.')
               for root in forbidden for name in sys.modules)
print(module.__name__)
'''
    result = subprocess.run([sys.executable, '-B', '-c', code, module_name],
                            cwd=Path(__file__).resolve().parents[1],
                            capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.strip() == module_name


def test_handler_reexports_the_same_leaf_objects():
    facade = importlib.import_module('http_api.relationship_handlers')
    leaf = importlib.import_module('http_api.relationship_scoring')
    names = (
        '_ipv4_prefix24', '_is_missing_feature_value', '_normalize_hash', '_short_token',
        '_pair_gate_decision', '_compare_features', '_build_pair_assessment',
        '_EVIDENCE_SEMANTICS', '_EVIDENCE_FAMILY_CAPS', '_INDEPENDENT_EVIDENCE_SOURCES',
        '_DIRECT_BOTNET_EVIDENCE_SCORES',
    )
    for name in names:
        assert getattr(facade, name) is getattr(leaf, name)
