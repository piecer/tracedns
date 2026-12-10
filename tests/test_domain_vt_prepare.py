"""Prepared DNS facts and full candidate VT targets without provider admission."""
import json
from types import SimpleNamespace

import pytest

import http_api_handlers as legacy
from test_domain_precheck_service import run_precheck as run_precheck


def test_prepare_returns_dns_and_full_candidate_plan_without_vt_or_cache_work(run_precheck, monkeypatch):
    run = run_precheck()
    calls = []
    selected = ['8.8.8.8', '192.0.2.1']
    candidate_ips = ['8.8.8.8'] + [f'1.1.1.{i}' for i in range(1, 12)]
    monkeypatch.setattr(legacy, 'query_dns', lambda *_a, **_k: ['synthetic'])
    monkeypatch.setattr(legacy, 'decode_txt_hidden_ips', lambda *_a, **_k: selected)
    monkeypatch.setattr(legacy, 'analyze_domain_decoding', lambda *_a: {'analysis': {
        'candidate': {'score': 3, 'ips': candidate_ips},
    }})
    monkeypatch.setattr(legacy, 'get_ip_report', lambda *a, **k: calls.append('lookup'))
    monkeypatch.setattr(legacy, 'begin_cache_batch', lambda *a, **k: calls.append('begin'))
    monkeypatch.setattr(legacy, 'end_cache_batch', lambda *a, **k: calls.append('end'))
    response = run({'domain': 'prepare.test', 'type': 'TXT', 'servers': ['fixture'],
                    'include_vt': True, 'analyze_decoders': True, 'vt_mode': 'prepare',
                    'vt_lookup_budget': 2, 'vt_workers': 8}).response
    assert calls == [], 'prepare must not perform VT lookup, cache access, or admission'
    assert response['servers'] == ['fixture'], 'prepared observations keep explicit provider selection'
    assert response['managed_ips'] == ['192.0.2.1', '8.8.8.8']
    assert response['domain_object']['name'] == 'prepare.test' and response['can_add']
    assert response['include_vt'] and response['vt_enabled']
    assert all(row['vt'] is None for row in response['ip_rows'])
    plan = response['vt_plan']
    assert plan['version'] == 1 and plan['status'] == 'ready' and plan['reason'] is None
    assert plan['ips'] == candidate_ips
    assert plan['budget'] == 2 and plan['workers'] == 8
    assert plan['candidates'] == [{'index': 0, 'ips': candidate_ips, 'ip_count': len(candidate_ips)}]
    assert len(response['decoder_candidates'][0]['sample_ips']) == 8
    assert response['decoder_candidates'][0]['vt_summary'] is None
    assert '_vt_ips' not in json.dumps(response)
    assert set(response['timings']) == {'dns_ms', 'analysis_ms', 'total_ms'}
    assert all(type(value) in (int, float) and value >= 0 for value in response['timings'].values())


@pytest.mark.parametrize('kind', ['A', 'AUTO'])
@pytest.mark.parametrize('count', [1, 12])
def test_real_a_candidates_use_full_lists_and_original_indices(run_precheck, monkeypatch, kind, count):
    run = run_precheck()
    calls = []
    resolved = [f'45.156.87.{i}' for i in range(244 - count, 244)]
    swapped = [f'87.{i}.45.156' for i in range(244 - count, 244)]
    txt_ips = ['9.9.9.9', '192.0.2.1', '9.9.9.9']
    monkeypatch.setattr(legacy, 'query_dns',
                        lambda *_a, **kw: ['synthetic'] if kw['rtype'] == 'TXT' else resolved)
    monkeypatch.setattr(legacy, 'decode_txt_hidden_ips', lambda *_a, **_k: [])
    monkeypatch.setattr(legacy, 'analyze_domain_decoding', lambda *_a: {'analysis': {
        'txt-first': {'score': 1000, 'ips': txt_ips},
        'txt-last': {'score': 0, 'ips': ['1.1.1.1']},
    }})
    for name in ('get_ip_report', 'begin_cache_batch', 'end_cache_batch'):
        monkeypatch.setattr(legacy, name, lambda *_a, **_k: calls.append('vt/cache'))
    result = run({'domain': 'candidate.test', 'type': kind, 'servers': ['fixture'],
                  'a_decode': 'none', 'analyze_decoders': True, 'vt_mode': 'prepare',
                  'include_vt': True, 'vt_lookup_budget': 1}).response
    candidates, plan = result['decoder_candidates'], result['vt_plan']
    index, candidate = next((i, row) for i, row in enumerate(candidates) if row['name'] == '2byte_swap')
    assert candidate['sample_ips'] == swapped[:8], 'exercise the actual registered A decoder'
    assert candidate['ip_count'] == count and candidate['vt_summary'] is None
    assert result['resolved_ips'] == resolved and result['managed_ips'] == resolved and result['can_add']
    assert calls == [] and '_vt_ips' not in json.dumps(result)
    assert plan['status'] == 'ready' and plan['budget'] == 1
    assert {'index': index, 'ips': swapped, 'ip_count': count} in plan['candidates']
    assert [row['index'] for row in plan['candidates']] == list(range(len(candidates)))
    expected = list(resolved)
    for cohort in plan['candidates']:
        assert cohort['ip_count'] == candidates[cohort['index']]['ip_count'] == len(cohort['ips'])
        for ip in cohort['ips']:
            if legacy._is_global_external_lookup_ip(ip) and ip not in expected:
                expected.append(ip)
    assert plan['ips'] == expected, 'selected-first full union must not be cut to preview or budget'
    if kind == 'AUTO':
        assert index > 0 and candidates[0]['name'] == 'txt-first'
        assert candidates[-1]['decoder_type'] == 'TXT'
        assert plan['candidates'][0] == {'index': 0, 'ips': txt_ips, 'ip_count': len(txt_ips)}
        assert '192.0.2.1' not in plan['ips'], 'non-global addresses remain only in coverage cohorts'


@pytest.mark.parametrize('count,status', [(5000, 'ready'), (5001, 'unavailable')])
def test_plan_limit_keeps_base_facts_and_refuses_all_vt_admission(run_precheck, monkeypatch, count, status):
    run = run_precheck()
    ips = [f'8.8.{i // 256}.{i % 256}' for i in range(count)]
    calls = []
    monkeypatch.setattr(legacy, 'query_dns', lambda *_a, **_k: ips)
    monkeypatch.setattr(legacy, 'get_ip_report', lambda *a, **k: calls.append('lookup'))
    result = run({'domain': 'many.test', 'type': 'A', 'servers': ['fixture'],
                  'include_vt': True, 'vt_mode': 'prepare', 'vt_lookup_budget': 5000}).response
    assert calls == [] and len(result['resolved_ips']) == count
    assert result['vt_plan']['status'] == status
    if status == 'unavailable':
        assert result['vt_plan']['ips'] == [] and result['vt_plan']['candidates'] == []
        assert result['vt_plan']['reason'] == 'plan_limit'
        assert result['can_add']
    else:
        assert len(result['vt_plan']['ips']) == count


@pytest.mark.parametrize('count', [200, 201])
@pytest.mark.parametrize('enabled', [True, False])
def test_real_a_cohort_limit_is_atomic_and_keeps_dns_facts(run_precheck, monkeypatch, count, enabled):
    run = run_precheck()
    resolved = sorted(f'45.156.87.{i}' for i in range(1, count + 1))
    swapped = sorted(f'87.{i}.45.156' for i in range(1, count + 1))
    calls, classified = [], []
    classify = legacy._is_global_external_lookup_ip
    monkeypatch.setattr(legacy, 'query_dns', lambda *_a, **_k: resolved)
    monkeypatch.setattr(legacy, '_is_global_external_lookup_ip',
                        lambda ip: classified.append(ip) or classify(ip))
    for name in ('get_ip_report', 'begin_cache_batch', 'end_cache_batch'):
        monkeypatch.setattr(legacy, name, lambda *_a, **_k: calls.append('vt/cache'))
    result = run({'domain': 'cohort.test', 'type': 'A', 'servers': ['fixture'],
                  'a_decode': 'none', 'analyze_decoders': True, 'vt_mode': 'prepare',
                  'include_vt': enabled}).response
    plan = result['vt_plan']
    index, candidate = next((i, row) for i, row in enumerate(result['decoder_candidates'])
                            if row['name'] == '2byte_swap')
    assert candidate['ip_count'] == count and candidate['sample_ips'] == swapped[:8]
    assert result['resolved_ips'] == resolved and result['managed_ips'] == resolved and result['can_add']
    assert calls == [] and '_vt_ips' not in json.dumps(result)
    if not enabled or count > 200:
        assert plan['status'] == ('disabled' if not enabled else 'unavailable')
        assert plan['reason'] == (None if not enabled else 'plan_limit')
        assert plan['ips'] == [] and plan['candidates'] == [] and classified == []
    else:
        assert plan['status'] == 'ready' and plan['reason'] is None
        assert {'index': index, 'ips': swapped, 'ip_count': count} in plan['candidates']
        assert set(swapped) <= set(plan['ips']) and len(plan['ips']) <= 5000
        assert all(len(row['ips']) <= 200 for row in plan['candidates'])


@pytest.mark.parametrize('overlap', [True, False])
def test_selected_and_full_candidate_union_limit(run_precheck, monkeypatch, overlap):
    run = run_precheck()
    ips = [f'8.8.{i // 256}.{i % 256}' for i in range(5000)]
    selected = ips[:1] if overlap else ['9.9.9.9']
    calls = []
    monkeypatch.setattr(legacy, 'query_dns', lambda *_a, **_k: ['synthetic'])
    monkeypatch.setattr(legacy, 'decode_txt_hidden_ips', lambda *_a, **_k: selected)
    monkeypatch.setattr(legacy, 'analyze_domain_decoding', lambda *_a: {'analysis': {
        f'candidate-{i}': {'score': 25 - i, 'ips': ips[i * 200:(i + 1) * 200]} for i in range(25)
    }})
    for name in ('get_ip_report', 'begin_cache_batch', 'end_cache_batch'):
        monkeypatch.setattr(legacy, name, lambda *_a, **_k: calls.append('vt/cache'))
    result = run({'domain': 'union.test', 'type': 'TXT', 'servers': ['fixture'],
                  'analyze_decoders': True, 'decoder_top_n': 50, 'vt_mode': 'prepare',
                  'include_vt': True}).response
    plan = result['vt_plan']
    assert calls == [] and result['managed_ips'] == selected and result['can_add']
    assert len(result['decoder_candidates']) == 25 and '_vt_ips' not in json.dumps(result)
    if overlap:
        assert plan['status'] == 'ready' and plan['ips'] == ips
        assert plan['candidates'] == [
            {'index': i, 'ips': ips[i * 200:(i + 1) * 200], 'ip_count': 200} for i in range(25)]
    else:
        assert plan['status'] == 'unavailable' and plan['reason'] == 'plan_limit'
        assert plan['ips'] == [] and plan['candidates'] == []


@pytest.mark.parametrize('count', [100, 101])
def test_plan_composition_record_cap_precedes_classification(count):
    from http_api.domain_vt_plan import _plan
    classified = []
    result = {'ip_rows': [{'ip': '8.8.8.8'}], 'decoder_candidates': [
        {'_vt_ips': ['9.9.9.9'], 'ip_count': 1} for _ in range(count)]}
    request = SimpleNamespace(include_vt=True, vt_lookup_budget=1, vt_workers=1)
    deps = SimpleNamespace(get_ip_report=True,
                           is_global_external_lookup_ip=lambda ip: classified.append(ip) or True)
    plan = _plan(result, request, deps)
    assert '_vt_ips' not in json.dumps(result), 'all private fields must be removed even after overflow'
    if count == 100:
        assert plan['status'] == 'ready' and len(plan['candidates']) == count
        assert [row['index'] for row in plan['candidates']] == list(range(count))
        assert plan['ips'] == ['8.8.8.8', '9.9.9.9']
    else:
        assert plan['status'] == 'unavailable' and plan['reason'] == 'plan_limit'
        assert plan['ips'] == [] and plan['candidates'] == [] and classified == []


def test_disabled_prepare_does_not_classify_or_schedule_vt(run_precheck, monkeypatch):
    run = run_precheck()
    calls = []
    monkeypatch.setattr(legacy, 'query_dns', lambda *_a, **_k: ['8.8.8.8'])
    monkeypatch.setattr(legacy, '_is_global_external_lookup_ip', lambda *_a: calls.append('classify') or True)
    result = run({'domain': 'disabled.test', 'type': 'A', 'servers': ['fixture'],
                  'include_vt': False, 'vt_mode': 'prepare'}).response
    assert calls == []
    assert result['vt_plan']['status'] == 'disabled' and result['vt_plan']['ips'] == []
    assert result['resolved_ips'] == ['8.8.8.8']


@pytest.mark.parametrize('mode', [None, False, 2, [], 'background', 'PREPARE'])
def test_mode_admission_precedes_observation(run_precheck, monkeypatch, mode):
    run = run_precheck()
    calls = []
    monkeypatch.setattr(legacy, 'query_dns', lambda *_a, **_k: calls.append('dns') or [])
    result = run({'domain': 'bad.test', 'type': 'A', 'vt_mode': mode})
    assert result.status == 400 and calls == []
