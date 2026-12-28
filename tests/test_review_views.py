"""Regression checks for observation provenance in live and prepared reads."""
import json
from unittest.mock import Mock

import pytest

from history_manager import load_history_files
from http_api.read_source import build_read_views
from models import DomainSpec
from monitor import collect, engine
from tests.test_background_read_http import request
from tests.test_domain_analysis import _handler


def history_matches(history, ip):
    h = request(None, history=history)
    h._handle_ip_query(ip)
    return json.loads(h.wfile.getvalue())['matches']


@pytest.mark.parametrize('first,second', [('A', 'AAAA'), ('TXT', 'A'), ('A', 'TXT')])
def test_record_type_changes_survive_history_reload(tmp_path, monkeypatch, first, second):
    current, history = {}, {}
    name = 'app.example'
    values = {'A': '192.0.2.1', 'AAAA': '2001:db8::a', 'TXT': '192.0.2.99'}

    def query(*args, rtype, **kwargs):
        return {'status': 'ok', 'values': [values[rtype]]}

    monkeypatch.setattr(collect, 'query_dns', query)
    for kind in (first, second):
        engine.run_domain_cycle(domain=DomainSpec(name, type=kind), servers=['fake'], current_results=current,
                                history=history, history_dir=str(tmp_path), query_fail_counts={})
    saved = load_history_files(tmp_path)
    event, = saved[name]['events']
    rows = request(None, history=saved)._gather_ip_rows()
    assert [(r['ip'], r['record_types']) for r in rows] == [(values['A'], ['A'])]
    assert build_read_views(({}, saved, []))['ips'] == rows
    match, = history_matches(saved, values['A'])
    assert match['rtype'] == 'A' and match['old'] == event['old'] and match['new'] == event['new']
    assert event['type'] == second and event['old']['type'] == first
    assert not history_matches(saved, values['TXT'])
    assert not history_matches(saved, values['AAAA'])


@pytest.mark.parametrize('field,kind', [('values', 'A'), ('decoded_ips', 'TXT')])
def test_old_only_history_has_matching_detail_and_flat_legacy_still_works(field, kind):
    ip = '192.0.2.23'
    old = {field: [ip]}
    history = {'x': {'events': [{'ts': 5, 'type': kind, 'old': old},
                                {'ts': 3, 'type': kind, 'values': [], **old}]}}
    row, = request(None, history=history)._gather_ip_rows()
    assert row['count'] == 2 and row['change_timestamps'] == [5]
    matches = history_matches(history, ip)
    assert [(m['ts'], m['rtype']) for m in matches] == [(5, kind), (3, kind)]
    assert matches[0]['old'] == old and matches[0]['new'] is None
    assert matches[1][field] == [ip]


@pytest.mark.parametrize('kind,values,answers', [
    ('AAAA', ['2001:0db8::a', 'bad', '192.0.2.5'], ['2001:0db8::a']),
    ('TXT', ['192.0.2.9'], []), ('MX', ['10 mail.test.'], []), ('CNAME', ['alias.test.'], []),
    ('NS', ['other.test.'], []), ('SRV', ['1 1 80 web.test.'], []), ('CAA', ['0 issue ca.test'], []),
    ('AAAA', [], []), ('TXT', [], []), ('TXT', [' '], []),
])
def test_positive_dns_evidence_is_not_the_managed_address_set(kind, values, answers):
    data = {'a.test': {'fake': {'type': kind, 'values': values, 'ts': 7}}}
    h = _handler(current=data)
    h._handle_domain_analysis({'include_vt': ['0']})
    row, = h.sent[0][1]['domains']
    views = build_read_views((data, {}, []))
    assert views['domains'] == [row] and views['ips'] == []
    assert row['resolving'] is any(v.strip() for v in values)
    assert row['resolved_ips'] == answers and not row['decoded_ips']
    assert row['ip_rows'] == [{'role': 'resolved', 'ip': ip, 'vt': None} for ip in answers]


@pytest.mark.parametrize('mode', ['sync', 'background', 'prepared'])
def test_direct_aaaa_is_local_only_and_does_not_expand_vt(mode, monkeypatch):
    import http_api_handlers as facade

    v6, v4 = '2001:db8::a', '192.0.2.1'
    data = {'x': {'r': {'type': 'AAAA', 'values': [v6]}, 's': {'type': 'A', 'values': [v4]}}}
    monkeypatch.setattr(facade, '_is_global_external_lookup_ip', lambda ip: True)
    lookup = Mock(return_value={'asn': 11})
    monkeypatch.setattr(facade, 'get_ip_report', lookup)
    monkeypatch.setattr(facade, 'begin_cache_batch', lambda: None)
    monkeypatch.setattr(facade, 'end_cache_batch', lambda **kw: None)
    service = Mock()
    service.request.return_value = ({v4: {'asn': 11}}, {'status': 'ready'})
    model = Mock()
    model.read.return_value = (build_read_views((data, {}, [])), {'ready': True})
    h = request(model, current=data, enrichment=service)
    h._handle_domain_analysis({'vt_mode': ['sync' if mode == 'sync' else 'background'],
                               'read_mode': ['background' if mode == 'prepared' else 'sync']})
    row, = json.loads(h.wfile.getvalue())['domains']
    assert row['resolved_ips'] == [v4, v6]
    assert row['ip_rows'][1]['vt'] is None and row['ip_rows'][0]['vt']['asn'] == 11
    if mode == 'sync':
        lookup.assert_called_once_with(v4)
        service.request.assert_not_called()
    else:
        assert service.request.call_args.args == ([v4],)
        lookup.assert_not_called()


VIEW = {'name': 'One.test.', 'type': 'AAAA', 'resolver_group_id': 'east', 'resolver_servers': ['192.0.2.1']}


@pytest.mark.parametrize('raw,expected', [
    (VIEW, {'one.test [DNS:AAAA:east]': ['AAAA']}),
    (' One.test.,two.test\nONE.test ', {'One.test': ['A'], 'two.test': ['A']}),
    (['One.test.,two.test', VIEW, dict(VIEW, type='TXT')], {
        'One.test': ['A'], 'two.test': ['A'], 'one.test [DNS:AAAA:east]': ['AAAA'], 'one.test [DNS:TXT:east]': ['TXT']}),
    ([{'name': 'One.test.', 'type': 'TXT'}, 'one.test', 'One.test'], {'One.test': ['TXT']}),
    ([{'name': 'a.eth', 'type': 'ENS', 'ens_text_key': k} for k in ('x', 'y')],
     {'a.eth [ENS:x]': ['ENS'], 'a.eth [ENS:y]': ['ENS']}),
])
def test_analysis_uses_effective_targets_in_both_read_modes(raw, expected):
    from copy import deepcopy

    original = deepcopy(raw)
    h = _handler(config={'domains': raw})
    h._handle_domain_analysis({'include_vt': ['0']})
    assert h.sent[0][0] == 200
    rows = h.sent[0][1]['domains']
    assert [row['domain'] for row in rows] == sorted(expected)
    assert {row['domain']: row['record_types'] for row in rows} == expected
    assert build_read_views(({}, {}, raw))['domains'] == rows
    assert raw == original


@pytest.mark.parametrize('stats', [{}, {'malicious': 0}, {'suspicious': 1}, {'malicious': 0, 'suspicious': 0}])
def test_browser_enrichment_recovers_absent_counters_from_legacy_reports(stats):
    from http_api.enrichment import _compact
    from vt_transport import _report

    legacy = _report({'data': {'attributes': {'asn': 42, 'last_analysis_stats': stats}}})
    compact = _compact(legacy)
    assert compact['asn'] == 42
    assert {k: compact[k] for k in ('malicious', 'suspicious') if k in compact} == stats
    assert 'raw' not in compact


def test_legacy_vt_data_without_attributes_is_not_a_measured_zero():
    from http_api.enrichment import _compact

    report = {'raw': {'data': {}}, 'malicious': 0, 'suspicious': 0, 'harmless': 0}
    assert _compact(report) is None
    assert _compact({'malicious': 0, 'suspicious': 0}) == {'malicious': 0, 'suspicious': 0}
