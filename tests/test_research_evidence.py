"""Independent revision and snapshot evidence, using synthetic inputs only."""
import json

import pytest

from http_api.basic_handlers import _build_results_payload
from test_research_iocs import DOMAIN, FIXTURE, IP, put, rejected, report, run


def compare(new, old):
    return report(new, '--previous-root', old, '--previous-revision', 'old')


def test_private_code_identity_and_paired_warning(tmp_path):
    new, old = tmp_path / 'new', tmp_path / 'old'
    for root, suffix, status in ((new, 'new', 'unknown'), (old, 'old', 'private-state')):
        put(root, DOMAIN + f'\nunit.test,private-{suffix},,active,\n')
        put(root, IP + f'\n192.0.2.4,80,private-{suffix},,active,\n'
            f'192.0.2.5,80,delivery,,{status},\n192.0.2.6,80,delivery,,private-{suffix},\n'
            '192.0.2.7,80,delivery,,private-same,\n', 'ips.csv')
    doc = compare(new, old)
    assert doc['summary']['changes'] == 6
    assert doc['summary']['issues']['unknown_code'] == 7
    assert [r['revision_state'] for r in doc['rows']] == [
        'added', 'not_listed', 'added', 'changed', 'changed', 'unchanged', 'not_listed']
    assert doc['rows'][3]['status'] == doc['rows'][3]['previous_status'] == 'unknown'
    assert doc['rows'][3]['issue'] == 'unknown_code'


def test_redacted_ip_and_relay_are_not_identifiers(tmp_path):
    put(tmp_path, IP + '\n[redacted],80,delivery,,active,\n', 'ips.csv')
    put(tmp_path, 'server_num,label,ip,port,provider,asn,cc\n1,001,[MASKED],80,,,\n', 'relays.csv')
    rows = compare(tmp_path, tmp_path)['rows']
    assert len(rows) == 4
    assert all(r['issue'] == 'masked' and r['revision_state'] == 'unmatched_input' and r['value'] is None for r in rows)


def test_text_key_contents_do_not_change_name_match(tmp_path):
    from config_manager import domain_storage_name
    providers = {domain_storage_name(dict(type=t, name=n, ens_text_key='private-[key]')):
                 {'fixture': snap(t, ens_text_key='private-[key]')} for t, n in [('ENS', 'sample.eth'), ('SNS', 'sample.sol')]}
    rows = report(FIXTURE, '--results', export(tmp_path, providers))['rows']
    assert [r['match_state'] for r in rows[2:4]] == ['name_only', 'name_only']


def test_dns_views_match_exact_name_and_count_only_consistent_rr_snapshots(tmp_path):
    providers = {
        'cover.test [DNS:A:west]': {'fixture': snap('A', 20)},
        'cover.test [DNS:AAAA:east]': {'other': snap('AAAA', 21)},
        'cover.test [DNS:TXT:west]': {'fixture': snap('TXT', 22, values=['private-text'])},
        'cover.test [DNS:A:other]': {'other': snap('TXT', 23)},
        'sub.cover.test [DNS:A:west]': {'other': snap('A', 24)},
        'cover.test [DNS:TXT:invalid group]': {'other': snap('TXT', 25)},
    }
    row = report(FIXTURE, '--results', export(tmp_path, providers))['rows'][0]
    assert row['match_state'] == 'name_only'
    assert row['snapshot_count'] == 3 and row['snapshot_ts'] == 22


def test_identical_source_counts_unusable_rows_on_each_side():
    doc = compare(FIXTURE, FIXTURE)
    assert doc['summary']['compared_files'] == 3 and doc['summary']['changes'] == 0
    assert doc['summary']['revision_states'] == dict(unchanged=9, unmatched_input=4, added=0,
                                                    not_listed=0, not_compared=0, changed=0)
    assert {r['side'] for r in doc['rows'] if r['issue']} == {'current', 'previous'}


def test_pair_exact_duplicates_before_row_order_and_do_not_print_description(tmp_path):
    new, old = tmp_path / 'new', tmp_path / 'old'
    for root, states, port, description in [(new, ['down', 'active', 'active'], '81,80', 'private-new'),
                                            (old, ['active', 'down', 'inactive'], '80,81', 'private-old')]:
        put(root, IP + '\n' + ''.join(f'192.0.2.1,"{port}",delivery,2025-12,{s},\n' for s in states)
            + f'192.0.2.1,{description},delivery,,active,\n192.0.2.1,,relay_broker,,active,\n', 'ips.csv')
    doc = compare(new, old)
    assert doc['summary']['changes'] == 3
    rows = doc['rows']
    assert [r['revision_state'] for r in rows] == ['unchanged', 'unchanged', 'changed', 'added', 'unchanged', 'not_listed']
    assert [r['previous_row'] for r in rows[:3]] == [3, 2, 4]
    assert rows[2]['previous_status'] == 'inactive'
    assert all('port_raw' not in row for row in rows)


def test_partial_comparison_with_missing_empty_and_unusable_files(tmp_path):
    new, old = tmp_path / 'new', tmp_path / 'old'
    good = DOMAIN + '\ncover.test,connectivity_check,2025-01,active,\n'
    for root in [new, old]:
        put(root, DOMAIN, family='empty')
        put(root, good if root == new else DOMAIN, family='half')
        put(root, good if root == new else good.replace('cover.test', '[masked].test'), family='bad')
    put(old, good, family='gone')
    put(new, good, family='created')
    doc = compare(new, old)
    assert [f['reason'] for f in doc['files']] == ['no_usable_rows', 'file_missing', 'header_only', 'file_missing', 'header_only']
    assert doc['summary']['changes'] is None
    assert {r['revision_state'] for r in doc['rows']} == {'not_compared', 'unmatched_input'}
    put(old, good)
    put(new, good.replace('2025-01', '2025-02'))
    doc = compare(new, old)
    assert doc['summary']['changes'] == doc['summary']['compared_files'] == 1
    assert doc['rows'][-1]['previous_date'] == '2025-01'


def snap(kind='A', ts=24, **kw):
    return dict({'type': kind, 'values': [], 'decoded_ips': [], 'decoded_endpoints': [], 'ts': ts}, **kw)


def export(tmp_path, providers):
    payload = _build_results_payload(providers, {}, True)
    path = tmp_path / 'status-full.json'
    path.write_text(json.dumps(payload))
    return path


def test_only_strongest_per_provider_with_its_own_clock_and_ports(tmp_path):
    ip = '192.0.2.1'
    path = export(tmp_path, {
        'COVER.TEST.': {
            'private-server': snap('TXT', 99, values=['private-text', '192.0.2.4'], decoded_ips=[ip, ip]),
            'second': snap('A', 101, values=[ip], a_decode='example', a_xor_key='private-key',
                           raw_a_values=[ip, '192.0.2.2'], raw_a_ts=103),
        },
        'sample.ETH [ENS:private-record]': {
            'one': snap('ENS', 12, values=['private-ens'], decoded_endpoints=[ip + ':443', ip + ':80', ip + ':80'],
                        decoded_ips=[ip, '192.0.2.3'], ens_text_key='private-record'),
            'two': snap('ENS', 13, decoded_endpoints=[ip + ':80', '192.0.2.9:8443']),
        },
        'sample.sol [SNS:private-record]': {'one': snap('SNS', None)},
        'sample.onion': {'one': snap()},
    })
    doc = report(FIXTURE, '--results', path)
    rows = doc['rows']
    assert doc['snapshots'] == 6 and doc['summary']['changes'] is None
    assert [r['match_state'] for r in rows[:5]] == ['name_only', 'not_compared', 'name_only', 'name_only', 'not_compared']
    assert rows[0]['snapshot_count'] == 2 and rows[0]['snapshot_ts'] == 101
    assert rows[3]['snapshot_ts'] is None
    assert rows[5]['match_state'] == 'endpoint_match' and rows[5]['matched_ports'] == [80, 443]
    assert rows[5]['snapshot_count'] == 2 and rows[5]['snapshot_ts'] == 13
    assert rows[6]['match_state'] == 'ip_only' and rows[6]['snapshot_count'] == 4 and rows[6]['snapshot_ts'] == 101
    assert rows[8]['match_state'] == 'raw_only' and rows[8]['snapshot_ts'] == 103
    assert rows[9]['match_state'] == 'ip_only' and rows[9]['matched_ports'] == []
    assert rows[10]['match_state'] == 'not_in_snapshot'


def test_exact_names_only_and_no_raw_clock_fallback(tmp_path):
    path = export(tmp_path, {
        'sub.cover.test': {'one': snap()}, 'cover.test': {'label': snap('RPC')},
        'example.test': {'one': snap(a_decode='transform', raw_a_values=['192.0.2.2'])},
    })
    rows = report(FIXTURE, '--results', path)['rows']
    assert rows[0]['match_state'] == 'not_in_snapshot'
    assert rows[8]['match_state'] == 'raw_only' and rows[8]['snapshot_ts'] is None


def test_ipv6_endpoint_and_ip_in_separate_snapshots_do_not_combine_ports(tmp_path):
    put(tmp_path, IP + '\n2001:db8::1,"80,443",delivery,,active,\n2001:db8::2,80,delivery,,active,\n', 'ips.csv')
    path = export(tmp_path, {'unit.test': {
        'x': snap('AAAA', 18, values=['2001:0db8::2']),
        'y': snap('TXT', 14, decoded_endpoints=['[2001:db8::1]:80']),
    }})
    a, b = report(tmp_path, '--results', path)['rows']
    assert a['matched_ports'] == [80] and a['snapshot_ts'] == 14
    assert b['match_state'] == 'ip_only' and b['matched_ports'] == []


@pytest.mark.parametrize('raw,coverage,missing', [
    ({}, 'legacy_missing', True),
    (dict(raw_a_omitted=True, raw_a_count=4097, raw_a_ts=98), 'omitted_limit', True),
    (dict(raw_a_values=[], raw_a_count=0, raw_a_omitted=False, raw_a_ts=88), 'complete', False),
    (dict(raw_a_values=['192.0.2.10']), 'complete', False),
])
def test_missing_raw_never_overrides_real_evidence(tmp_path, raw, coverage, missing):
    path = export(tmp_path, {'unit.test': {'one': snap(a_decode='transform', values=['192.0.2.1'], **raw)}})
    doc = report(FIXTURE, '--results', path)
    assert doc['raw_coverage'][coverage] == 1
    assert doc['raw_coverage']['empty'] == int(raw.get('raw_a_values') == [])
    assert doc['rows'][0]['match_state'] == 'not_in_snapshot'
    assert doc['rows'][5]['match_state'] == 'ip_only'
    assert doc['rows'][8]['match_state'] == ('insufficient_evidence' if missing else 'not_in_snapshot')


@pytest.mark.parametrize('change', [
    {'raw_a_values': [], 'raw_a_omitted': True}, {'raw_a_omitted': 'true'}, {'raw_a_values': None},
    {'raw_a_values': ['2001:db8::1']}, {'raw_a_count': True}, {'raw_a_values': [], 'raw_a_count': 3},
    {'raw_a_values': [], 'raw_a_ts': -1}, {'raw_a_ts': 0}, {'raw_a_omitted': True, 'raw_a_count': 0},
    {'raw_a_omitted': True}, {'raw_a_omitted': True, 'raw_a_count': 256},
    {'raw_a_values': [f'192.0.{n // 256}.{n % 256}' for n in range(257)]},
    {'a_decode': 'none', 'raw_a_values': []}, {'type': 'TXT', 'raw_a_values': []}, {'type': ['A']},
    {'ts': True}, {'values': ['private-ip']}, {'values': 'private-ip'}, {'decoded_ips': [3]},
    {'decoded_endpoints': ['192.0.2.1:65536']}, {'decoded_endpoints': [None]}, {'decoded_ips': {}},
])
def test_reject_malformed_provider(tmp_path, change):
    path = export(tmp_path, {'unit.test': {'one': snap(a_decode='transform')}})
    data = json.loads(path.read_bytes())
    data['results']['unit.test']['one'].update(change)
    path.write_text(json.dumps(data))
    rejected(run(FIXTURE, '--results', path), 'results')


@pytest.mark.parametrize('data', [b'{"results_agg": {}, "domain_meta": {}}', b'{"results": {}}',
                                  b'{"results":{},"results":{},"results_agg":{},"domain_meta":{}}',
                                  b'{"results":{},"results_agg":{},"domain_meta":{},"offset":0}',
                                  b'{"results":[],"results_agg":{},"domain_meta":{}}',
                                  b'{"results":{"x":{}},"results_agg":{},"domain_meta":{}}',
                                  b'[NaN]', b'[' * 3000, b'\xff'])
def test_reject_wrong_export(tmp_path, data):
    path = tmp_path / 'private-export'
    path.write_bytes(data)
    rejected(run(FIXTURE, '--results', path), 'results')


def test_snapshot_and_comparison_item_budgets(tmp_path):
    path = export(tmp_path, {'unit.test': {str(i): snap() for i in range(10000)}})
    assert report(FIXTURE, '--results', path)['snapshots'] == 10000
    path = export(tmp_path, {'unit.test': {str(i): snap() for i in range(10001)}})
    rejected(run(FIXTURE, '--results', path), 'snapshot_limit')
    for n in [49999, 50000]:
        path = export(tmp_path, {'unit.test': {'one': snap(values=['192.0.2.1'] * n)}})
        if n == 49999:
            assert report(FIXTURE, '--results', path)['rows'][5]['snapshot_count'] == 1
        else:
            rejected(run(FIXTURE, '--results', path), 'item_limit')
    path.write_bytes(b' ' * (8 * 1024 * 1024 + 1))
    rejected(run(FIXTURE, '--results', path), 'byte_limit')
