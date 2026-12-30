"""Bound warm list work by the visible page; keep exact totals and local policy."""
from collections import UserDict
import json
from unittest.mock import Mock, patch

import pytest

from http_api import prepared_reads
import http_api_handlers as api
from tests.test_background_read_http import request


def test_domains_match_by_storage_key_without_quadratic_walk():
    class Name(str):
        comparisons = 0
        __hash__ = str.__hash__

        def __eq__(self, other):
            Name.comparisons += 1
            return super().__eq__(other)

    names = [f'd{i}.test' for i in range(150)]
    current = {key: {'r': {'type': 'A', 'ts': 10}} for key in names}
    history = {'extra.test': {'meta': {'first_seen': 10}}, 'D0.test': {'meta': {'last_changed': 11}}}
    handler = request(None, current, history)
    configured = [{'name': key, 'type': 'A'} for key in reversed(names)]
    with (patch.object(api, 'normalize_domains', return_value=configured),
          patch.object(api, 'domain_storage_name', side_effect=lambda row: Name(row['name']))):
        handler._handle_domains()
    assert handler.status == 200
    assert [row['name'] for row in json.loads(handler.wfile.getvalue())['domains']] == [
        'D0.test', *reversed(names), 'extra.test']
    assert Name.comparisons <= 4 * len(names)


@pytest.mark.parametrize('since,expected,total', [(None, [2, 3], 80), ('5', [4, 6], 40), ('-1', [], 0)])
def test_cached_ips_copy_only_the_selected_window(since, expected, total):
    copied = []

    class Row(UserDict):
        def keys(self):
            copied.append(self['index'])
            return super().keys()

    rows = [Row(index=i, ip=f'192.0.2.{i+1}', last_ts=94 if i % 2 else 95) for i in range(80)]
    h = request(None)
    h._gather_ip_rows = lambda: rows
    query = {'offset': ['2'], 'limit': ['2']}
    if since is not None:
        query['since'] = [since]
    with patch.object(api.time, 'time', return_value=100):
        h._handle_ips(query)
    body = json.loads(h.wfile.getvalue())
    assert h.status == 200 and body['ips_total_count'] == total
    assert [row['index'] for row in body['ips']] == expected
    assert body['ips_truncated'] == (total > 4)
    assert copied == expected


@pytest.mark.parametrize('mode,include', [('sync', '0'), ('sync', '1'), ('background', '1')])
def test_one_policy_check_per_page_row_with_or_without_enrichment(mode, include):
    addresses = ['10.0.0.1', '8.8.8.8', 'invalid', '1.1.1.1']
    rows = [{'ip': value} for value in addresses]
    service = Mock()
    service.request.return_value = ({'8.8.8.8': {'asn': 15169}}, {'status': 'ready'})
    h = request(None, enrichment=service)
    h._gather_ip_rows = lambda: rows
    with (patch.object(api, '_is_global_external_lookup_ip', wraps=api._is_global_external_lookup_ip) as policy,
          patch.object(api, 'get_ip_report', return_value={'asn': 15169}) as sync,
          patch.object(api, 'begin_cache_batch'), patch.object(api, 'end_cache_batch')):
        h._handle_ips({'vt_mode': [mode], 'include_vt': [include], 'vt_budget': ['1']})
    body = json.loads(h.wfile.getvalue())
    assert h.status == 200 and body['vt_eligible_count'] == body['vt_skipped_non_global'] == 2
    assert rows == [{'ip': value} for value in addresses]
    expected: list[dict[str, object]] = [{'ip': value} for value in addresses]
    if mode == 'background':
        service.request.assert_called_once_with(['8.8.8.8', '1.1.1.1'], budget=1, owner='local')
        for item in expected:
            item['vt'] = None
    else:
        service.request.assert_not_called()
    if mode == 'sync' and include == '1':
        sync.assert_called_once_with('8.8.8.8')
    else:
        sync.assert_not_called()
    if include == '1':
        expected[1]['vt'] = {'asn': 15169}
    assert body['ips'] == expected
    assert [call.args[0] for call in policy.call_args_list] == addresses


@pytest.mark.parametrize('precomputed', [True, False])
def test_prepared_ip_byte_fit_reuses_window_not_publication_or_prior_request(precomputed, monkeypatch):
    class Rows(list):
        visits = 0

        def __iter__(self):
            self.visits += 1
            return super().__iter__()

    rows = Rows({'ip': f'192.0.2.{i+1}', 'valid': i % 2 == 0, 'last_ts': 95, 'index': i} for i in range(200))
    data = {'ips': rows}
    if precomputed:
        data['valid_ips'] = Rows(rows[::2])
    source = data.get('valid_ips', rows)
    model, service = Mock(), Mock()
    model.read.return_value = data, {'ready': True}
    service.request.return_value = {}, {'status': 'ready'}
    monkeypatch.setattr(prepared_reads, 'MAX_RESPONSE_BYTES', 32768)
    qs = {'read_mode': ['background'], 'limit': ['50'], 'offset': ['4'], 'include_vt': ['1'],
          'valid_only': ['1'], 'since': ['5']}
    h = request(model, enrichment=service)
    with patch.object(prepared_reads.time, 'time', return_value=100):
        h._handle_ips(qs)
    body = json.loads(h.wfile.getvalue())
    assert h.status == 200 and len(h.wfile.getvalue()) <= 32768
    assert body['all_ips_total_count'] == 200 and body['ips_total_count'] == 100
    assert [row['index'] for row in body['ips']] == [8, 10, 12]
    assert source.visits == 1
    service.request.assert_called_once()
    assert all('vt' not in item for item in rows)
    h = request(model, enrichment=service)
    with patch.object(prepared_reads.time, 'time', return_value=101):
        h._handle_ips(qs)
    assert json.loads(h.wfile.getvalue())['ips_total_count'] == 0


def test_prepared_since_rechecks_window_if_wall_second_changes_during_byte_fit():
    data = {'ips': [{'last_ts': t} for t in [95, 100, 95, 96]]}
    selection = {}
    with patch.object(prepared_reads.time, 'time', side_effect=[100, 101]):
        def project(limit):
            return prepared_reads._project_page(data, {}, 'ips', {'since': ['5']}, 0, limit, selection=selection)
        assert project(4)['ips_total_count'] == 4
        smaller = project(1)
    assert smaller['ips_total_count'] == 2 and smaller['ips'] == [{'last_ts': 100}]
