"""Request-local name selection is reused without changing byte admission."""
from copy import deepcopy
import json
from unittest.mock import Mock, patch

import pytest

from http_api import prepared_reads
from http_api.read_source import build_read_views
from tests.test_background_read_http import request


class CountedName(str):
    reads: int

    def __new__(cls, value):
        instance = super().__new__(cls, value)
        instance.reads = 0
        return instance

    def lower(self):
        self.reads += 1
        return super().lower()


class CountedRows(list):
    def __init__(self, values):
        super().__init__(values)
        self.length_reads = 0

    def __len__(self):
        self.length_reads += 1
        return super().__len__()


def publication():
    current = {
        f'{i:03}-{"keep" if i % 2 else "drop"}.test': {
            'address': {'type': 'A', 'values': ['8.8.8.8'], 'ts': 1},
            'text': {'type': 'TXT', 'values': ['x' * 1500], 'ts': 1},
        }
        for i in range(500)
    }
    return build_read_views((current, {}, []))


@pytest.mark.parametrize('kind,method', [
    ('results', '_handle_results'), ('domains', '_handle_domain_analysis'),
])
@pytest.mark.parametrize('precomputed', [False, True])
def test_byte_fit_selects_names_once_per_request(kind, method, precomputed, monkeypatch):
    data = publication()
    if not precomputed:
        data.pop('result_keys')
        data.pop('domain_prefix')
    if kind == 'results':
        field = data['results']['results_agg']
        data['results']['results_agg'] = {CountedName(key): value for key, value in field.items()}
        if precomputed:
            data['result_keys'] = list(data['results']['results_agg'])
        names = list(data['results']['results_agg'])
    else:
        for row in data['domains']:
            row['domain'] = CountedName(row['domain'])
            row['ip_rows'] = CountedRows(row['ip_rows'])
        names = [row['domain'] for row in data['domains']]
    before = json.dumps(data)
    model, enrichment = Mock(), Mock()
    model.read.return_value = (data, {'ready': True, 'version': 1})
    enrichment.request.return_value = ({}, {'status': 'pending'})
    monkeypatch.setattr(prepared_reads, 'MAX_RESPONSE_BYTES', 32768)
    qs = {'read_mode': ['background'], 'limit': ['200'], 'q': [' keep '],
          'aggregate': ['1'], 'include_raw': ['0']}
    handler = request(model, enrichment=enrichment)
    with patch.object(prepared_reads, '_encode', wraps=prepared_reads._encode) as encodes:
        getattr(handler, method)(qs)
    assert handler.status == 200
    body = handler.wfile.getvalue()
    parsed = json.loads(body)
    assert 2 < encodes.call_count <= 12, 'exercise multiple actual byte-fit candidates'
    assert len(body) == int(handler.response_headers['Content-Length']) <= 32768
    assert parsed['page']['total'] == 250
    displayed = parsed['page']['displayed']
    assert 0 < displayed < 200
    assert parsed['page']['next_offset'] == displayed
    expected_names = [str(name) for name in names if 'keep' in name][:displayed]
    if kind == 'results':
        assert list(parsed['results_agg']) == expected_names
        assert 'results' not in parsed
        enrichment.request.assert_not_called()
    else:
        assert [row['domain'] for row in parsed['domains']] == expected_names
        enrichment.request.assert_called_once()
        assert len(enrichment.request.call_args.args[0]) == displayed
        # This matching row never enters any candidate page: only prefix creation reads it.
        assert data['domains'][-1]['ip_rows'].length_reads == 1
    assert json.dumps(data) == before
    model.read.assert_called_once_with()
    assert {name.reads for name in names} == {1}


@pytest.mark.parametrize('kind', ['results', 'domains'])
def test_selection_is_not_shared_between_requests_or_direct_calls(kind):
    data = publication()
    original = deepcopy(data)
    metadata = {'ready': True, 'version': 1}
    model = Mock()
    model.read.return_value = (data, metadata)
    method = '_handle_results' if kind == 'results' else '_handle_domain_analysis'
    for query in ('keep', 'drop', 'missing', ''):
        qs = {'read_mode': ['background'], 'q': [query], 'include_vt': ['0'], 'limit': ['5']}
        handler = request(model)
        getattr(handler, method)(qs)
        assert handler.status == 200
        result = json.loads(handler.wfile.getvalue())
        direct = prepared_reads._project_page(data, metadata, kind, qs, 0, 5)
        if kind == 'domains':
            direct['enrichment'] = {'status': 'disabled'}
        result.pop('view_version')
        assert result == direct
        names = list(result['results_agg']) if kind == 'results' else [r['domain'] for r in result['domains']]
        assert all(query in name for name in names)
    assert data == original
