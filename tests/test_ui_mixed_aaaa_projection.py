"""Managed AAAA attribution must survive aggregate, raw and prepared paths."""
import pytest
from jsonschema import Draft202012Validator
from http_api.openapi import AGGREGATE, openapi_document
from ui_observation_fixture import NAME, mixed_states, response


@pytest.mark.parametrize('prepared', [False, True])
@pytest.mark.parametrize('include_raw', [False, True])
def test_retained_aaaa_never_confused_with_ip_shaped_text(prepared, include_raw):
    for phase, current, history in mixed_states():
        body = response(current, history, prepared=prepared, include_raw=include_raw)
        info = body['results_agg'][NAME]
        if phase == 'plain':
            assert info['type'] == 'AAAA'
            assert info['values'] == ['2001:db8::8', '2001:db8::9']
            assert 'managed_aaaa_ips' not in info
        else:
            assert info['type'] == 'MIXED'
            assert info['managed_aaaa_ips'] == ['2001:db8::8']
            assert info['decoded_ips'] == ['192.0.2.17']
            assert '2001:db8::bad' in info['values'] and '192.0.2.99' in info['values']
            assert '2001:db8::9' not in info['values']
            if phase == 'all':
                assert info['managed_a_ips'] == ['192.0.2.8']
            else:
                assert 'managed_a_ips' not in info
        if include_raw:
            assert body['results'][NAME]['one']['type'] == 'AAAA'
            assert body['results'][NAME]['one']['values'] == ['2001:db8::8']
            if phase != 'plain':
                assert body['results'][NAME]['two']['values'] == ['2001:db8::bad', '192.0.2.99']
        if prepared:
            schema = openapi_document()['paths']['/results']['get']['responses']['200']['content']['application/json']['schema']
            Draft202012Validator(schema).validate(body)


def test_managed_aaaa_schema_requires_array_of_strings():
    assert AGGREGATE['properties']['managed_aaaa_ips']['type'] == 'array'
    validator = Draft202012Validator(AGGREGATE)
    row = {'type': 'MIXED', 'values': [], 'decoded_ips': [], 'ts': 1, 'managed_aaaa_ips': ['2001:db8::8']}
    validator.validate(row)
    for invalid in ['2001:db8::8', None, [123]]:
        assert not validator.is_valid(dict(row, managed_aaaa_ips=invalid))
