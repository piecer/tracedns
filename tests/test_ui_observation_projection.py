"""Producer/schema contracts for warning and managed-address presentation."""
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from http_api.openapi import DOMAIN_META, openapi_document
from ui_observation_fixture import NAME, response, warning_states


@pytest.mark.parametrize('prepared', [False, True])
@pytest.mark.parametrize('include_raw', [False, True])
def test_dns_transport_warning_survives_projection_and_recovers(prepared, include_raw):
    for phase, current, history in warning_states():
        body = response(current, history, prepared=prepared, include_raw=include_raw)
        assert body['domain_meta'][NAME]['dns_error_only_active'] is (phase == 'error')
        assert body['domain_meta'][NAME]['nxdomain_active'] is False
        assert body['results_agg'][NAME]['values'] == ['192.0.2.8']
        assert body['results_agg'][NAME]['ts'] == (300 if phase == 'recovered' else 100)
        if include_raw:
            assert body['results'][NAME]['dns:1']['values'] == ['192.0.2.8']
        if prepared:
            schema = openapi_document()['paths']['/results']['get']['responses']['200']['content']['application/json']['schema']
            Draft202012Validator(schema).validate(body)


def test_dns_transport_warning_schema_is_boolean_and_generated_docs_match():
    assert DOMAIN_META['properties']['dns_error_only_active']['type'] == 'boolean'
    validator = Draft202012Validator(DOMAIN_META)
    for flag in [True, False]:
        validator.validate({'dns_error_only_active': flag})
    assert not validator.is_valid({'dns_error_only_active': 'true'})
    document = json.loads((Path(__file__).resolve().parents[1] / 'docs/openapi.json').read_text())
    assert document == openapi_document()
