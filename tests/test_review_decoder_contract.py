"""Published request bounds must agree with shared decoder admission."""
import pytest
from jsonschema import Draft202012Validator

from decoder_registry import MAX_CUSTOM_DECODERS
from http_api.openapi import openapi_document


@pytest.mark.parametrize('method', ['post', 'patch'])
@pytest.mark.parametrize('collection', ['custom_decoders', 'custom_a_decoders'])
def test_config_schema_publishes_per_kind_decoder_limit(method, collection):
    schema = openapi_document()['paths']['/config'][method][
        'requestBody']['content']['application/json']['schema']
    assert schema['properties'][collection].get('maxItems') == MAX_CUSTOM_DECODERS
    definitions = [{'name': f'example_{i}', 'steps': [{'op': 'ascii'}]}
                   for i in range(MAX_CUSTOM_DECODERS + 1)]
    validator = Draft202012Validator(schema)
    assert validator.is_valid({'revision': 0, collection: definitions[:-1]})
    assert not validator.is_valid({'revision': 0, collection: definitions})


@pytest.mark.parametrize('path,method', [
    ('/decoders/custom', 'post'), ('/decoders/custom', 'put'),
    ('/decoders/custom/preview', 'post'),
])
def test_decoder_schema_retains_step_limits_for_legacy_and_fresh_requests(path, method):
    schema = openapi_document()['paths'][path][method][
        'requestBody']['content']['application/json']['schema']
    steps = schema['properties']['steps']
    assert steps.get('minItems') == 1
    assert steps.get('maxItems') == 12
    validator = Draft202012Validator(schema)
    body = {'revision': 0, 'name': 'example', 'sample': '192.0.2.1',
            'steps': [{'op': 'ascii'}] * 12}
    assert validator.is_valid(body)
    assert not validator.is_valid({**body, 'steps': []})
    assert not validator.is_valid({**body, 'steps': body['steps'] + [{'op': 'ascii'}]})
