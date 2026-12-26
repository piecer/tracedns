"""Configured groups are definitions on write, selectors only on force."""
from jsonschema import Draft202012Validator, FormatChecker
import pytest

from http_api.openapi import openapi_document


VIEW = dict(name='app.example', type='TXT', resolver_group_id='west', resolver_servers=['192.0.2.1'])


def request(path, method='post'):
    op = openapi_document()['paths'][path][method]
    return Draft202012Validator(op['requestBody']['content']['application/json']['schema'],
                                format_checker=FormatChecker())


def test_dns_view_definition_and_selector_are_distinct():
    config = request('/config', 'patch')
    force = request('/resolve')
    selector = {k: v for k, v in VIEW.items() if k != 'resolver_servers'}
    assert config.is_valid({'revision': 1, 'domains': [VIEW, 'old.example']})
    assert force.is_valid({'domains': [VIEW]})
    assert force.is_valid({'domains': [selector]})
    assert not config.is_valid({'revision': 1, 'domains': [selector]})
    assert not request('/domain-precheck').is_valid({'domain': 'app.example', 'type': 'TXT',
                                                    'resolver_group_id': 'west'})
    assert not force.is_valid({'domain': 'app.example', 'resolver_servers': ['192.0.2.1']})
    assert not config.is_valid({'revision': 1, 'resolver_groups': {}})
    assert not config.is_valid({'revision': 1, 'dns_view_revisions': {'west': 1}})


@pytest.mark.parametrize('change', [
    {'type': 'MX'}, {'name': 'bad name'}, {'resolver_group_id': 'bad\n'}, {'resolver_group_id': 'a' * 33},
    {'resolver_servers': []}, {'resolver_servers': ['not-an-address']}, {'resolver_servers': ['fe80::1%lo']},
    {'resolver_servers': ['192.0.2.1'] * 2}, {'resolver_group': 'west'}, {'resolver_group_id': None},
])
def test_dns_view_schema_rejects_invalid_fields(change):
    target = dict(VIEW, **change)
    assert not request('/config', 'patch').is_valid({'revision': 1, 'domains': [target]})
    assert not request('/resolve').is_valid({'domains': [target]})
