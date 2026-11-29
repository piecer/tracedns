"""Grandfathering is identity/method/value-bound, not a fresh-admission schema."""
from copy import deepcopy
import json
from pathlib import Path
from unittest.mock import patch

import pytest

import decoder_registry
from http_api.config_post import handle_config_post
from http_api.decoder_crud import handle_decoders_custom_put
from monitor.config_service import ConfigError, get_config_service
from tests.test_config_revision import request
from tests.test_decoder_option_admission import assert_rejected, persisted_context, restore_registry  # noqa: F401


def submit(ctx, payload, handler_fn=handle_config_post):
    handler = request(payload)
    handler_fn(ctx, handler)
    assert handler.status == 200, handler.wfile.getvalue()
    return json.loads(handler.wfile.getvalue())


@pytest.mark.parametrize('kind', ['ENS', 'SNS'])
@pytest.mark.parametrize('as_json', [False, True])
def test_noop_ui_bulk_preserves_opaque_options_for_same_identity_method(tmp_path, kind, as_json):
    ctx = persisted_context(tmp_path)
    prefix = kind.lower()
    options = {'choice': {'values': [1]}, 'unknown': True}
    domain = {'name': 'test.eth' if kind == 'ENS' else 'test.sol', 'type': kind,
              f'{prefix}_decode': 'ipv6_5to8_xor',
              f'{prefix}_options': json.dumps(options) if as_json else options}
    ctx.shared_config['domains'] = [deepcopy(domain)]
    service = get_config_service(ctx)
    # UI full-form submission includes all domain entries and unrelated fields.
    data = {'revision': 0, 'domains': [deepcopy(domain)], 'servers': [], 'interval': 15,
            'custom_decoders': [], 'custom_a_decoders': []}
    submit(ctx, data)
    assert service.snapshot()['domains'] == [domain]
    assert json.loads(Path(ctx.config_path).read_text())['domains'] == [domain]
    data['domains'][0][f'{prefix}_options'] = {'changed': True}
    assert service.snapshot()['domains'] == [domain]
    with pytest.raises(ConfigError) as stale:
        service.commit('config', data, expected_revision=0)
    assert stale.value.status == 409


@pytest.mark.parametrize('change', ['identity', 'method', 'option', 'bool_to_int', 'new_target'])
def test_grandfathering_cannot_admit_changed_opaque_domain_options(tmp_path, change):
    ctx = persisted_context(tmp_path)
    old = {'name': 'test.eth', 'type': 'ENS', 'ens_decode': 'ipv6_5to8_xor',
           'ens_options': {'opaque': {'choice': True}}}
    ctx.shared_config['domains'] = [deepcopy(old)]
    changed = deepcopy(old)
    if change in ('identity', 'new_target'):
        changed['name'] = 'other.eth'
    elif change == 'method':
        changed['ens_decode'] = 'ROL3210_decode'
    elif change == 'option':
        changed['ens_options']['opaque']['choice'] = 'new'
    else:
        changed['ens_options']['opaque']['choice'] = 1
    domains = [old, changed] if change == 'new_target' else [changed]
    assert_rejected(ctx, handle_config_post, {'revision': 0, 'domains': domains})


@pytest.mark.parametrize('kind', ['TXT', 'A'])
def test_unchanged_legacy_custom_definition_survives_startup_settings_bulk_and_upsert(tmp_path, kind):
    ctx = persisted_context(tmp_path)
    key = 'custom_decoders' if kind == 'TXT' else 'custom_a_decoders'
    definition = {'name': 'legacy_custom', 'steps': [{'op': 'ascii', 'choice': {'values': [1]}}]}
    ctx.shared_config[key] = [deepcopy(definition)]
    service = get_config_service(ctx)
    service.initialize_decoders()
    with patch('http_api.settings_handlers.apply_runtime_settings', return_value=[]):
        service.commit('settings', {'alerts': {}}, expected_revision=0)
    submit(ctx, {'revision': 1, 'domains': [], key: [deepcopy(definition)]})
    # The UI/CRUD includes decoder_type, unlike old saved definitions.
    submit(ctx, {'revision': 2, **deepcopy(definition), 'decoder_type': kind}, handle_decoders_custom_put)
    stored = service.snapshot()[key][0]
    assert stored['steps'] == definition['steps']
    assert json.loads(Path(ctx.config_path).read_text())[key][0]['steps'] == definition['steps']
    view = decoder_registry.snapshot_registry()
    assert (view.txt if kind == 'TXT' else view.a)['legacy_custom'](['192.0.2.1']) == ['192.0.2.1']
    changed = deepcopy(definition)
    changed['steps'][0]['choice']['values'].append(2)
    assert_rejected(ctx, handle_decoders_custom_put, {'revision': 3, **changed, 'decoder_type': kind})
    changed = deepcopy(definition)
    changed['name'] = 'renamed_is_new'
    assert_rejected(ctx, handle_decoders_custom_put, {'revision': 3, **changed, 'decoder_type': kind})
    # Removing obsolete ignored fields is a valid explicit repair.
    submit(ctx, {'revision': 3, 'name': definition['name'], 'decoder_type': kind,
                 'steps': [{'op': 'ascii'}]}, handle_decoders_custom_put)
    assert service.snapshot()[key][0]['steps'] == [{'op': 'ascii'}]


@pytest.mark.parametrize('kind', ['TXT', 'A'])
@pytest.mark.parametrize('steps', [
    [{'op': 'ascii'}] * 13,
    [{'op': 'regex', 'pattern': '(a+)+$'}],
    [{'op': 'regex', 'pattern': '(a)' * 101}],
    [{'op': 'xor_hex', 'key': 'ab' * 65}],
    [{'op': 'ascii', 'choice': 'x' * 2001}],
])
def test_grandfathering_does_not_bypass_historical_step_bounds(tmp_path, kind, steps):
    ctx = persisted_context(tmp_path)
    key = 'custom_decoders' if kind == 'TXT' else 'custom_a_decoders'
    ctx.shared_config[key] = [{'name': 'unsafe_saved', 'steps': steps}]
    before = decoder_registry.snapshot_registry()
    with pytest.raises(ConfigError):
        get_config_service(ctx).initialize_decoders()
    assert decoder_registry.snapshot_registry() == before
    assert_rejected(ctx, handle_config_post, {'revision': 0, key: deepcopy(ctx.shared_config[key])})


def test_same_default_method_does_not_erase_legacy_alias_on_noop_bulk(tmp_path):
    ctx = persisted_context(tmp_path)
    old = {'name': 'test.eth', 'type': 'ENS', 'ens_xor_byte': '0x00',
           'ens_options': {'choice': 'old'}}
    ctx.shared_config['domains'] = [deepcopy(old)]
    # UI explicitly selects the formerly implicit native default method.
    incoming = {**deepcopy(old), 'ens_decode': 'ipv6_5to8_xor'}
    submit(ctx, {'revision': 0, 'domains': [incoming]})
    stored = get_config_service(ctx).snapshot()['domains'][0]
    assert stored['ens_options'] == old['ens_options']
    assert stored['ens_xor_byte'] == old['ens_xor_byte']


def test_noop_sns_runtime_fallback_aliases_are_preserved(tmp_path):
    ctx = persisted_context(tmp_path)
    old = {'name': 'test.sol', 'type': 'SNS', 'ens_decode': 'ipv6_5to8_xor',
           'ens_options': {'choice': {'raw': [1]}}}
    ctx.shared_config['domains'] = [deepcopy(old)]
    submit(ctx, {'revision': 0, 'domains': [deepcopy(old)]})
    assert get_config_service(ctx).snapshot()['domains'] == [old]
    changed = deepcopy(old)
    changed['ens_options']['choice']['raw'].append(2)
    assert_rejected(ctx, handle_config_post, {'revision': 1, 'domains': [changed]})
    # A changed target can explicitly migrate to the canonical, valid API.
    repaired = {'name': 'test.sol', 'type': 'SNS', 'sns_decode': 'ipv6_5to8_xor',
                'sns_options': {'xor_byte': '0x00'}}
    submit(ctx, {'revision': 1, 'domains': [repaired]})
    assert get_config_service(ctx).snapshot()['domains'] == [repaired]


def test_later_duplicate_does_not_replace_first_changed_valid_options(tmp_path):
    ctx = persisted_context(tmp_path)
    old = {'name': 'test.eth', 'type': 'ENS', 'ens_options': {'choice': 'old'}}
    ctx.shared_config['domains'] = [deepcopy(old)]
    repaired = {'name': 'test.eth', 'type': 'ENS', 'ens_options': {'xor_byte': '0x00'}}
    submit(ctx, {'revision': 0, 'domains': [repaired, deepcopy(old)]})
    assert get_config_service(ctx).snapshot()['domains'] == [repaired]
