"""IR-2: only the first effective saved target can authorize its replacement."""
from copy import deepcopy
import json
from pathlib import Path
from unittest.mock import patch

import pytest

import config_manager
import decoder_registry
from decoder_validation import prepare_domain_decoders
from http_api.config_post import handle_config_post
from monitor.config_service import ConfigError, get_config_service
from tests.test_decoder_option_admission import assert_rejected, persisted_context, restore_registry  # noqa: F401
from tests.test_decoder_option_legacy import submit


def duplicate_targets(kind):
    field = kind.lower() + '_options'
    first = {'name': 'duplicate.eth' if kind == 'ENS' else 'duplicate.sol', 'type': kind,
             field: {'opaque': {'version': 'first', 'choice': [True]}}}
    second = {**deepcopy(first), field: {'opaque': {'version': 'second', 'choice': [True]}}}
    return first, second


def saved_context(tmp_path, domains):
    ctx = persisted_context(tmp_path)
    saved = get_config_service(ctx).snapshot()
    saved['domains'] = deepcopy(domains)
    config_manager.write_config(ctx.config_path, saved)
    ctx.shared_config.update(config_manager.read_config(ctx.config_path))
    get_config_service(ctx).initialize_decoders()
    return ctx


@pytest.mark.parametrize('kind', ['ENS', 'SNS'])
def test_saved_duplicate_identity_noop_preserves_first_retained_options(tmp_path, kind):
    first, second = duplicate_targets(kind)
    ctx = saved_context(tmp_path, [first, second])
    service = get_config_service(ctx)
    assert config_manager.normalize_domains(service.snapshot()['domains']) == [first]
    body = {'revision': 0, 'domains': [deepcopy(first), deepcopy(second)], 'interval': 17,
            'servers': [], 'custom_decoders': [], 'custom_a_decoders': []}
    original = deepcopy(body)
    result = submit(ctx, body)
    assert result['revision'] == 1
    assert service.snapshot()['interval'] == 17
    assert service.snapshot()['domains'] == [first]
    assert json.loads(Path(ctx.config_path).read_text())['domains'] == [first]
    assert body == original
    # Caller mutation cannot mutate committed configuration or the old input.
    body['domains'][0][kind.lower() + '_options']['opaque']['choice'].append('caller')
    assert service.snapshot()['domains'] == [first]
    assert json.loads(Path(ctx.config_path).read_text())['domains'] == [first]
    assert original['domains'] == [first, second]
    registry = decoder_registry.snapshot_registry()
    image = Path(ctx.config_path).read_bytes()
    before = service.snapshot()
    with pytest.raises(ConfigError) as stale:
        service.commit('config', original, expected_revision=0)
    assert stale.value.status == 409
    assert service.snapshot() == before
    assert decoder_registry.snapshot_registry() == registry
    assert Path(ctx.config_path).read_bytes() == image


@pytest.mark.parametrize('kind', ['ENS', 'SNS'])
@pytest.mark.parametrize('form', ['json', 'legacy_alias'])
def test_duplicate_noop_retains_raw_first_representation_and_detaches(kind, form):
    first, second = duplicate_targets(kind)
    field = kind.lower() + '_options'
    if form == 'json':
        first[field] = json.dumps(first[field], indent=2)
        second[field] = json.dumps(second[field])
    elif kind == 'ENS':
        first['ens_xor_byte'] = '0x00'
        second['ens_xor_byte'] = '0x01'
    else:
        for target in (first, second):
            target['ens_decode'] = 'ipv6_5to8_xor'
            target['ens_options'] = target.pop(field)
    previous = [first, second]
    incoming = deepcopy(previous)
    original = deepcopy(previous)
    admitted = prepare_domain_decoders(incoming, previous)
    assert admitted == [first]
    assert incoming == previous == original
    if form == 'json':
        admitted[0][field] = '{}'
    else:
        admitted[0]['ens_options']['opaque']['choice'].append('result')
    assert incoming == previous == original
    incoming[0][field if form == 'json' else 'ens_options'] = {'changed': True}
    assert previous == original


@pytest.mark.parametrize('kind', ['ENS', 'SNS'])
@pytest.mark.parametrize('change', [
    'reorder', 'promote', 'prepend_discarded', 'new_discarded', 'changed_discarded',
    'discarded_bool_to_int', 'discarded_int_to_bool', 'discarded_method',
    'first_method', 'new_identity',
])
def test_changed_or_promoted_opaque_duplicates_are_not_grandfathered(tmp_path, kind, change):
    first, second = duplicate_targets(kind)
    field = kind.lower() + '_options'
    if change == 'discarded_int_to_bool':
        second[field]['opaque']['choice'] = [1]
    ctx = saved_context(tmp_path, [first, second])
    incoming = deepcopy([first, second])
    if change == 'reorder':
        incoming.reverse()
    elif change == 'promote':
        incoming = [deepcopy(second)]
    elif change == 'prepend_discarded':
        incoming.insert(0, deepcopy(second))
    elif change == 'new_discarded':
        new = deepcopy(second)
        new[field]['opaque']['version'] = 'new'
        incoming.append(new)
    elif change == 'changed_discarded':
        incoming[1][field]['opaque']['version'] = 'changed'
    elif change == 'discarded_bool_to_int':
        incoming[1][field]['opaque']['choice'] = [1]
    elif change == 'discarded_int_to_bool':
        incoming[1][field]['opaque']['choice'] = [True]
    elif change in ('discarded_method', 'first_method'):
        incoming[1 if change == 'discarded_method' else 0][kind.lower() + '_decode'] = 'none'
    else:
        incoming[1]['name'] = 'different.eth' if kind == 'ENS' else 'different.sol'
    assert_rejected(ctx, handle_config_post, {'revision': 0, 'domains': incoming, 'interval': 17})


@pytest.mark.parametrize('kind', ['ENS', 'SNS'])
def test_valid_first_repair_with_unchanged_discarded_duplicates_is_allowed(tmp_path, kind):
    first, second = duplicate_targets(kind)
    ctx = saved_context(tmp_path, [first, second])
    repaired = {'name': first['name'], 'type': kind, kind.lower() + '_decode': 'none'}
    submit(ctx, {'revision': 0, 'domains': [repaired, first, second]})
    assert get_config_service(ctx).snapshot()['domains'] == [repaired]
    assert json.loads(Path(ctx.config_path).read_text())['domains'] == [repaired]
    # Once discarded values are absent from committed state, they cannot return as opaque input.
    assert_rejected(ctx, handle_config_post, {'revision': 1, 'domains': [repaired, second]})


@pytest.mark.parametrize('kind', ['ENS', 'SNS'])
def test_new_valid_discarded_options_use_fresh_validation(tmp_path, kind):
    first, _ = duplicate_targets(kind)
    ctx = saved_context(tmp_path, [first])
    valid = {'name': first['name'], 'type': kind, kind.lower() + '_decode': 'none'}
    submit(ctx, {'revision': 0, 'domains': [first, valid]})
    assert get_config_service(ctx).snapshot()['domains'] == [first]


@pytest.mark.parametrize('kind', ['ENS', 'SNS'])
def test_skipped_blank_target_does_not_claim_first_retained_slot(kind):
    field = kind.lower() + '_options'
    ignored = {'name': '', 'type': kind, kind.lower() + '_decode': 'none'}
    # Both raw identities have an empty name, but only the dot survives normalize_domains.
    retained = {'name': '.', 'type': kind, field: '{"opaque":{"choice":[true]}}'}
    original = [ignored, retained]
    assert config_manager.domain_identity(ignored) == config_manager.domain_identity(retained)
    assert len(config_manager.normalize_domains(original)) == 1
    assert prepare_domain_decoders(deepcopy(original), original) == [retained]


def test_prior_matching_uses_actual_normalized_identity_not_raw_falsy_alias():
    first, _ = duplicate_targets('ENS')
    first['ens_node'] = 0
    second = {**deepcopy(first), 'ens_node': '', 'ens_options': '{"opaque":"second"}'}
    assert config_manager.domain_identity(first) == config_manager.domain_identity(second)
    expected = config_manager.normalize_domains([first, second])
    assert len(expected) == 2
    admitted = prepare_domain_decoders([deepcopy(first), deepcopy(second)], [first, second])
    assert [config_manager.domain_identity(row) for row in admitted] == [
        config_manager.domain_identity(row) for row in expected]
    assert admitted[0]['ens_options'] == first['ens_options']
    assert admitted[1]['ens_options'] == second['ens_options']


@pytest.mark.parametrize('kind', ['ENS', 'SNS'])
def test_successful_direct_commit_detaches_nested_request_and_receipt(tmp_path, kind):
    first, second = duplicate_targets(kind)
    ctx = saved_context(tmp_path, [first, second])
    service = get_config_service(ctx)
    body = {'domains': deepcopy([first, second]), 'interval': 17}
    result = service.commit('config', body, expected_revision=0)
    committed = service.snapshot()
    image = Path(ctx.config_path).read_bytes()
    field = kind.lower() + '_options'
    body['domains'][0][field]['opaque']['choice'].append('request')
    result['config']['domains'][0][field]['opaque']['choice'].append('receipt')
    assert service.snapshot() == committed
    assert Path(ctx.config_path).read_bytes() == image
    assert committed['domains'] == [first]


@pytest.mark.parametrize('kind', ['ENS', 'SNS'])
def test_duplicate_refusal_does_not_reach_effects_or_disable_service(tmp_path, kind):
    first, second = duplicate_targets(kind)
    ctx = saved_context(tmp_path, [first, second])
    service = get_config_service(ctx)
    with patch.object(decoder_registry, 'publish', wraps=decoder_registry.publish) as publish:
        assert_rejected(ctx, handle_config_post, {'revision': 0, 'domains': [second, first]})
    publish.assert_not_called()
    submit(ctx, {'revision': 0, 'interval': 23})
    assert service.snapshot()['interval'] == 23
    assert service.snapshot()['domains'] == [first, second]
