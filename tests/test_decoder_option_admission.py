"""R43 mutation admission: real handlers, CAS, disk and registry boundaries."""
from copy import deepcopy
import json
from pathlib import Path
from unittest.mock import patch

import pytest

import a_decoder  # noqa: F401 -- initialize both builtin registry maps
import decoder_registry
import txt_decoder  # noqa: F401
from decoder_validation import prepare_domain_decoders
from ens_decoder import decode_ens_hidden_ips
from http_api.config_post import handle_config_post
from http_api.decoder_crud import handle_decoders_custom_post
from models import DomainSpec
from monitor.collect import collect_snapshot
from monitor.config_service import get_config_service
from monitor.repository import normalized_domain_specs
from tests.test_config_revision import context, request


WATCH = {'type': 'ENS', 'name': 'chinkon.eth', 'ens_text_key': 'your_public_ip',
         'ens_decode': 'be4f66c1_ipv4'}


@pytest.fixture(autouse=True)
def restore_registry():
    before = decoder_registry.snapshot_registry()
    yield
    decoder_registry.publish(before)


def persisted_context(tmp_path, **config):
    ctx = context(domains=[], custom_decoders=[], custom_a_decoders=[], **config)
    ctx.config_path = str(tmp_path / 'config.json')
    Path(ctx.config_path).write_text(json.dumps(ctx.shared_config), encoding='utf-8')
    get_config_service(ctx)
    return ctx


def assert_rejected(ctx, handler_fn, payload):
    service = get_config_service(ctx)
    before = service.snapshot()
    image = Path(ctx.config_path).read_bytes()
    registry = decoder_registry.snapshot_registry()
    original = deepcopy(payload)
    handler = request(payload)
    with patch('config_manager.write_config', wraps=__import__('config_manager').write_config) as write:
        handler_fn(ctx, handler)
    assert handler.status == 400, handler.wfile.getvalue()
    write.assert_not_called()
    assert service.snapshot() == before
    assert Path(ctx.config_path).read_bytes() == image
    assert decoder_registry.snapshot_registry() == registry
    assert payload == original
    return json.loads(handler.wfile.getvalue())


@pytest.mark.parametrize('kind,method,options', [
    ('ENS', 'ipv6_5to8_xor', {'xor_btye': '0x00'}),
    ('SNS', 'ROL3210_decode', {'key_32': '0x00'}),
])
def test_unknown_builtin_option_rejected_before_cas_persistence(tmp_path, kind, method, options):
    ctx = persisted_context(tmp_path)
    prefix = kind.lower()
    assert_rejected(ctx, handle_config_post, {'revision': 0, 'domains': [{
        'name': 'example.eth' if kind == 'ENS' else 'example.sol', 'type': kind,
        f'{prefix}_decode': method, f'{prefix}_options': options,
    }]})


@pytest.mark.parametrize('saved,incoming', [
    (WATCH, dict(WATCH, name='chinkon.eth.')),
    (WATCH, dict(WATCH, ens_text_key='your_public_ip ')),
    (dict(WATCH, ens_options='[]'), dict(WATCH, ens_options='[]')),
])
def test_watch_always_revalidates_raw_target_before_save(tmp_path, saved, incoming):
    ctx = persisted_context(tmp_path)
    ctx.shared_config['domains'] = [deepcopy(saved)]
    assert_rejected(ctx, handle_config_post, {'revision': 0, 'domains': [incoming]})


@pytest.mark.parametrize('normalized', [False, True], ids=['direct', 'saved'])
@pytest.mark.parametrize('invalid', [
    *({'ens_options': value} for value in ([], False, 0, 'null', '[]', '{bad')),
    {'ens_text_key': 'your_public_ip '}, {'ens_xor_byte': ' '},
])
def test_invalid_watch_never_reaches_provider(normalized, invalid):
    target = {**WATCH, **invalid}
    spec = normalized_domain_specs([target])[0] if normalized else DomainSpec(**target)
    with patch('monitor.collect.fetch_ens_text_record', return_value='0xf83d6b6c') as fetch:
        result = collect_snapshot(spec, 'https://rpc.invalid')
    fetch.assert_not_called()
    assert result.query.status == 'error' and result.snapshot is None


def test_repaired_watch_reaches_provider_with_bound_source():
    repaired = prepare_domain_decoders([dict(WATCH, ens_options='{}')], [dict(WATCH, ens_options='[]')])
    target, = normalized_domain_specs(repaired)
    with patch('monitor.collect.fetch_ens_text_record', return_value='0xf83d6b6c') as fetch:
        snap = collect_snapshot(target, 'https://rpc.invalid').snapshot
    fetch.assert_called_once_with('https://rpc.invalid', WATCH['name'], WATCH['ens_text_key'],
                                  ens_node=None, resolver_address=None, watch_profile=True)
    assert snap is not None and snap.decoded_ips == ['31.77.229.53']


def test_saved_sns_watch_alias_cannot_fall_back_to_another_decoder():
    target, = normalized_domain_specs([dict(WATCH, type='SNS', name='fixture.sol')])
    with patch('monitor.collect.fetch_sns_record', return_value='') as fetch:
        result = collect_snapshot(target, 'https://sns.invalid')
    fetch.assert_not_called()
    assert result.query.status == 'error' and result.snapshot is None


def test_saved_watch_rejection_does_not_change_legacy_collection():
    watch, legacy = normalized_domain_specs([
        dict(WATCH, ens_options='{bad'),
        {'type': 'ENS', 'name': 'legacy.eth', 'ens_options': '{bad', 'ens_xor_byte': '0x00'},
    ])
    server = 'https://rpc.invalid'
    with patch('monitor.collect.fetch_ens_text_record', return_value='2001:db8:1234:5678::1') as fetch:
        assert collect_snapshot(watch, server).snapshot is None
        snap = collect_snapshot(legacy, server).snapshot
    fetch.assert_called_once_with(server, 'legacy.eth', 'ipv6', ens_node=None, resolver_address=None)
    assert snap is not None and snap.decoded_ips == ['18.52.86.120']
    assert snap.ens_options == {'xor_byte': '0x00'}
    assert 'ens_watch' not in snap.to_dict()


@pytest.mark.parametrize('options', [
    {'domain': WATCH['name'], 'text_key': WATCH['ens_text_key']},
    json.dumps({'domain': WATCH['name'], 'text_key': WATCH['ens_text_key']}),
    [], False, 0, 'null', '[]', '{bad',
])
def test_standalone_watch_does_not_merge_options_into_source(options):
    source = {'domain': WATCH['name'], 'text_key': WATCH['ens_text_key']}
    record, method = '0xf83d6b6c', WATCH['ens_decode']
    assert decode_ens_hidden_ips(record, method, {}, **source) == ['31.77.229.53']
    assert decode_ens_hidden_ips(record, method, options) == []
    assert decode_ens_hidden_ips(record, method, options, **source) == []


@pytest.mark.parametrize('kind', ['TXT', 'A'])
def test_unknown_custom_step_field_rejected_before_publication(tmp_path, kind):
    ctx = persisted_context(tmp_path)
    assert_rejected(ctx, handle_decoders_custom_post, {
        'revision': 0, 'name': 'closed_probe', 'decoder_type': kind,
        'steps': [{'op': 'ascii', 'unexpected': True}],
    })
