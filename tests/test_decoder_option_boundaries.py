"""R43 before-work admission and explicit existing-file compatibility policy."""
from copy import deepcopy
import io
import json
from pathlib import Path
from unittest.mock import patch

import pytest

import config_manager
import decoder_registry
import http_api_handlers
import http_server
from http_api.config_post import handle_config_post
from http_api.decoder_crud import handle_decoders_custom_preview
from monitor.config_service import get_config_service
from tests.test_config_revision import request
from tests.test_decoder_option_admission import assert_rejected, persisted_context, restore_registry  # noqa: F401


def precheck(ctx, payload):
    handler_cls = http_server.make_handler(ctx.shared_config, ctx.config_lock, None, None, {}, {})
    handler = object.__new__(handler_cls)
    body = json.dumps(payload).encode()
    handler.headers = {'Content-Length': str(len(body))}
    handler.rfile = io.BytesIO(body)
    captured = {}
    handler._send_json = lambda obj, code=200: captured.update(payload=obj, status=code)
    handler_cls._handle_domain_precheck(handler)
    return captured


@pytest.mark.parametrize('kind,method,options', [
    ('ENS', 'ipv6_5to8_xor', {'xor_btye': '0x00'}),
    ('ENS', 'ipv6_5to8_xor', {'xor_byte': True}),
    ('ENS', 'sha256_hmac_xor', {}),
    ('ENS', 'ipv4_literals', {'suffix_is_port': 'maybe'}),
    ('SNS', 'ROL3210_decode', {'unexpected': True}),
    ('SNS', 'ROL3210_decode', {'key_u32': 'garbage'}),
    ('SNS', 'ROL3210_decode', {'segment': 'first4'}),
])
def test_precheck_rejects_before_any_lookup(tmp_path, kind, method, options):
    ctx = persisted_context(tmp_path)
    before = get_config_service(ctx).snapshot()
    image = Path(ctx.config_path).read_bytes()
    prefix = kind.lower()
    data = {'domain': 'test.eth' if kind == 'ENS' else 'test.sol', 'type': kind,
            f'{prefix}_decode': method, f'{prefix}_options': options,
            'ens_rpc_url': 'https://rpc.invalid', 'sns_proxy_hosts': ['https://sns.invalid'],
            'include_vt': False}
    with patch.object(http_api_handlers, 'fetch_ens_text_record', return_value='') as ens, \
         patch.object(http_api_handlers, 'fetch_sns_txt_record', return_value='') as sns, \
         patch.object(http_api_handlers, 'query_dns', return_value=[]) as dns:
        result = precheck(ctx, data)
    assert result['status'] == 400, result
    ens.assert_not_called()
    sns.assert_not_called()
    dns.assert_not_called()
    assert get_config_service(ctx).snapshot() == before
    assert Path(ctx.config_path).read_bytes() == image


@pytest.mark.parametrize('legacy', [True, 256, 'oops', []])
def test_precheck_checks_legacy_value_before_string_coercion(tmp_path, legacy):
    ctx = persisted_context(tmp_path)
    with patch.object(http_api_handlers, 'fetch_ens_text_record', return_value='') as fetch:
        result = precheck(ctx, {'domain': 'test.eth', 'type': 'ENS', 'ens_xor_byte': legacy,
                                'ens_rpc_url': 'https://rpc.invalid', 'include_vt': False})
    assert result['status'] == 400
    fetch.assert_not_called()


@pytest.mark.parametrize('legacy', [0, '0x00', ' 0 '])
def test_domain_add_legacy_alias_retains_effective_options(tmp_path, legacy):
    ctx = persisted_context(tmp_path)
    data = {'name': 'test.eth', 'type': 'ENS', 'ens_xor_byte': legacy,
            'ens_options': {'suffix_is_port': False}}
    original = deepcopy(data)
    service = get_config_service(ctx)
    with patch.object(http_api_handlers, 'fetch_ens_text_record', return_value='2001:db8:c000:201::1') as fetch:
        checked = precheck(ctx, {**data, 'domain': data['name'], 'ens_rpc_url': 'https://rpc.invalid', 'include_vt': False})
    assert checked['status'] == 200
    fetch.assert_called_once()
    assert checked['payload']['managed_ips'] == ['192.0.2.1']
    result = service.commit('config', {'domains': [data]}, expected_revision=0)
    options = result['config']['domains'][0]['ens_options']
    assert options == {'suffix_is_port': False, 'xor_byte': str(legacy).strip()}
    assert data == original
    assert service.snapshot()['domains'][0]['ens_options'] == options
    assert json.loads(Path(ctx.config_path).read_text())['domains'][0]['ens_options'] == options


@pytest.mark.parametrize('kind', ['ENS', 'SNS', 'TXT', 'A'])
def test_saved_legacy_options_publish_without_migration(tmp_path, kind):
    ctx = persisted_context(tmp_path)
    if kind in ('ENS', 'SNS'):
        prefix = kind.lower()
        ctx.shared_config['domains'] = [{'name': 'test.eth', 'type': kind,
                                         f'{prefix}_options': {'nested': {'opaque': [1]}}}]
    else:
        key = 'custom_decoders' if kind == 'TXT' else 'custom_a_decoders'
        ctx.shared_config[key] = [{'name': 'old_ignored', 'steps': [{'op': 'ascii', 'ignored': True}]}]
    path = Path(ctx.config_path)
    expected = get_config_service(ctx).snapshot()
    path.write_text(json.dumps(expected), encoding='utf-8')
    image = path.read_bytes()
    # Explicit compatibility policy: existing files use historical bounds and
    # factories, not fresh mutation admission; opaque fields remain evidence.
    get_config_service(ctx).initialize_decoders()
    assert path.read_bytes() == image
    assert get_config_service(ctx).snapshot() == expected
    if kind in ('TXT', 'A'):
        view = decoder_registry.snapshot_registry()
        assert (view.txt if kind == 'TXT' else view.a)['old_ignored'](['192.0.2.1']) == ['192.0.2.1']
    # Raw readers still preserve evidence, rather than silently sanitizing it.
    assert config_manager.read_config(ctx.config_path) == expected


def test_legacy_raw_domain_options_do_not_block_unrelated_settings_writes(tmp_path):
    ctx = persisted_context(tmp_path)
    opaque = {'nested': {'values': [1]}, 'choice': 'original'}
    domain = {'name': 'test.eth', 'type': 'ENS', 'ens_options': deepcopy(opaque)}
    ctx.shared_config['domains'] = [deepcopy(domain)]
    service = get_config_service(ctx)
    # This is not domain mutation admission; keep historical opaque raw data.
    service.commit('config', {'interval': 20}, expected_revision=0)
    with patch('http_api.settings_handlers.apply_runtime_settings', return_value=[]):
        service.commit('settings', {'alerts': {}}, expected_revision=1)
    assert service.snapshot()['domains'] == [domain]
    assert config_manager.read_config(ctx.config_path)['domains'] == [domain]
    # Full-form/no-op bulk saves preserve the same identity/method/options.
    handler = request({'revision': 2, 'domains': [domain]})
    handle_config_post(ctx, handler)
    assert handler.status == 200
    assert service.snapshot()['domains'] == [domain]
    changed = deepcopy(domain)
    changed['ens_options']['choice'] = 'changed'
    assert_rejected(ctx, handle_config_post, {'revision': 3, 'domains': [changed]})


def test_aggregate_step_character_limit_is_still_exact(tmp_path):
    ctx = persisted_context(tmp_path)
    # regex contributes len('regex') + len(pattern) + len('0'); noncapturing
    # literals with group 0 are valid, so this exercises the meter not syntax.
    steps = [{'op': 'regex', 'pattern': 'a' * 300, 'group': 0} for _ in range(6)]
    steps += [{'op': 'regex', 'pattern': 'a' * 158, 'group': 0}]
    assert sum(len(str(v)) for step in steps for v in step.values()) == 2000
    handler = request({'steps': steps, 'sample': ''})
    handle_decoders_custom_preview(ctx, handler)
    assert handler.status == 200
    steps[-1]['pattern'] += 'a'
    assert_rejected(ctx, handle_decoders_custom_preview, {'steps': steps, 'sample': ''})


def test_startup_accepts_valid_closed_decoders_without_rewriting_saved_data(tmp_path):
    ctx = persisted_context(tmp_path)
    ctx.shared_config['domains'] = [{'name': 'test.eth', 'type': 'ENS', 'ens_xor_byte': '0x00'}]
    ctx.shared_config['custom_decoders'] = [{'name': 'start_valid', 'steps': [{'op': 'ascii'}]}]
    path = Path(ctx.config_path)
    snapshot = get_config_service(ctx).snapshot()
    path.write_text(json.dumps(snapshot), encoding='utf-8')
    image = path.read_bytes()
    get_config_service(ctx).initialize_decoders()
    assert path.read_bytes() == image
    assert get_config_service(ctx).snapshot() == snapshot
    assert decoder_registry.snapshot_registry().txt['start_valid'](['192.0.2.1']) == ['192.0.2.1']
