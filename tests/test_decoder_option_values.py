"""R43 value/required-field grammar through configuration and manual preview."""
from copy import deepcopy
import json
from pathlib import Path

import pytest

import decoder_registry
from ens_decoder import decode_ens_hidden_ips
from http_api.config_post import handle_config_post
from http_api.decoder_crud import handle_decoders_custom_preview, handle_decoders_custom_put
from monitor.config_service import ConfigError, get_config_service
from tests.test_config_revision import request
from tests.test_decoder_option_admission import assert_rejected, persisted_context, restore_registry  # noqa: F401


BAD_OPTIONS = [
    ('ipv6_5to8_xor', value) for value in ([], False, 0, 'null', '[]', 'false', '{bad')
] + [
    ('ipv6_5to8_xor', {'xor_byte': value})
    for value in (True, False, 1.5, -1, 256, None, '', '0x', 'garbage', '0xggA5', {}, [])
] + [
    ('ROL3210_decode', {'key_u32': value})
    for value in (True, 1.5, -1, 4294967296, None, '', 'not-a-key', '0x100000000')
] + [
    ('ROL3210_decode', {'segment': value}) for value in (True, 5, '', 'first4', [], None)
] + [
    ('ipv6_last4_xor32', {'plain_ipv4': value}) for value in ('maybe', 2, 0.5, [], None, '')
] + [
    ('sha256_hmac_xor', {}),
    ('sha256_hmac_xor', {'key_hex': 'a'}),
    ('sha256_hmac_xor', {'key_hex': '0x12'}),
    ('sha256_hmac_xor', {'key_hex': 'aa bb'}),
    ('sha256_hmac_xor', {'key_hex': 'aa' * 257}),
    ('sha256_hmac_xor', {'key_hex': False}),
    ('sha256_hmac_xor', {'key_hex': 'aa', 'marker': ''}),
    ('sha256_hmac_xor', {'key_hex': 'aa', 'marker': 'x' * 65}),
    ('sha256_hmac_xor', {'key_hex': 'aa', 'marker': None}),
    ('none', {'xor_byte': 0}),
]


@pytest.mark.parametrize('kind', ['ENS', 'SNS'])
@pytest.mark.parametrize('method,options', BAD_OPTIONS)
def test_malformed_builtin_options_never_persist(tmp_path, kind, method, options):
    ctx = persisted_context(tmp_path)
    prefix = kind.lower()
    assert_rejected(ctx, handle_config_post, {'revision': 0, 'domains': [{
        'name': 'test.eth' if kind == 'ENS' else 'test.sol', 'type': kind,
        f'{prefix}_decode': method, f'{prefix}_options': options,
    }]})


@pytest.mark.parametrize('method', [False, 0, [], {}, 'missing'])
def test_explicit_invalid_method_does_not_select_default(tmp_path, method):
    ctx = persisted_context(tmp_path)
    assert_rejected(ctx, handle_config_post, {'revision': 0, 'domains': [{
        'name': 'test.eth', 'type': 'ENS', 'ens_decode': method,
    }]})


@pytest.mark.parametrize('legacy', [True, 256, 'bad!', []])
def test_malformed_legacy_alias_cannot_hide_behind_modern_value(tmp_path, legacy):
    ctx = persisted_context(tmp_path)
    assert_rejected(ctx, handle_config_post, {'revision': 0, 'domains': [{
        'name': 'test.eth', 'type': 'ENS', 'ens_xor_byte': legacy,
        'ens_options': {'xor_byte': '0xA5'},
    }]})


BAD_STEPS = [
    [{'op': 'regex'}], [{'op': 'regex', 'pattern': '(a)', 'group': True}],
    [{'op': 'regex', 'pattern': '(a)', 'group': -1}],
    [{'op': 'regex', 'pattern': '(a)', 'group': 2}],
    [{'op': 'regex', 'pattern': '(a)', 'group': '1'}],
    [{'op': 'regex', 'pattern': '(?P<ip>a)', 'group': 'missing'}],
    [{'op': 'regex', 'pattern': 'no_capture'}],
    [{'op': 'regex', 'pattern': '(a)', 'group': None}],
    [{'op': 'regex', 'pattern': '(a+)+$'}],
    [{'op': 'regex', 'pattern': 'x' * 301}],
    [{'op': 'xor_hex'}], [{'op': 'xor_hex', 'key': ''}],
    [{'op': 'xor_hex', 'key': 'a'}], [{'op': 'xor_hex', 'key': '0xAA'}],
    [{'op': 'xor_hex', 'key': 0}], [{'op': 'xor_hex', 'key': 'GG'}],
    [{'op': 'xor_hex', 'key': 'aa' * 65}],
    [{'op': 'ascii', 'key': 'ignored'}], [{'op': 'base64', 'key': 'ignored'}],
    [{'op': 'urlsafe_b64', 'unexpected': 0}], [{'op': 'extract_ip_prefix', 'key': 0}],
    [{'op': []}], [], [{'op': 'ascii'}] * 13,
]


@pytest.mark.parametrize('kind', ['TXT', 'A'])
@pytest.mark.parametrize('steps', BAD_STEPS)
def test_invalid_step_fields_rejected_by_upsert_and_preview(tmp_path, kind, steps):
    ctx = persisted_context(tmp_path)
    data = {'revision': 0, 'name': 'strict_steps', 'decoder_type': kind, 'steps': steps}
    assert_rejected(ctx, handle_decoders_custom_put, data)
    result = assert_rejected(ctx, handle_decoders_custom_preview, {**data, 'sample': ''})
    assert result['decoded'] == [] and result['decoded_count'] == 0


@pytest.mark.parametrize('key', [True, 1.5, -1, 4294967296, None, '', 'junkE7708E59', 'xyz', '0x1', '256.0.0.1'])
def test_xor32_values_rejected_in_bulk_and_preview(tmp_path, key):
    ctx = persisted_context(tmp_path)
    steps = [{'op': 'xor32_ipv4', 'key_hex': key}]
    assert_rejected(ctx, handle_config_post, {'revision': 0, 'custom_a_decoders': [{
        'name': 'strict_xor32', 'steps': steps,
    }]})
    assert_rejected(ctx, handle_decoders_custom_preview, {'decoder_type': 'A', 'steps': steps, 'sample': ''})


@pytest.mark.parametrize('method,options', [
    ('ipv6_5to8_xor', {}), ('ipv6_5to8_xor', {'xor_byte': 0}),
    ('ipv6_5to8_xor', {'xor_byte': '165'}), ('ipv6_5to8_xor', {'xor_byte': ' A5 '}),
    ('ipv6_5to8_xor', {'xor_byte': '0XA5'}),
    ('ROL3210_decode', {'key_u32': '0x00400454', 'segment': '13to16'}),
    ('ROL3210_decode', {'key_u32': '00400454', 'segment': ' LAST4 '}),
    ('ROL3210_decode', {'key_u32': '4195412', 'segment': '5to8'}),
    ('betavpn_network_full', {'key_u32': '00_40_04_54'}),
    ('ipv6_last4_xor32', {'key_u32': 4294967295, 'plain_ipv4': 'YES'}),
    ('ipv6_last4_xor32', {'key_u32': 0, 'plain_ipv4': 0}),
    ('ipv4_literals', {}), ('none', {}), ('legacy_doc_sample', {}),
    ('sha256_hmac_xor', {'key_hex': 'ab' * 256, 'marker': 'x' * 64}),
])
@pytest.mark.parametrize('as_json', [False, True])
def test_valid_builtin_spellings_preserved_and_caller_detached(tmp_path, method, options, as_json):
    ctx = persisted_context(tmp_path)
    supplied = json.dumps(options) if as_json else deepcopy(options)
    domain = {'name': 'test.eth', 'type': 'ENS', 'ens_decode': method, 'ens_options': supplied}
    original = deepcopy(domain)
    service = get_config_service(ctx)
    result = service.commit('config', {'domains': [domain]}, expected_revision=0)
    stored = service.snapshot()['domains'][0]
    assert stored.get('ens_options', {}) == options
    assert domain == original
    record = '2001:db8:12e7:13d7::1'
    assert decode_ens_hidden_ips(record, method, stored.get('ens_options')) == decode_ens_hidden_ips(record, method, options)
    if options:
        result['config']['domains'][0]['ens_options'].clear()
        if isinstance(supplied, dict):
            supplied.clear()
        assert service.snapshot()['domains'][0] == stored
    assert json.loads(Path(ctx.config_path).read_text())['domains'][0] == stored
    with pytest.raises(ConfigError) as error:
        service.commit('config', {'domains': [domain]}, expected_revision=0)
    assert error.value.status == 409


@pytest.mark.parametrize('kind,steps,sample,expected', [
    ('TXT', [{'op': 'regex', 'pattern': '(?P<ip>192[.]0[.]2[.]1)', 'group': 'ip'}], '192.0.2.1', ['192.0.2.1']),
    ('A', [{'op': 'regex', 'pattern': '192[.]0[.]2[.]1', 'group': 0}], '192.0.2.1', ['192.0.2.1']),
    ('TXT', [{'op': 'base64'}, {'op': 'xor_hex', 'key': '00 00'}, {'op': 'ascii'}], 'MTkyLjAuMi4x', ['192.0.2.1']),
    ('TXT', [{'op': 'urlsafe_b64'}, {'op': 'extract_ip_prefix'}], 'MTkyLjAuMi4xOjgw', ['192.0.2.1']),
    ('TXT', [{'op': 'ascii'}] * 12, '192.0.2.1', ['192.0.2.1']),
    *[('A', [{'op': 'xor32_ipv4', 'key_hex': key}], '192.0.2.1', ['192.0.2.1'])
      for key in (0, '00000000', '0x00000000', '00 00 00 00', '0.0.0.0')],
    ('A', [{'op': 'xor32_ipv4', 'key': 0, 'key_hex': 'E7708E59'}], '192.0.2.1', ['192.0.2.1']),
    ('A', [{'op': 'xor32_ipv4'}], '231.112.142.88', ['0.0.0.1']),
])
def test_manual_valid_steps_keep_runtime_semantics(tmp_path, kind, steps, sample, expected):
    ctx = persisted_context(tmp_path)
    data = {'revision': 0, 'name': 'valid_steps', 'decoder_type': kind, 'steps': steps}
    original = deepcopy(data)
    service = get_config_service(ctx)
    service.commit('decoder_create', data, expected_revision=0)
    view = decoder_registry.snapshot_registry()
    decoder = (view.txt if kind == 'TXT' else view.a)['valid_steps']
    assert decoder([sample]) == expected
    preview = request({'decoder_type': kind, 'steps': steps, 'sample': sample})
    handle_decoders_custom_preview(ctx, preview)
    assert preview.status == 200
    assert json.loads(preview.wfile.getvalue())['decoded'] == expected
    assert data == original
    steps[0]['op'] = 'mutated'
    assert decoder([sample]) == expected
    assert service.catalog()['custom_all'][0]['steps'] == original['steps']
