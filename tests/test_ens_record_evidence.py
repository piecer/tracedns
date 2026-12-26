"""Opt-in record interpretation. No provider traffic or actual target names."""
from typing import Any
from unittest.mock import patch

import pytest

from decoder_validation import prepare_domain_decoders
from ens_decoder import ENS_DECODE_METHODS, decode_ens_endpoints, decode_ens_hidden_ips
from models import DomainSpec
from monitor.collect import collect_snapshot
from monitor.repository import normalized_domain_specs


METHOD = 'ipv6_last4_xor32_le_v1'
TARGET: dict[str, Any] = dict(name='example.eth', type='ENS', ens_decode=METHOD, ens_text_key='Description',
                              ens_options={'key_u32': 0})
PROVIDER = 'https://provider.invalid'


def collect(value, **kwargs):
    with patch('monitor.collect.fetch_ens_text_record', return_value=value) as fetch:
        outcome = collect_snapshot(DomainSpec(**{**TARGET, **kwargs}), PROVIDER)
    assert fetch.call_args.args[2] == 'Description'
    return outcome


def test_published_parked_control_and_legacy_order():
    # Public inactive record, 2026-06-23. Expected status is independent of the decoder.
    options = {'key_u32': '0x4ab73ce1'}
    value = '::4bb7:3c9e'
    assert decode_ens_hidden_ips(value, 'ipv6_last4_xor32', options) == ['1.0.0.127']
    assert METHOD in ENS_DECODE_METHODS
    got = collect(value, ens_options=options)
    assert got.query.status == 'ok'
    assert got.snapshot.to_dict()['record_state'] == 'parked'
    assert not got.snapshot.managed_ips() and not got.snapshot.decoded_endpoints
    assert got.snapshot.values == [value]


def test_candidates_and_bounds():
    value = ' ::403:201,2001:db8::808:808,::403:201 '
    for text in (value, value.ljust(4096), ','.join(['::403:201', '::808:808'] * 32)):
        got = collect(text)
        assert got.snapshot.to_dict()['record_state'] == 'candidate'
        assert got.snapshot.decoded_ips == ['1.2.3.4', '8.8.8.8']
        assert got.snapshot.values == [text]
        assert got.snapshot.decoded_endpoints == []
        assert decode_ens_hidden_ips(text, METHOD, {'key_u32': 0}) == got.snapshot.decoded_ips
    assert decode_ens_endpoints('[::403:201]:443', ['1.2.3.4'], method=METHOD) == []
    assert collect('::100:7f,::100:7f').snapshot.record_state == 'parked'
    assert 'record_state' not in collect('::403:201', ens_decode='ipv6_last4_xor32').snapshot.to_dict()


@pytest.mark.parametrize('value', [
    '', ' ', '\t::403:201', '::403:201\n', '::403:201%lo', '::403:201,', ',::403:201',
    '::403:201,::100:7f', '::403:201,bad', '::403:201,::100:a', '::403:201,::100:e0',
    '::403:201,::', '::200:7f', '[::403:201]:443', '::ffff:1.2.3.4', '::403:201|::808:808',
    '::403:201'.ljust(4097), ','.join(['::403:201'] * 65), '::403:201\u00a0', '::100:c0',
])
def test_invalid_is_not_a_withdrawal_or_partial_result(value):
    got = collect(value)
    assert got.query.status == 'error' and got.snapshot is None
    assert 'invalid_ens_record' in got.query.error
    assert not decode_ens_hidden_ips(value, METHOD, {'key_u32': 0})


@pytest.mark.parametrize('bad', [
    *({'ens_options': {'key_u32': key}} for key in (None, True, 1.0, -1, 2**32, '1234', '0x1',
                                                     '0x0000000g', '0x00000000\n', [])),
    {'ens_options': {}}, {'ens_options': None}, {'ens_options': {'key_u32': 0, 'suffix_is_port': False}},
    {'ens_xor_byte': 0}, {'ens_text_key': ''}, {'ens_text_key': ' key '},
    {'type': 'SNS', 'sns_decode': METHOD}, {'type': 'SNS', 'name': 'example.sol'},
])
def test_both_new_and_saved_invalid_targets_refused_before_lookup(bad):
    target = {**TARGET, **bad}
    with pytest.raises(ValueError):
        prepare_domain_decoders([target])
    for spec in (DomainSpec(**target), normalized_domain_specs([target])[0]):
        with patch('monitor.collect.fetch_ens_text_record') as ens, patch('monitor.collect.fetch_sns_record') as sns:
            result = collect_snapshot(spec, PROVIDER)
        ens.assert_not_called()
        sns.assert_not_called()
        assert result.snapshot is None and result.query.status == 'error'


def test_cli_closed_before_call_and_parked_output(monkeypatch, capsys):
    import ens_ipv6_decoder as cli
    args = ['ens_ipv6_decoder.py', 'example.eth', '--key', 'Description', '--rpc', PROVIDER, '--decode-method', METHOD]
    with patch.object(cli, 'fetch_ens_text_record', return_value='::100:7f') as get:
        monkeypatch.setattr('sys.argv', args)
        assert cli.main() != 0
        get.assert_not_called()
        monkeypatch.setattr('sys.argv', args + ['--ens-options', '{"key_u32":0}'])
        assert cli.main() == 0
        out = capsys.readouterr().out
        assert 'parked' in out and '127.0.0.1' not in out and '1.0.0.127' not in out
        get.return_value = 'bad'
        assert cli.main() != 0
        assert 'invalid_ens_record' in capsys.readouterr().err
