"""ENSIP-15 resolution must not change stored target identity."""
import pytest
import sys
from unittest.mock import patch

import ens_query as eq
from test_ens_cli_explicit_target import rpc_server as local_rpc_server

rpc_server = local_rpc_server


def test_namehash_canonical_unicode_equivalence():
    pytest.importorskip('web3')
    assert eq.namehash('e\u0301.eth') == eq.namehash('é.eth')


@pytest.mark.parametrize('name', ['a..eth', 'pаypal.eth', '.a.eth', 'a.eth.', 'a.eth..', '.', '..'])
def test_fetch_rejects_invalid_names_before_provider(name):
    web3 = pytest.importorskip('web3')
    with patch.object(web3.Web3, 'HTTPProvider', side_effect=AssertionError('provider reached')) as provider:
        with pytest.raises(eq.EnsQueryError) as error:
            eq.fetch_ens_text_record('http://127.0.0.1:1', name, 'Host')
    assert error.value.code == 'namehash_failed'
    assert error.value.ens_name == name
    provider.assert_not_called()


@pytest.mark.parametrize('name', [' \te\u0301.eth\n', ' \t\n'])
def test_namehash_trims_only_surrounding_whitespace(name):
    pytest.importorskip('web3')
    assert eq.namehash(name) == eq.namehash(name.strip())


def normalized_node(name):
    """Independent namehash oracle: input is a literal already-normalized name."""
    from eth_hash.auto import keccak
    node = bytes(32)
    for label in reversed(name.split('.')):
        node = keccak(node + keccak(label.encode('utf-8')))
    return node


@pytest.mark.parametrize(('name', 'expected'), [
    ('', '00' * 32),
    ('eTh', '93cdeb708b7545dc668eb9280176169d1c33cfd8ed6f04690a0bcc88a93fc4ae'),
    ('ens.eth', '4e34d3a81dc3a20f71bbdf2160492ddaa17ee7e5523757d47153379c13cb46df'),
])
def test_namehash_official_ascii_and_root_controls(name, expected):
    pytest.importorskip('web3')
    assert eq.namehash(name).hex() == expected


@pytest.mark.parametrize(('name', 'normalized'), [
    ('e\u0301.eth', 'é.eth'),
    ('RaFFY🚴‍♂️.eTh', 'raffy🚴‍♂.eth'),
    ('faß.eth', 'faß.eth'),  # casefold would incorrectly turn ß into ss
    ('\U0001faea.eth', '\U0001faea.eth'),  # Unicode 17 emoji, absent in Web3 7.16 tables
])
def test_normalized_node_is_used_by_registry_and_resolver(rpc_server, name, normalized):
    pytest.importorskip('web3')
    url, calls, record, _ = rpc_server
    assert eq.namehash(name) == normalized_node(normalized)
    assert eq.fetch_ens_text_record(url, ' \t' + name + '\n', 'Host') == record
    contract_calls = [r for r in calls if r['method'] == 'eth_call']
    assert len(contract_calls) == 2
    for call in contract_calls:
        wire = bytes.fromhex(call['params'][0]['data'][10:])
        assert wire[:32] == normalized_node(normalized)


@pytest.mark.parametrize('name', ['a..eth', 'pаypal.eth', 'a.eth.', 'a.eth..', '.', 'a b.eth'])
def test_invalid_names_emit_no_rpc_requests(rpc_server, name):
    pytest.importorskip('web3')
    url, calls, _, _ = rpc_server
    with pytest.raises(eq.EnsQueryError) as error:
        eq.fetch_ens_text_record(url, name, 'Host')
    assert error.value.code == 'namehash_failed'
    assert calls == []


def test_missing_normalizer_is_optional_until_a_name_is_hashed(monkeypatch):
    web3 = pytest.importorskip('web3')
    monkeypatch.setitem(sys.modules, 'ens_normalize', None)
    with patch.object(web3.Web3, 'HTTPProvider') as provider:
        with pytest.raises(eq.EnsQueryError) as error:
            eq.fetch_ens_text_record('http://127.0.0.1:1', 'example.eth')
    assert error.value.code == 'dependency_missing'
    provider.assert_not_called()


def test_raw_node_bypasses_normalization_even_for_invalid_display_name(rpc_server, monkeypatch):
    pytest.importorskip('web3')
    monkeypatch.setitem(sys.modules, 'ens_normalize', None)
    url, calls, record, resolver = rpc_server
    node = bytes.fromhex('ab' * 32)
    assert eq.fetch_ens_text_record(url, 'pаypal..eth.', 'Host',
                                    ens_node='0x' + node.hex(), resolver_address=resolver) == record
    contract_calls = [r for r in calls if r['method'] == 'eth_call']
    assert len(contract_calls) == 1
    data = contract_calls[0]['params'][0]['data']
    assert data.startswith('0x59d1d43c')
    assert bytes.fromhex(data[10:])[:32] == node


@pytest.mark.parametrize('node', [None, '0x' + 'ab' * 32])
def test_missing_web3_retains_structured_dependency_error(monkeypatch, node):
    monkeypatch.setattr(eq, 'Web3', None)
    with pytest.raises(eq.EnsQueryError) as error:
        eq.fetch_ens_text_record('http://127.0.0.1:1', 'example.eth', ens_node=node)
    assert error.value.code == 'dependency_missing'


def test_raw_node_validation_precedes_missing_dependencies(monkeypatch):
    monkeypatch.setattr(eq, 'Web3', None)
    with pytest.raises(eq.EnsQueryError) as error:
        eq.fetch_ens_text_record('http://127.0.0.1:1', '', ens_node='0x1234')
    assert error.value.code == 'nodehash_invalid'


def test_monitor_resolution_does_not_migrate_target_or_history_identity(rpc_server, tmp_path):
    pytest.importorskip('web3')
    from config_manager import domain_storage_name
    from history_manager import load_history_files
    from models import DomainSpec
    from monitor.engine import run_domain_cycle

    name = 'RaFFY🚴‍♂️.eTh'
    target = DomainSpec(name=name, type='ENS', ens_text_key='Host', ens_decode='ipv4_literals')
    original = vars(target).copy()
    key = domain_storage_name(vars(target))
    assert key != domain_storage_name(dict(original, name='raffy🚴‍♂.eth'))
    url, _, record, _ = rpc_server
    current, history = {}, {}
    run_domain_cycle(domain=target, servers=[url], current_results=current, history=history,
                     history_dir=str(tmp_path), query_fail_counts={}, max_workers=1)
    assert vars(target) == original
    assert set(current) == {key}
    assert current[key][url]['values'] == [record]
    assert set(history) == {key}
    assert set(load_history_files(str(tmp_path))) == {key}


def test_http_precheck_hashes_without_changing_display_identity(rpc_server):
    pytest.importorskip('web3')
    import io
    import json
    import threading
    import http_server

    name = 'RaFFY🚴‍♂️.eTh'
    url, calls, record, _ = rpc_server
    request = {'domain': name, 'type': 'ENS', 'ens_text_key': 'Host', 'ens_decode': 'ipv4_literals',
               'ens_rpc_url': url, 'include_vt': False}
    body = json.dumps(request).encode()
    handler_cls = http_server.make_handler({}, threading.Lock(), None, None, {}, {})
    handler = object.__new__(handler_cls)
    handler.headers = {'Content-Length': str(len(body))}
    handler.rfile = io.BytesIO(body)
    captured = {}
    handler._send_json = lambda obj, code=200: captured.update(payload=obj, status=code)
    handler_cls._handle_domain_precheck(handler)
    assert captured['status'] == 200
    assert captured['payload']['domain'] == name
    assert captured['payload']['by_server'][0]['values'] == [record]
    contract_calls = [r for r in calls if r['method'] == 'eth_call']
    assert len(contract_calls) == 2
    assert bytes.fromhex(contract_calls[0]['params'][0]['data'][10:])[:32] == normalized_node('raffy🚴‍♂.eth')


@pytest.mark.parametrize('name', ['RaFFY🚴‍♂️.eTh', 'a..eth', 'pаypal.eth', 'a.eth..'])
def test_cli_reaches_the_same_normalization_boundary(rpc_server, name):
    pytest.importorskip('web3')
    from test_ens_cli_explicit_target import invoke

    url, calls, record, _ = rpc_server
    result = invoke(name, '--rpc', url, '--key', 'Host', '--raw-only')
    if name == 'RaFFY🚴‍♂️.eTh':
        assert result.returncode == 0, result.stderr
        assert name in result.stdout
        assert record in result.stdout
        contract_calls = [r for r in calls if r['method'] == 'eth_call']
        assert len(contract_calls) == 2
        assert bytes.fromhex(contract_calls[0]['params'][0]['data'][10:])[:32] == normalized_node('raffy🚴‍♂.eth')
    else:
        assert result.returncode == 1
        assert 'namehash_failed' in result.stderr
        assert calls == []
