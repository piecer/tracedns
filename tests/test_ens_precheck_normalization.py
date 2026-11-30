"""HTTP precheck must preserve ENS input for the shared normalizer."""
import io
import json
import threading

import pytest

import http_server
from test_ens_cli_explicit_target import rpc_server as local_rpc_server

rpc_server = local_rpc_server


def precheck(data):
    body = json.dumps(data).encode()
    handler_cls = http_server.make_handler({}, threading.Lock(), None, None, {}, {})
    handler = object.__new__(handler_cls)
    handler.headers = {'Content-Length': str(len(body))}
    handler.rfile = io.BytesIO(body)
    captured = {}
    handler._send_json = lambda obj, code=200: captured.update(payload=obj, status=code)
    handler_cls._handle_domain_precheck(handler)
    return captured


@pytest.mark.parametrize('name', ['example.eth..', 'example.eth.', '.example.eth',
                                 'a..eth', '.', '..', 'pаypal.eth'])
def test_http_precheck_does_not_repair_extra_trailing_dots(rpc_server, name):
    pytest.importorskip('web3')
    url, calls, _, _ = rpc_server
    response = precheck({'domain': name, 'type': ' enS ',
                         'ens_text_key': 'Host', 'ens_decode': 'ipv4_literals',
                         'ens_rpc_url': url, 'include_vt': False})
    assert calls == [], response
    assert response['payload']['domain'] == name
    assert response['payload']['can_add'] is False
    result = response['payload']['by_server'][0]
    assert result['status'] == 'error'
    assert 'namehash_failed' in result['error']


def test_precheck_raw_node_keeps_its_explicit_bypass(rpc_server):
    pytest.importorskip('web3')
    url, calls, record, resolver = rpc_server
    response = precheck({'domain': 'pаypal..eth.', 'type': 'ENS',
                         'ens_text_key': 'Host', 'ens_decode': 'ipv4_literals',
                         'ens_rpc_url': url, 'ens_node': '0x' + 'ab' * 32,
                         'ens_resolver': resolver, 'include_vt': False})
    assert response['payload']['domain'] == 'pаypal..eth.'
    assert response['payload']['by_server'][0]['values'] == [record]
    contract_calls = [call for call in calls if call['method'] == 'eth_call']
    assert len(contract_calls) == 1
    assert bytes.fromhex(contract_calls[0]['params'][0]['data'][10:])[:32] == bytes.fromhex('ab' * 32)


@pytest.mark.parametrize('rtype', ['AUTO', 'A', 'TXT', 'SNS'])
def test_non_ens_precheck_keeps_existing_dot_compatibility(monkeypatch, rtype):
    import http_api_handlers

    called = []

    def dns(server, domain, **kwargs):
        called.append(domain)
        return {'status': 'ok', 'values': []}

    def sns(server, domain, **kwargs):
        called.append(domain)
        return '192.0.2.42'

    monkeypatch.setattr(http_api_handlers, 'query_dns', dns)
    monkeypatch.setattr(http_api_handlers, 'fetch_sns_txt_record', sns)
    response = precheck({'domain': 'example.test..', 'type': rtype,
                         'servers': ['fixture'], 'sns_decode': 'ipv4_literals',
                         'include_vt': False})
    assert response['status'] == 200
    assert response['payload']['domain'] == 'example.test'
    assert called and all(name == 'example.test' for name in called)
