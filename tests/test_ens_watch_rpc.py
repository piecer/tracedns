"""Inspect actual Web3 requests below its ABI layer; never leave the fixture."""
import json
from unittest.mock import patch

import pytest
import requests
from requests.adapters import HTTPAdapter

from models import DomainSpec
from monitor.collect import collect_snapshot
from test_ens_distribution_watch import DISTRIBUTION, CONTROL, SERVER, KEY
from test_http_auth_integration import app as http_app

app = http_app
UNIVERSAL = '0xeeeeeeee14d718c2b47d9923deab1335e144eeee'
NODES = {
    'infectedchink.eth': 'ce33ebd377009604bead6091bddde31a22c47cfbd38304b3b4f832a736c1267b',
    'chinkon.eth': '084873fb82ddc35183c987b53a64112d4c8ff6273309607cb4d4ba46c2de998c',
}


@pytest.fixture
def transport(monkeypatch):
    web3 = pytest.importorskip('web3')
    codec = web3.Web3().codec
    fixture = {'raw': '0x5eadce29', 'chain': '0x1', 'mode': 'direct', 'calls': [], 'urls': []}
    fixture.update(heights=[], blocks=[])
    resolver = '0x' + '12' * 20

    def send(adapter, request, **kwargs):
        fixture['urls'].append(request.url)
        data = json.loads(request.body)
        method = data['method']
        if method == 'web3_clientVersion':
            result = 'local'
        elif method == 'eth_chainId':
            result = fixture['chain']
        elif method == 'eth_blockNumber':
            result = hex(0x1234 + len(fixture['heights']))
            fixture['heights'].append(result)
        elif method == 'eth_call':
            fixture['blocks'].append(data['params'][1])
            tx = data['params'][0]
            fixture['calls'].append(tx)
            value = codec.encode(['string'], [fixture['raw']])
            if tx['data'].startswith('0x0178b8bf'):
                answer = '0x' + '00' * 20 if fixture['mode'] == 'missing' else resolver
                value = codec.encode(['address'], [answer])
            elif tx['to'].lower() == UNIVERSAL:
                value = codec.encode(['bytes', 'address'], [value, resolver])
            elif fixture['mode'] == 'empty':
                value = codec.encode(['string'], [''])
            result = '0x' + value.hex()
        else:
            raise AssertionError(method)
        response = requests.Response()
        response.status_code = 200
        response._content = json.dumps({'jsonrpc': '2.0', 'id': data['id'], 'result': result}).encode()
        return response

    monkeypatch.setattr(HTTPAdapter, 'send', send)
    with patch.object(web3.eth.Eth, '_durin_call', side_effect=AssertionError('offchain')) as offchain:
        yield fixture, codec
        offchain.assert_not_called()
        assert set(fixture['urls']) == {SERVER + '/'}


@pytest.mark.parametrize('mode', ['direct', 'missing', 'empty'])
@pytest.mark.parametrize('target', [DISTRIBUTION, CONTROL])
def test_watch_onchain_only_and_exact_wire_identity(transport, mode, target):
    fixture, codec = transport
    fixture['mode'] = mode
    if target == CONTROL:
        fixture['raw'] = '0xf83d6b6c'
    result = collect_snapshot(DomainSpec(**target), SERVER)
    assert result.snapshot is not None, result.query.error
    assert result.snapshot.managed_ips() == ({'185.221.64.112'} if target == DISTRIBUTION else {'31.77.229.53'})
    calls = fixture['calls']
    name = target['name']
    node = bytes.fromhex(NODES[name])
    assert calls[0]['data'] == '0x0178b8bf' + node.hex()
    text = bytes.fromhex('59d1d43c') + codec.encode(['bytes32', 'string'], [node, KEY])
    if mode != 'missing':
        assert calls[1]['data'] == '0x' + text.hex()
    if mode != 'direct':
        wire = b''.join(bytes([len(label)]) + label.encode() for label in name.split('.')) + b'\0'
        assert calls[-1]['to'].lower() == UNIVERSAL
        assert calls[-1]['data'] == '0x9061b923' + codec.encode(['bytes', 'bytes'], [wire, text]).hex()
    assert len(calls) == (3 if mode == 'empty' else 2)
    assert fixture['heights'] == ['0x1234']
    assert fixture['blocks'] == ['0x1234'] * len(calls)


def test_wrong_chain_rejected_before_contracts_and_no_trim(transport, app):
    fixture, _ = transport
    _, client, config = app
    assert client.login()[0] == 200
    config['ens_rpc_url'] = SERVER
    request = dict(DISTRIBUTION, domain=DISTRIBUTION['name'], include_vt=False, vt_mode='prepare')
    for chain, raw in [('0x89', '0x5eadce29'), ('0x1', ' 0x5eadce29')]:
        fixture.update(chain=chain, raw=raw)
        assert collect_snapshot(DomainSpec(**DISTRIBUTION), SERVER).snapshot is None
        code, result = client.call('POST', '/domain-precheck', request)
        assert code == 200 and not result['managed_ips'] and not result['can_add']
        if chain != '0x1':
            assert fixture['calls'] == []
            assert fixture['heights'] == []
    assert len(fixture['calls']) == 4
