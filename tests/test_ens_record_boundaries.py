"""Admission, provider isolation and persisted evidence checks."""
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

import pytest

from config_manager import domain_storage_name
from dns_monitor import restore_current_results
from history_manager import _decode_history
from http_api.basic_handlers import _build_results_payload
from monitor.engine import _history_snapshot
from monitor.repository import MonitorStateRepository, normalized_domain_specs
from monitor.collect import collect_snapshot
from test_ens_record_evidence import TARGET, PROVIDER, collect
from test_http_auth_integration import app as app


@pytest.mark.parametrize('package', ['tracedns/__init__.py', '__init__.py'])
def test_fresh_history_worker_loads_ens_in_both_package_layouts(package):
    # A spawned worker has no cached imports. Select the checkout package
    # explicitly so this also exercises CI's path order in a renamed worktree.
    code = '''
import importlib.util
import sys

spec = importlib.util.spec_from_file_location('tracedns', sys.argv[1])
pkg = sys.modules['tracedns'] = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pkg)
from monitor.raw_history_retry import RawHistoryRetry
import config_manager, decoder_validation, ens_decoder, ens_ipv6_decoder
from http_api import basic_handlers, domain_precheck, openapi
from monitor import collect, engine, ens_watch

prefix = 'tracedns.' if sys.argv[1] == '__init__.py' else ''
record = importlib.import_module(prefix + 'tracedns.ens_record_evidence')
assert record.METHOD in ens_decoder.ENS_DECODE_METHODS
for consumer in (ens_ipv6_decoder, domain_precheck, collect, ens_watch):
    assert consumer.evidence is record
for consumer in (config_manager, decoder_validation, basic_handlers, openapi, engine):
    assert consumer.RECORD_METHOD == record.METHOD
'''
    result = subprocess.run(
        [sys.executable, '-B', '-c', code, package], cwd=Path(__file__).resolve().parents[1],
        capture_output=True, text=True, timeout=15,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize('prefix,mode', [('', 'inline'), ('/api/v1', 'prepare')])
def test_config_error_or_parked_record_never_causes_enrichment(app, prefix, mode):
    _, client, config = app
    assert client.login()[0] == 200
    config['ens_rpc_url'] = PROVIDER
    request = dict(TARGET, domain=TARGET['name'], include_vt=True, analyze_decoders=True, vt_mode=mode)
    url = prefix + '/domain-precheck'
    with patch('http_api_handlers.fetch_ens_text_record') as provider, patch('http_api_handlers.get_ip_report') as vt:
        for bad in ({'ens_rpc_url': ''}, {'ens_text_key': None}, {'ens_options': None}, {'ens_xor_byte': 0}):
            assert client.call('POST', url, {**request, **bad})[0] == 400
        provider.assert_not_called()
        for raw, state in ((' ::100:7f ', 'parked'), ('::100:7f,::808:808', 'invalid')):
            provider.return_value = raw
            code, body = client.call('POST', url, request)
            assert code == 200
            row, = body['by_server']
            assert row['record_state'] == body['record_state'] == state
            assert row['values'] == ([raw] if state == 'parked' else [])
            assert body['can_add'] is (state == 'parked')
            assert body['ip_rows'] == body['decoder_candidates'] == body['managed_ips'] == []
            assert PROVIDER not in str(body)
            if mode == 'prepare':
                assert not body['vt_plan']['ips']
        provider.side_effect = TimeoutError(PROVIDER)
        code, body = client.call('POST', url, request)
        assert code == 200 and not body['can_add'] and PROVIDER not in str(body)
        assert body['by_server'][0]['error'] == 'query_timeout'
        vt.assert_not_called()


@pytest.mark.parametrize('override', ['ens_xor_byte', 'ens_node', 'ens_resolver'])
def test_explicit_null_is_not_omission(app, tmp_path, override):
    _, client, config = app
    assert client.login()[0] == 200
    config['ens_rpc_url'] = PROVIDER
    config['_config_service'].config_path = str(tmp_path / 'config.json')
    invalid = {**TARGET, override: None}
    with patch('http_api_handlers.fetch_ens_text_record', return_value='::808:808') as fetch:
        assert client.call('POST', '/domain-precheck', dict(invalid, domain=TARGET['name']))[0] == 400
        fetch.assert_not_called()
    _, view = client.call('GET', '/config')
    assert client.call('POST', '/config', dict(domains=[invalid], revision=view['revision']))[0] == 400
    with patch('monitor.collect.fetch_ens_text_record') as fetch:
        spec, = normalized_domain_specs([invalid])
        assert collect_snapshot(spec, PROVIDER).snapshot is None
        fetch.assert_not_called()
    spec, = normalized_domain_specs([TARGET])
    assert normalized_domain_specs([spec]) == [spec] and spec.ens_options == TARGET['ens_options']


def test_redacted_config_cannot_reactivate_invalid_record(app, tmp_path):
    from jsonschema import Draft202012Validator
    from http_api.openapi import CONFIG_READ, DOMAIN
    _, client, config = app
    assert client.login()[0] == 200
    config['_config_service'].config_path = str(tmp_path / 'config.json')
    invalid = dict(TARGET, ens_options={'key_u32': 0, '_unknown': 'private-field'})
    config['domains'] = [invalid]
    _, view = client.call('GET', '/api/v1/config')
    assert 'private-field' not in str(view) and '_unknown' not in str(view)
    assert Draft202012Validator(CONFIG_READ['properties']['domains']).is_valid(view['domains'])
    assert not Draft202012Validator(DOMAIN).is_valid(view['domains'][0])
    update = dict(domains=[*view['domains'], 'other.test'], revision=view['revision'])
    assert client.call('POST', '/api/v1/config', update)[0] == 400
    assert config['domains'] == [invalid]
    with patch('monitor.collect.fetch_ens_text_record', return_value='::808:808') as fetch:
        assert collect_snapshot(normalized_domain_specs(config['domains'])[0], PROVIDER).snapshot is None
        fetch.assert_not_called()
        update['domains'][0] = TARGET
        assert client.call('POST', '/api/v1/config', update)[0] == 200
        assert collect_snapshot(normalized_domain_specs(config['domains'])[0], PROVIDER).snapshot is not None
        fetch.assert_called_once()


def test_no_authority_from_prior_method_provider_or_key(tmp_path):
    name = domain_storage_name(TARGET)
    stored = collect('::808:808').snapshot.to_dict()
    other = 'https://other.invalid'
    saved: dict = {name: {'current': {PROVIDER: stored}, 'events': [], 'meta': {}}}
    current = restore_current_results(saved)
    repo = MonitorStateRepository(current, saved, tmp_path, [TARGET])
    for target, url in ((TARGET, other), (dict(TARGET, ens_options={'key_u32': 1}), PROVIDER),
                        (dict(TARGET, ens_decode='ipv6_last4_xor32'), PROVIDER),
                        (dict(TARGET, ens_options={'key_u32': False}), PROVIDER)):
        repo.configure({'domains': [TARGET], 'ens_rpc_url': PROVIDER})
        assert current[name] == {PROVIDER: stored}
        repo.configure({'domains': [target], 'ens_rpc_url': url})
        assert current[name] == {} and saved[name]['current'][PROVIDER] == stored
    current[name][PROVIDER] = collect('::100:7f', ens_decode='ipv6_last4_xor32').snapshot.to_dict()
    repo.configure({'domains': [TARGET], 'ens_rpc_url': PROVIDER})
    assert current[name] == {PROVIDER: stored}


def test_openapi_record_profile_uses_a_closed_options_object():
    from jsonschema import Draft202012Validator
    from http_api.openapi import DOMAIN, PRECHECK, AGGREGATE
    validator = Draft202012Validator(DOMAIN)
    assert validator.is_valid(TARGET)
    for key in (0, 4294967295, '0x1234aBcD'):
        assert validator.is_valid(dict(TARGET, ens_options={'key_u32': key}))
    for options in ({}, None, {'key_u32': True}, {'key_u32': '0x12345678\n'}, {'key_u32': 1, 'suffix_is_port': True}):
        assert not validator.is_valid(dict(TARGET, ens_options=options))
    assert 'invalid' in PRECHECK['properties']['record_state']['enum']
    assert 'invalid' not in AGGREGATE['properties']['record_state']['enum']


def test_restore_and_aggregate_validate_each_record():
    name = domain_storage_name(TARGET)
    parked = collect('::100:7f').snapshot.to_dict()
    candidate = collect('::808:808').snapshot.to_dict()
    previous, latest = map(_history_snapshot, [parked, candidate])
    assert previous['record_state'] == 'parked' and latest['record_state'] == 'candidate'
    data = {'current': {PROVIDER: candidate}, 'events': [{'type': 'ENS', 'old': previous, 'new': latest}]}
    _decode_history(data, name)
    result = _build_results_payload({name: data['current']}, {}, True)
    assert result['results'][name][PROVIDER]['record_state'] == result['results_agg'][name]['record_state'] == 'candidate'
    mixed = _build_results_payload({name: {PROVIDER: candidate, 'another': parked}}, {}, False)
    assert 'record_state' not in mixed['results_agg'][name]
    for bad in ({'decoded_ips': ['1.0.0.127']}, {'record_state': 'invalid'}, {'ens_options': {'key_u32': True}},
                {'ens_text_key': 'description'}, {'values': ['::100:7f']}, {'decoded_endpoints': ['8.8.8.8:1']}):
        invalid = {**candidate, **bad}
        with pytest.raises(ValueError):
            _decode_history(dict(data, current={PROVIDER: invalid}), name)
        assert not restore_current_results({name: {'current': {PROVIDER: invalid}}}).get(name)
        with pytest.raises(ValueError):
            _decode_history(dict(data, events=[{'type': 'ENS', 'old': previous, 'new': invalid}]), name)
