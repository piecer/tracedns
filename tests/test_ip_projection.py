"""Current/history IP projection parity and snapshot-cache ownership."""
from copy import deepcopy
import importlib.util
import subprocess
import sys
import threading

import pytest

import http_api_handlers as legacy


def snapshots():
    return ({
        'z.test': {'one': {'type': 'A', 'values': ['192.0.2.1', 'invalid'],
                           'decoded_ips': ['192.0.2.1'], 'a_decode': 'xor32_ipv4', 'ts': 5}},
        'a.test': {'two': {'type': 'TXT', 'values': ['not-an-ip'],
                           'decoded_ips': ['192.0.2.1'], 'txt_decode': 'custom', 'ts': 8}},
    }, {
        'b.test': {'events': [
            {'ts': 10, 'type': 'ENS', 'new': {'decoded_ips': ['192.0.2.1'], 'ens_decode': 'ipv4_literals'},
             'old': {'decoded_ips': ['192.0.2.1'], 'ens_decode': 'none'}},
            {'ts': 11, 'type': 'SNS', 'values': [], 'decoded_ips': ['192.0.2.1'], 'sns_decode': 'custom'},
            {'ts': 12, 'type': 'RPC', 'new': {'decoded_ips': ['192.0.2.2'], 'rpc_profile': 'profile'}},
            {'ts': 13, 'type': 'DHT', 'new': {'decoded_ips': ['192.0.2.3']}},
            {'ts': 0, 'values': ['192.0.2.4']},
            {'ts': 0, 'type': 'A', 'old': {'values': ['192.0.2.4']}},
            {'ts': 20, 'type': 'AAAA', 'values': ['2001:db8::1'], 'decoded_ips': ['192.0.2.99']},
        ]},
        'ignored': [],
    })


def gather(monkeypatch, current, history):
    class Attached:
        pass

    legacy.attach_api_handlers(
        Attached, frontend_html='', shared_config={}, config_lock=threading.RLock(),
        config_path='', history_dir='', current_results=current, history=history,
        purge_removed_domains_state=lambda *_: None,
    )
    monkeypatch.setattr(legacy, 'get_state_version', lambda: 41)
    monkeypatch.setattr(legacy, 'snapshot_current_and_history_events', lambda *_: (41, current, history))
    return Attached()


@pytest.fixture(params=['legacy', 'direct'])
def project(request, monkeypatch):
    if request.param == 'legacy':
        return lambda current, history: gather(monkeypatch, current, history)._gather_ip_rows()
    assert importlib.util.find_spec('http_api.ip_projection') is not None, 'pure projection module required'
    from http_api.ip_projection import project_ip_rows
    return project_ip_rows


def test_mixed_records_golden_and_inputs_unchanged(project):
    current, history = snapshots()
    before = deepcopy((current, history))
    rows = project(current, history)
    assert rows == [
        {'ip': '192.0.2.1', 'domains': ['a.test', 'b.test', 'z.test'],
         'record_types': ['A', 'ENS', 'SNS', 'TXT'],
         'decoders': ['A:xor32_ipv4', 'ENS:ipv4_literals', 'SNS:custom', 'TXT:custom'],
         'change_timestamps': [10], 'count': 6, 'last_ts': 11, 'valid': True},
        {'ip': '192.0.2.4', 'domains': ['b.test'], 'record_types': ['A'], 'decoders': [],
         'change_timestamps': [], 'count': 2, 'last_ts': 0, 'valid': True},
        {'ip': '192.0.2.3', 'domains': ['b.test'], 'record_types': ['DHT'], 'decoders': [],
         'change_timestamps': [13], 'count': 1, 'last_ts': 13, 'valid': True},
        {'ip': '192.0.2.2', 'domains': ['b.test'], 'record_types': ['RPC'], 'decoders': ['RPC:profile'],
         'change_timestamps': [12], 'count': 1, 'last_ts': 12, 'valid': True},
        {'ip': 'invalid', 'domains': ['z.test'], 'record_types': ['A'], 'decoders': ['A:xor32_ipv4'],
         'change_timestamps': [], 'count': 1, 'last_ts': 5, 'valid': False},
    ]
    assert (current, history) == before


def test_a_values_carry_decoder_but_never_promote_raw_evidence(project):
    current = {'x': {'s': {'type': 'A', 'values': ['192.0.2.1'], 'a_decode': 'current', 'ts': 5,
                           'raw_a_values': ['192.0.2.9'], 'raw_a_ts': 10}}}
    history = {'x': {'events': [
        {'ts': 4, 'type': 'A', 'old': {'values': ['192.0.2.2'], 'a_decode': 'old'},
         'new': {'values': ['192.0.2.1'], 'a_decode': 'new', 'raw_a_values': ['192.0.2.9'], 'raw_a_ts': 4}},
        {'ts': 3, 'type': 'A', 'values': ['192.0.2.2'], 'a_decode': 'flat'},
    ]}}
    first, second = project(current, history)
    assert first['decoders'] == ['A:current', 'A:new'] and first['last_ts'] == 5
    assert second['decoders'] == ['A:flat', 'A:old'] and second['last_ts'] == 4
    assert first['count'] == second['count'] == 2
    assert first['change_timestamps'] == second['change_timestamps'] == [4]


def test_timestamp_cap_counts_and_stable_ties(project):
    history = {'x': {'events': [
        {'ts': ts, 'old': {'values': ['192.0.2.2', '192.0.2.1']},
         'new': {'values': ['192.0.2.2', '192.0.2.1']}}
        for ts in range(1, 21)
    ]}}
    rows = project({}, history)
    assert [row['ip'] for row in rows] == ['192.0.2.2', '192.0.2.1']
    assert all(row['count'] == 40 and row['last_ts'] == 20 for row in rows)
    assert all(row['change_timestamps'] == list(range(20, 4, -1)) for row in rows)


def test_cache_uses_captured_snapshot_version_not_initial_version(monkeypatch):
    handler = gather(monkeypatch, {}, {})
    calls = []

    def snapshot(*_args):
        calls.append(True)
        return 42, {'x': {'s': {'type': 'A', 'values': ['192.0.2.1']}}}, {}

    monkeypatch.setattr(legacy, 'snapshot_current_and_history_events', snapshot)
    first = handler._gather_ip_rows()
    monkeypatch.setattr(legacy, 'get_state_version', lambda: 42)
    assert handler._gather_ip_rows() is first
    assert calls == [True]
    monkeypatch.setattr(legacy, 'get_state_version', lambda: 43)
    assert handler._gather_ip_rows() == first
    assert calls == [True, True]


def test_projection_import_is_independent_of_server_state_and_io():
    assert importlib.util.find_spec('http_api.ip_projection') is not None, 'pure projection module required'
    code = '''
import sys
from http_api.ip_projection import project_ip_rows
assert project_ip_rows({}, {}) == []
assert not {'http_api_handlers', 'http_server', 'monitor', 'vt_lookup', 'threading'} & sys.modules.keys()
'''
    result = subprocess.run([sys.executable, '-B', '-c', code], capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr
