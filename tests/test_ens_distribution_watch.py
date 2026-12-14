"""Passive replay of the 2026-12-11 KST report; no calls to decoded hosts."""
from typing import Any
from unittest.mock import patch

import pytest

from decoder_validation import prepare_domain_decoders
from ens_decoder import decode_ens_endpoints
from models import DomainSpec
from monitor.collect import collect_snapshot
from test_http_auth_integration import app as http_app

app = http_app
METHOD = 'be4f66c1_ipv4'
KEY = 'your_public_ip'
DISTRIBUTION: dict[str, Any] = {'name': 'infectedchink.eth', 'type': 'ENS', 'ens_text_key': KEY, 'ens_decode': METHOD}
CONTROL = dict(DISTRIBUTION, name='chinkon.eth')
SERVER = 'https://rpc.invalid'


@pytest.mark.parametrize('target,record,address,role,ports', [
    (DISTRIBUTION, '0x5eadce29', '185.221.64.112', 'distribution', [80]),
    (CONTROL, '0xF83D6B6C', '31.77.229.53', 'c2', [38242, 40053, 41409, 43659, 45909]),
    (DISTRIBUTION, '0x5eadce28', '185.221.64.113', 'distribution', [80]),  # synthetic rotation
])
def test_role_bound_to_source_not_address(target, record, address, role, ports):
    with patch('monitor.collect.fetch_ens_text_record', return_value=record), \
            patch('monitor.collect.query_dns', side_effect=AssertionError('no DNS')):
        result = collect_snapshot(DomainSpec(**target), SERVER)
    assert result.query.status == 'ok'
    snap = result.snapshot
    assert snap is not None
    assert snap.managed_ips() == {address}
    assert snap.values == [record]
    assert snap.decoded_endpoints == []  # no ports in the observed text
    assert snap.to_dict()['ens_watch'] == {'role': role, 'candidate_tcp_ports': ports}


def test_closed_watch_profile():
    assert prepare_domain_decoders([DISTRIBUTION, CONTROL]) == [DISTRIBUTION, CONTROL]
    cases: list[dict[str, Any]] = [
        dict(CONTROL, name='other.eth'), dict(CONTROL, ens_text_key=KEY.upper()),
        dict(CONTROL, ens_node='0x' + '11' * 32), dict(CONTROL, ens_resolver='0x' + '22' * 20),
        dict(CONTROL, ens_xor_byte=0), dict(CONTROL, ens_options={'suffix_is_port': False}),
        dict(CONTROL, ens_options={'role': 'distribution'}), {'type': 'SNS', 'name': 'x.sol', 'sns_decode': METHOD},
    ]
    for invalid in cases:
        with pytest.raises(ValueError):
            prepare_domain_decoders([invalid])
        with patch('monitor.collect.fetch_ens_text_record') as ens, patch('monitor.collect.fetch_sns_record') as sns:
            result = collect_snapshot(DomainSpec(**invalid), SERVER)
            assert result.query.status == 'error' and result.snapshot is None
            ens.assert_not_called()
            sns.assert_not_called()


@pytest.mark.parametrize('raw', [
    '5eadce29', '0x5eadce29 ', '0x5eadce2', '0x5eadce2900', '0xzzzzzzzz', '0x5eadce29]:80',
    '0x5eadce29\n1.1.1.1', '0x' + format(0x5eadce29 ^ 0xb9dd4070 ^ 0x7f000001, '08x'),
])
def test_unusable_record_is_not_an_observation_or_a_removal(raw):
    with patch('monitor.collect.fetch_ens_text_record', return_value=raw):
        result = collect_snapshot(DomainSpec(**DISTRIBUTION), SERVER)
    assert result.query.status == 'error'
    assert result.snapshot is None
    assert decode_ens_endpoints(raw, ['185.221.64.112'], method=METHOD) == []


@pytest.mark.parametrize('prefix', ['', '/api/v1'])
def test_watch_precheck_and_config_roundtrip(app, tmp_path, prefix):
    _, client, config = app
    assert client.login()[0] == 200
    path = tmp_path / 'config.json'
    config['_config_service'].config_path = str(path)
    code, catalog = client.call('GET', prefix + '/decoders')
    assert code == 200 and METHOD in catalog['ens_decoders']
    config['ens_rpc_url'] = SERVER
    req = {**DISTRIBUTION, 'domain': DISTRIBUTION['name'], 'include_vt': False}
    with patch('http_api_handlers.fetch_ens_text_record', return_value='0x5eadce29') as fetch:
        for bad in (dict(req, domain='different.eth'), dict(req, ens_text_key=KEY.upper()),
                    dict(req, ens_rpc_url='https://other.invalid'),
                    dict(req, ens_options={'role': 'c2'}), dict(req, ens_node='0x' + '00' * 32)):
            assert client.call('POST', prefix + '/domain-precheck', bad)[0] == 400
        fetch.assert_not_called()
        code, result = client.call('POST', prefix + '/domain-precheck', req)
        assert code == 200, result.get('error')
        assert fetch.call_count == 1
        assert result['managed_ips'] == ['185.221.64.112'] and result['decoded_endpoints'] == []
        assert result['ens_watch'] == {'role': 'distribution', 'candidate_tcp_ports': [80]}
        assert result['domain_object'] == DISTRIBUTION
        fetch.return_value = '0xBAD'
        code, bad = client.call('POST', prefix + '/domain-precheck', req)
        assert code == 200 and not bad['can_add'] and not bad['managed_ips']
        assert bad['by_server'][0]['status'] == 'error' and bad['by_server'][0]['error']
    payload = {'revision': catalog['revision'], 'domains': [result['domain_object'], CONTROL]}
    assert client.call('POST', prefix + '/config', payload)[0] == 200
    code, after = client.call('GET', prefix + '/config')
    assert code == 200 and after['domains'] == payload['domains']
    before = path.read_bytes()
    invalid = dict(DISTRIBUTION, ens_resolver='0x' + '11' * 20)
    assert client.call('POST', prefix + '/config', {'revision': after['revision'], 'domains': [invalid]})[0] == 400
    assert path.read_bytes() == before


@pytest.mark.parametrize('mode,prefix', [('inline', ''), ('prepare', '/api/v1')])
def test_watch_precheck_keeps_provider_details_private(app, mode, prefix):
    from ens_query import EnsQueryError

    _, client, config = app
    assert client.login()[0] == 200
    endpoint = SERVER + '/fixture-path?fixture-query'
    config['ens_rpc_url'] = endpoint
    req = dict(DISTRIBUTION, domain=DISTRIBUTION['name'], vt_mode=mode, include_vt=False)
    with patch('http_api_handlers.fetch_ens_text_record') as fetch:
        assert client.call('POST', prefix + '/domain-precheck', dict(req, ens_rpc_url=SERVER))[0] == 400
        fetch.assert_not_called()
    for outcome, reason in [
        (EnsQueryError('rpc_not_connected', 'fixture-detail', rpc_url=endpoint), 'rpc_not_connected'),
        (TimeoutError('fixture-detail'), 'query_timeout'),
        ('0x5eadce29', ''),
    ]:
        with patch('http_api_handlers.fetch_ens_text_record', side_effect=[outcome]) as fetch:
            code, result = client.call('POST', prefix + '/domain-precheck', req)
        assert code == 200 and fetch.call_args.args[0] == endpoint
        row, = result['by_server']
        assert result['can_add'] is (not reason) and row['error'] == reason
        assert result['servers'] == [row['server']] == ['ens:1']
        assert not any(marker in str(result) for marker in ('fixture-detail', 'fixture-path', 'fixture-query'))


def test_watch_cli_does_not_print_provider_exceptions(monkeypatch, capsys):
    import ens_ipv6_decoder as cli
    from ens_query import EnsQueryError

    endpoint = SERVER + '/fixture-path?fixture-query'
    monkeypatch.setattr('sys.argv', ['ens_ipv6_decoder.py', CONTROL['name'], '--key', KEY,
                                    '--decode-method', METHOD, '--rpc', endpoint])
    for error, reason in [(EnsQueryError('rpc_not_connected', 'fixture-detail', rpc_url=endpoint),
                           'rpc_not_connected'), (TimeoutError('fixture-detail'), 'query_timeout')]:
        with patch.object(cli, 'fetch_ens_text_record', side_effect=error):
            assert cli.main() == 1
        output = capsys.readouterr()
        assert reason in output.err
        assert not any(marker in output.out + output.err for marker in ('fixture-detail', 'fixture-path', 'fixture-query'))


def test_owned_monitor_rotation_failure_restart_and_alerts(tmp_path, monkeypatch):
    from config_manager import domain_storage_name
    from dns_monitor import restore_current_results
    from history_manager import load_history_files
    from http_api.basic_handlers import _build_results_payload
    from monitor.engine import reconcile_scan
    from monitor.lookup_runtime import LookupRuntime
    from test_ip_history import read_rows
    from test_lookup_liveness import owned_scan
    from test_stage3_core_runtime import app_factory, rows

    records = {'infectedchink.eth': '0x5eadce29', 'chinkon.eth': '0xf83d6b6c'}
    distribution, control = map(domain_storage_name, [DISTRIBUTION, CONTROL])
    local = app_factory(tmp_path, config={
        'domains': [DISTRIBUTION, CONTROL], 'servers': [], 'ens_rpc_url': SERVER, 'max_workers': 2,
        'alerts': {'teams_webhook': 'https://teams.invalid/hook'},
    })
    local.lookup = LookupRuntime(local.repo)

    def replay(server, name, key, **kwargs):
        assert server == SERVER and key == KEY
        return records[name]

    def scan():
        snapshot = local.cfg.snapshot()
        result = owned_scan(local)
        assert reconcile_scan(local.cfg, snapshot, {}, result, None)[0]
        return result

    monkeypatch.setattr('monitor.collect.fetch_ens_text_record', replay)
    try:
        initial = scan()
        assert initial.complete and set(initial) == {'185.221.64.112', '31.77.229.53'}
        before = len(rows(local, 'batch'))
        assert before and scan().complete
        assert len(rows(local, 'batch')) == before
        records['infectedchink.eth'] = '0x5eadce28'
        rotated = scan()
        assert rotated.complete and set(rotated) == {'185.221.64.113', '31.77.229.53'}
        assert len(rows(local, 'batch')) == before + 1
        records['infectedchink.eth'] = '0xinvalid'
        for _ in range(3):
            failed = scan()
            assert not failed.complete and set(failed) == set(rotated)
            assert set(failed.positive) == {'31.77.229.53'}
        assert len(rows(local, 'batch')) == before + 1
        assert {(target, ip): count for target, ip, _, _, count in read_rows(tmp_path)} == {
            (distribution, '185.221.64.112'): 2, (distribution, '185.221.64.113'): 1, (control, '31.77.229.53'): 6}
    finally:
        local.lookup.stop()
        local.delivery.stop()
    saved = load_history_files(tmp_path)
    from http_api.read_source import build_read_views
    prepared = build_read_views((local.current, saved, [DISTRIBUTION, CONTROL]))['results']
    attempt = prepared['domain_meta'][distribution]['ens_watch_attempt']
    assert attempt['status'] == 'error' and attempt['reason'] == 'invalid_watch_record'
    assert prepared['domain_meta'][control]['ens_watch_attempt']['status'] == 'ok'
    assert prepared['results_agg'][distribution]['decoded_ips'] == ['185.221.64.113']
    event, = saved[distribution]['events']
    assert not saved[control]['events']
    assert event['old']['decoded_ips'] == ['185.221.64.112']
    assert event['new']['decoded_ips'] == ['185.221.64.113']
    assert event['old']['ens_watch'] == event['new']['ens_watch'] == {'role': 'distribution', 'candidate_tcp_ports': [80]}
    restored = restore_current_results(saved)
    assert restored[distribution][SERVER]['values'] == ['0x5eadce28']
    for raw in (False, True):
        payload = _build_results_payload(restored, {}, include_raw=raw)
        assert payload['results_agg'][distribution]['ens_watch'] == event['new']['ens_watch']
        assert payload['results_agg'][control]['ens_watch']['role'] == 'c2'
        if raw:
            assert payload['results'][distribution][SERVER]['ens_watch'] == event['new']['ens_watch']
    restored[distribution]['legacy'] = {'type': 'ENS', 'decoded_ips': ['1.1.1.1']}
    mixed = _build_results_payload(restored, {}, include_raw=False)
    assert 'ens_watch' not in mixed['results_agg'][distribution]


@pytest.mark.parametrize('mismatch', ['role', 'ports', 'endpoint', 'address', 'raw', 'name', 'key', 'method'])
def test_watch_restore_rejects_inconsistent_evidence(tmp_path, mismatch):
    from pathlib import Path
    from config_manager import domain_storage_name
    from dns_monitor import restore_current_results
    from history_manager import history_file_path, load_history_files, persist_history_entry
    from http_api.basic_handlers import _build_results_payload

    with patch('monitor.collect.fetch_ens_text_record', return_value='0x5eadce29'):
        snap = collect_snapshot(DomainSpec(**DISTRIBUTION), SERVER).snapshot
    assert snap is not None
    item = snap.to_dict()
    name = domain_storage_name(CONTROL if mismatch == 'name' else DISTRIBUTION)
    if mismatch == 'role':
        item['ens_watch']['role'] = 'c2'
    elif mismatch == 'ports':
        item['ens_watch']['candidate_tcp_ports'] = [443]
    elif mismatch == 'endpoint':
        item['decoded_endpoints'] = ['185.221.64.112:80']
    elif mismatch == 'address':
        item['decoded_ips'] = ['1.1.1.1']
    elif mismatch == 'raw':
        item['values'] = ['broken']
    elif mismatch == 'key':
        item['ens_text_key'] = KEY.upper()
    elif mismatch == 'method':
        item['ens_decode'] = 'none'
    saved = {'current': {SERVER: item}, 'meta': {}, 'events': []}
    assert not restore_current_results({name: saved}).get(name)
    payload = _build_results_payload({name: saved['current']}, {}, True)
    assert not payload['results'][name] and not payload['results_agg'][name]['decoded_ips']
    for bad in (saved, {'events': [{'type': 'ENS', 'new': item}]}):
        assert persist_history_entry(tmp_path, name, bad)
        raw = Path(history_file_path(tmp_path, name)).read_bytes()
        assert name not in load_history_files(tmp_path)
        assert any(path.read_bytes() == raw for path in tmp_path.glob('*.corrupt-*'))


def test_watch_provider_switch_preserves_evidence_without_voting_twice(tmp_path):
    from config_manager import domain_storage_name
    from dns_monitor import restore_current_results
    from history_manager import load_history_files
    from http_api.read_source import build_read_views, capture_read_inputs
    from monitor.lookup_runtime import LookupRuntime
    from monitor.repository import MonitorStateRepository
    from monitor.runtime_state import snapshot_history_domain
    from test_lookup_liveness import owned_scan
    from test_stage3_core_runtime import app_factory

    key = domain_storage_name(DISTRIBUTION)
    other = 'https://second.invalid'
    local = app_factory(tmp_path, config={'domains': [DISTRIBUTION], 'servers': [], 'ens_rpc_url': SERVER})
    local.lookup = LookupRuntime(local.repo)

    def view():
        captured = capture_read_inputs(local.cfg.raw, local.cfg.lock, local.current, local.history, None)
        assert captured is not None
        return build_read_views(captured[1])

    try:
        with patch('monitor.collect.fetch_ens_text_record', side_effect=['0x5eadce29', '0x5eadce28', 'bad', '0x5eadce2b']):
            assert owned_scan(local).complete and owned_scan(local).complete
            assert local.service.commit('config', {'ens_rpc_url': other}, expected_revision=0)['revision'] == 1
            after = view()['results']
            assert not after['results'][key] and 'ens_watch_attempt' not in after['domain_meta'][key]
            assert not owned_scan(local).complete
            assert not view()['results']['results_agg'][key]['decoded_ips']
            assert owned_scan(local).complete
        current = view()
        assert current['results']['results_agg'][key]['decoded_ips'] == ['185.221.64.114']
        assert current['domains'][0]['decoded_ips'] == ['185.221.64.114']
        assert SERVER not in str(snapshot_history_domain(local.history, key)[1])
        assert SERVER not in str(current['results'])
        assert set(local.history[key]['current']) == {SERVER, other}
    finally:
        local.lookup.stop()
        local.delivery.stop()
    saved = load_history_files(tmp_path)
    restored = restore_current_results(saved)
    repo = MonitorStateRepository(restored, saved, str(tmp_path), [DISTRIBUTION], startup=True)
    repo.configure({'domains': [DISTRIBUTION], 'ens_rpc_url': SERVER})
    assert set(restored[key]) == {SERVER} and 'ens_watch_attempt' not in saved[key]['meta']
    assert restored[key][SERVER]['decoded_ips'] == ['185.221.64.113']
    repo.configure({'domains': [dict(DISTRIBUTION, ens_decode='none')], 'ens_rpc_url': SERVER})
    assert not restored[key]


def test_invalid_saved_watch_cannot_reactivate_matching_history(tmp_path):
    from config_manager import domain_storage_name
    from dns_monitor import restore_current_results
    from history_manager import load_history_files
    from monitor.engine import run_domain_cycle
    from monitor.repository import MonitorStateRepository

    key = domain_storage_name(DISTRIBUTION)
    with patch('monitor.collect.fetch_ens_text_record', return_value='0x5eadce29'):
        run_domain_cycle(domain=DomainSpec(**DISTRIBUTION), servers=[SERVER], current_results={},
                         history={}, history_dir=str(tmp_path), query_fail_counts={})
    saved = load_history_files(tmp_path)
    restored = restore_current_results(saved)
    assert restored[key][SERVER]['decoded_ips'] == ['185.221.64.112']
    invalid = dict(DISTRIBUTION, ens_options='[]')
    repo = MonitorStateRepository(restored, saved, str(tmp_path), [invalid], startup=True)
    repo.configure({'domains': [invalid], 'ens_rpc_url': SERVER})
    assert not restored[key] and 'ens_watch_attempt' not in saved[key]['meta']
    assert saved[key]['current'][SERVER]['decoded_ips'] == ['185.221.64.112']
    repo.configure({'domains': [DISTRIBUTION], 'ens_rpc_url': SERVER})
    assert restored[key][SERVER]['decoded_ips'] == ['185.221.64.112']


@pytest.mark.parametrize('change', [
    {'status': 'confirmed'}, {'status': 'ok'}, {'reason': 'query_timeout: arbitrary detail'},
    {'reason': []}, {'observed_at': True}, {'observed_at': -1}, {'detail': 'unexpected'},
])
def test_saved_watch_attempt_has_closed_diagnostics(tmp_path, change):
    from pathlib import Path
    from config_manager import domain_storage_name
    from history_manager import history_file_path, load_history_files, persist_history_entry
    from http_api.basic_handlers import _build_results_payload
    from monitor.engine import run_domain_cycle

    key = domain_storage_name(DISTRIBUTION)
    with patch('monitor.collect.fetch_ens_text_record', side_effect=TimeoutError()):
        run_domain_cycle(domain=DomainSpec(**DISTRIBUTION), servers=[SERVER], current_results={},
                         history={}, history_dir=str(tmp_path), query_fail_counts={})
    entry = load_history_files(tmp_path)[key]
    meta = entry['meta']
    assert meta['ens_watch_attempt']['reason'] == 'query_timeout'
    meta['ens_watch_attempt'].update(change)
    assert persist_history_entry(tmp_path, key, entry)
    original = Path(history_file_path(tmp_path, key)).read_bytes()
    assert key not in load_history_files(tmp_path)
    assert any(p.read_bytes() == original for p in tmp_path.glob('*.corrupt-*'))
    payload = _build_results_payload({}, {key: meta}, include_raw=False)
    assert 'ens_watch_attempt' not in payload['domain_meta'][key]
    assert key not in payload['results_agg']


def test_compatibility_cycle_keeps_last_good_on_repeated_bad_records(tmp_path):
    from config_manager import domain_storage_name
    from history_manager import load_history_files
    from monitor.engine import run_domain_cycle

    current, history, counts = {}, {}, {}
    for value in ('0x5eadce29', 'invalid', 'invalid', 'invalid'):
        with patch('monitor.collect.fetch_ens_text_record', return_value=value):
            run_domain_cycle(domain=DomainSpec(**DISTRIBUTION), servers=[SERVER], current_results=current,
                             history=history, history_dir=str(tmp_path), query_fail_counts=counts)
    key = domain_storage_name(DISTRIBUTION)
    assert current[key][SERVER]['decoded_ips'] == ['185.221.64.112']
    assert not history[key]['events']
    with patch('monitor.collect.fetch_ens_text_record', side_effect=TimeoutError()):
        run_domain_cycle(domain=DomainSpec(**DISTRIBUTION), servers=[SERVER], current_results=current,
                         history=history, history_dir=str(tmp_path), query_fail_counts=counts)
    attempt = history[key]['meta']['ens_watch_attempt']
    assert attempt['reason'] == 'query_timeout'
    assert load_history_files(tmp_path)[key]['meta']['ens_watch_attempt'] == attempt


@pytest.mark.parametrize('boundary', ['admission', 'persistence'])
@pytest.mark.parametrize('loss', ['target_expiry', 'lookup_shutdown'])
def test_watch_worker_failure_cannot_outlive_target(tmp_path, monkeypatch, boundary, loss):
    from config_manager import domain_storage_name
    from history_manager import load_history_files
    from monitor import engine
    from monitor.lookup_runtime import LookupRuntime
    from test_lookup_liveness import MonotonicClock, owned_scan, wait_for
    from test_stage3_core_runtime import app_factory, rows

    clock = MonotonicClock()
    local = app_factory(tmp_path, config={'domains': [DISTRIBUTION], 'servers': [], 'ens_rpc_url': SERVER})
    local.lookup = LookupRuntime(local.repo, clock=clock)
    name = domain_storage_name(DISTRIBUTION)
    owner, method = ((local.repo, 'accept_observation') if boundary == 'admission'
                     else (engine, 'persist_history_entry'))
    original = getattr(owner, method)
    reached = []

    def lose_authority(*args, **kwargs):
        if not reached:
            reached.append(True)
            if loss == 'target_expiry':
                clock.now = 75
            else:
                local.lookup.fence()
        return original(*args, **kwargs)

    monkeypatch.setattr(owner, method, lose_authority)
    try:
        with patch.object(engine, 'collect_snapshot', side_effect=TimeoutError()):
            result = owned_scan(local)
        assert wait_for(lambda: local.lookup.status()['controllers'] == 0)
        assert reached and not result.complete and not result.positive
        assert not rows(local, 'receipt') and not local.current[name]
        if boundary == 'admission':
            assert 'ens_watch_attempt' not in local.history[name]['meta']
        assert name not in load_history_files(tmp_path)
    finally:
        local.lookup.stop()
        local.delivery.stop()


def test_watch_timeout_distinguishes_started_and_undispatched_work(tmp_path):
    import threading
    from config_manager import domain_storage_name
    from history_manager import load_history_files
    from http_api.read_source import build_read_views
    from monitor.lookup_runtime import LookupRuntime
    from test_lookup_liveness import MonotonicClock, background_scan, owned_scan, wait_for
    from test_stage3_core_runtime import app_factory, rows

    clock = MonotonicClock()
    local = app_factory(tmp_path, config={'domains': [DISTRIBUTION], 'servers': [], 'ens_rpc_url': SERVER})
    local.lookup = LookupRuntime(local.repo, clock=clock)
    name = domain_storage_name(DISTRIBUTION)
    entered, release = threading.Event(), threading.Event()

    def stall(*args, **kwargs):
        entered.set()
        assert release.wait(8)
        return '0x5eadce29'

    with patch('monitor.collect.fetch_ens_text_record', side_effect=stall) as fetch:
        thread, results, errors = background_scan(local)
        try:
            assert entered.wait(2)
            clock.now = 30
            with local.lookup.condition:
                local.lookup.condition.notify_all()
            thread.join(3)
            assert not thread.is_alive() and not errors and not results[0].complete
            saved = load_history_files(tmp_path)
            view = build_read_views((local.current, saved, [DISTRIBUTION]))['results']
            assert view['results_agg'][name]['type'] == 'ENS'
            attempt = view['domain_meta'][name]['ens_watch_attempt']
            assert attempt['status'] == 'error' and attempt['reason'] == 'query_timeout'
            assert local.lookup.status()['active'] == 1
            assert not owned_scan(local).complete and fetch.call_count == 1
            assert local.history[name]['meta']['ens_watch_attempt'] == attempt
            release.set()
            assert wait_for(lambda: local.lookup.status()['active'] == 0)
            assert not local.current[name] and not rows(local, 'receipt')
        finally:
            release.set()
            thread.join(3)
            local.lookup.stop()
            local.delivery.stop()


def test_cli_supplies_exact_profile_instead_of_legacy_defaults(monkeypatch, capsys):
    import ens_ipv6_decoder as cli

    argv = ['ens_ipv6_decoder.py', DISTRIBUTION['name'], '--rpc', SERVER, '--key', KEY, '--decode-method', METHOD]
    monkeypatch.setattr('sys.argv', argv)
    with patch.object(cli, 'fetch_ens_text_record', return_value='0x5eadce29') as fetch:
        assert cli.main() == 0
        assert '185.221.64.112' in capsys.readouterr().out
        assert fetch.call_args.kwargs['watch_profile']
        fetch.return_value = '0xinvalid'
        assert cli.main() == 1
        fetch.reset_mock()
        for override in (['--ens-node', '0x' + '00' * 32], ['--xor-byte', '0xA5'], ['--ens-options', '{"role":"c2"}']):
            monkeypatch.setattr('sys.argv', argv + override)
            assert cli.main() == 1
        fetch.assert_not_called()
