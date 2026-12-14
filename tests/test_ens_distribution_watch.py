"""Synthetic ENS records; no calls to decoded hosts."""
from typing import Any
from unittest.mock import patch

import pytest

from decoder_validation import prepare_domain_decoders
from ens_decoder import decode_ens_endpoints
from models import DomainSpec
from monitor.collect import collect_snapshot
from test_http_auth_integration import app as http_app

app = http_app
METHOD = 'hex_xor32_ipv4'
KEY = 'Test_IP'
FIRST: dict[str, Any] = {'name': 'alpha.eth', 'type': 'ENS', 'ens_text_key': KEY, 'ens_decode': METHOD}
SECOND = dict(FIRST, name='bravo.eth')
SERVER = 'https://rpc.invalid'


@pytest.mark.parametrize('target,record,address', [
    (FIRST, '0xef788651', '8.8.8.8'),
    (SECOND, '0xEE798750', '9.9.9.9'),
    (FIRST, '0xef788650', '8.8.8.9'),
    (dict(FIRST, ens_text_key=KEY.lower()), '0xef788651', '8.8.8.8'),
])
def test_address_bound_only_to_configured_source(target, record, address):
    with patch('monitor.collect.fetch_ens_text_record', return_value=record), \
            patch('monitor.collect.query_dns', side_effect=AssertionError('no DNS')):
        result = collect_snapshot(DomainSpec(**target), SERVER)
    assert result.query.status == 'ok'
    snap = result.snapshot
    assert snap is not None
    assert snap.managed_ips() == {address}
    assert snap.values == [record]
    assert snap.decoded_endpoints == []  # no ports in the observed text
    assert snap.to_dict()['ens_watch'] == {'name': target['name'], 'text_key': target['ens_text_key']}


def test_closed_watch_profile():
    targets = [FIRST, SECOND, dict(FIRST, ens_text_key=KEY.lower())]
    assert prepare_domain_decoders(targets) == targets
    cases: list[dict[str, Any]] = [
        *(dict(SECOND, name=name) for name in ('x.test', '.eth', 'bad..eth', 'bad name.eth',
                                               'a' * 64 + '.eth', 'a.eth.', 'a.eth [ENS:x]')),
        *(dict(SECOND, ens_text_key=key) for key in ('', None, ' ', 'x\n', 'node:x]', 'x' * 65)),
        dict(SECOND, ens_node='0x' + '11' * 32), dict(SECOND, ens_resolver='0x' + '22' * 20),
        dict(SECOND, ens_xor_byte=0), dict(SECOND, ens_options={'suffix_is_port': False}),
        dict(SECOND, ens_options={'role': 'test'}), {'type': 'SNS', 'name': 'x.sol', 'sns_decode': METHOD},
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
    'ef788651', '0xef788651 ', '0xef78865', '0xef78865100', '0xzzzzzzzz', '0xef788651]:80',
    '0xef788651\n1.1.1.1', '0x98708e58',
])
def test_unusable_record_is_not_an_observation_or_a_removal(raw):
    with patch('monitor.collect.fetch_ens_text_record', return_value=raw):
        result = collect_snapshot(DomainSpec(**FIRST), SERVER)
    assert result.query.status == 'error'
    assert result.snapshot is None
    assert decode_ens_endpoints(raw, ['8.8.8.8'], method=METHOD) == []


@pytest.mark.parametrize('prefix', ['', '/api/v1'])
def test_watch_precheck_and_config_roundtrip(app, tmp_path, prefix):
    _, client, config = app
    assert client.login()[0] == 200
    path = tmp_path / 'config.json'
    config['_config_service'].config_path = str(path)
    code, catalog = client.call('GET', prefix + '/decoders')
    assert code == 200 and METHOD in catalog['ens_decoders']
    config['ens_rpc_url'] = SERVER
    req = {**FIRST, 'domain': FIRST['name'], 'include_vt': False}
    with patch('http_api_handlers.fetch_ens_text_record', return_value='0xef788651') as fetch:
        for bad in (dict(req, domain='bad..eth'), dict(req, ens_text_key=''),
                    dict(req, ens_rpc_url='https://other.invalid'),
                    dict(req, ens_options={'role': 'test'}), dict(req, ens_node='0x' + '00' * 32)):
            assert client.call('POST', prefix + '/domain-precheck', bad)[0] == 400
        fetch.assert_not_called()
        code, result = client.call('POST', prefix + '/domain-precheck', req)
        assert code == 200, result.get('error')
        assert fetch.call_count == 1
        assert result['managed_ips'] == ['8.8.8.8'] and result['decoded_endpoints'] == []
        assert result['ens_watch'] == {'name': FIRST['name'], 'text_key': KEY}
        assert result['domain_object'] == FIRST
        fetch.return_value = '0xBAD'
        code, bad = client.call('POST', prefix + '/domain-precheck', req)
        assert code == 200 and not bad['can_add'] and not bad['managed_ips']
        assert bad['by_server'][0]['status'] == 'error' and bad['by_server'][0]['error']
    payload = {'revision': catalog['revision'], 'domains': [result['domain_object'], SECOND]}
    assert client.call('POST', prefix + '/config', payload)[0] == 200
    code, after = client.call('GET', prefix + '/config')
    assert code == 200 and after['domains'] == payload['domains']
    before = path.read_bytes()
    invalid = dict(FIRST, ens_resolver='0x' + '11' * 20)
    assert client.call('POST', prefix + '/config', {'revision': after['revision'], 'domains': [invalid]})[0] == 400
    assert path.read_bytes() == before


@pytest.mark.parametrize('mode,prefix', [('inline', ''), ('prepare', '/api/v1')])
def test_watch_precheck_keeps_provider_details_private(app, mode, prefix):
    from ens_query import EnsQueryError

    _, client, config = app
    assert client.login()[0] == 200
    endpoint = SERVER + '/fixture-path?fixture-query'
    config['ens_rpc_url'] = endpoint
    req = dict(FIRST, domain=FIRST['name'], vt_mode=mode, include_vt=False)
    with patch('http_api_handlers.fetch_ens_text_record') as fetch:
        assert client.call('POST', prefix + '/domain-precheck', dict(req, ens_rpc_url=SERVER))[0] == 400
        fetch.assert_not_called()
    for outcome, reason in [
        (EnsQueryError('rpc_not_connected', 'fixture-detail', rpc_url=endpoint), 'rpc_not_connected'),
        (TimeoutError('fixture-detail'), 'query_timeout'),
        ('0xef788651', ''),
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
    monkeypatch.setattr('sys.argv', ['ens_ipv6_decoder.py', SECOND['name'], '--key', KEY,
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

    records = {'alpha.eth': '0xef788651', 'bravo.eth': '0xee798750'}
    first, second = map(domain_storage_name, [FIRST, SECOND])
    local = app_factory(tmp_path, config={
        'domains': [FIRST, SECOND], 'servers': [], 'ens_rpc_url': SERVER, 'max_workers': 2,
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
        assert initial.complete and set(initial) == {'8.8.8.8', '9.9.9.9'}
        before = len(rows(local, 'batch'))
        assert before and scan().complete
        assert len(rows(local, 'batch')) == before
        records['alpha.eth'] = '0xef788650'
        rotated = scan()
        assert rotated.complete and set(rotated) == {'8.8.8.9', '9.9.9.9'}
        assert len(rows(local, 'batch')) == before + 1
        records['alpha.eth'] = '0xinvalid'
        for _ in range(3):
            failed = scan()
            assert not failed.complete and set(failed) == set(rotated)
            assert set(failed.positive) == {'9.9.9.9'}
        assert len(rows(local, 'batch')) == before + 1
        assert {(target, ip): count for target, ip, _, _, count in read_rows(tmp_path)} == {
            (first, '8.8.8.8'): 2, (first, '8.8.8.9'): 1, (second, '9.9.9.9'): 6}
    finally:
        local.lookup.stop()
        local.delivery.stop()
    saved = load_history_files(tmp_path)
    from http_api.read_source import build_read_views
    prepared = build_read_views((local.current, saved, [FIRST, SECOND]))['results']
    attempt = prepared['domain_meta'][first]['ens_watch_attempt']
    assert attempt['status'] == 'error' and attempt['reason'] == 'invalid_watch_record'
    assert prepared['domain_meta'][second]['ens_watch_attempt']['status'] == 'ok'
    assert prepared['results_agg'][first]['decoded_ips'] == ['8.8.8.9']
    event, = saved[first]['events']
    assert not saved[second]['events']
    assert event['old']['decoded_ips'] == ['8.8.8.8']
    assert event['new']['decoded_ips'] == ['8.8.8.9']
    assert event['old']['ens_watch'] == event['new']['ens_watch'] == {'name': FIRST['name'], 'text_key': KEY}
    restored = restore_current_results(saved)
    assert restored[first][SERVER]['values'] == ['0xef788650']
    for raw in (False, True):
        payload = _build_results_payload(restored, {}, include_raw=raw)
        assert payload['results_agg'][first]['ens_watch'] == event['new']['ens_watch']
        assert payload['results_agg'][second]['ens_watch'] == {'name': SECOND['name'], 'text_key': KEY}
        if raw:
            assert payload['results'][first][SERVER]['ens_watch'] == event['new']['ens_watch']
    restored[first]['legacy'] = {'type': 'ENS', 'decoded_ips': ['1.1.1.1']}
    mixed = _build_results_payload(restored, {}, include_raw=False)
    assert 'ens_watch' not in mixed['results_agg'][first]


@pytest.mark.parametrize('mismatch', ['role', 'ports', 'endpoint', 'address', 'raw', 'name', 'key', 'method'])
def test_watch_restore_rejects_inconsistent_evidence(tmp_path, mismatch):
    from pathlib import Path
    from config_manager import domain_storage_name
    from dns_monitor import restore_current_results
    from history_manager import history_file_path, load_history_files, persist_history_entry
    from http_api.basic_handlers import _build_results_payload

    with patch('monitor.collect.fetch_ens_text_record', return_value='0xef788651'):
        snap = collect_snapshot(DomainSpec(**FIRST), SERVER).snapshot
    assert snap is not None
    item = snap.to_dict()
    name = domain_storage_name(SECOND if mismatch == 'name' else FIRST)
    if mismatch == 'role':
        item['ens_watch']['role'] = 'test'
    elif mismatch == 'ports':
        item['ens_watch']['candidate_tcp_ports'] = [443]
    elif mismatch == 'endpoint':
        item['decoded_endpoints'] = ['8.8.8.8:80']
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


def test_retired_decoder_roundtrip_preserves_identity_and_change_boundary(tmp_path, monkeypatch):
    import hashlib
    import json
    from pathlib import Path
    from config_manager import domain_storage_name
    from dns_monitor import restore_current_results
    from history_manager import history_file_path, load_history_files, persist_history_entry
    from monitor.engine import run_domain_cycle
    from monitor.repository import MonitorStateRepository

    # Exercise the v1 reader with a synthetic prior release, not real target data.
    alias = 'fixture1_ipv4'
    monkeypatch.setattr('ens_decoder._LEGACY_WATCH_ID', hashlib.sha256(alias.encode()).hexdigest())
    metadata = {'role': 'test', 'candidate_tcp_ports': [12345]}
    prior = json.dumps([FIRST['name'], KEY, metadata], sort_keys=True, separators=(',', ':'))
    monkeypatch.setattr('monitor.ens_watch._V1_EVIDENCE', {hashlib.sha256(prior.encode()).hexdigest()})
    target = dict(FIRST, ens_decode=alias)
    domains = [target, dict(FIRST, ens_text_key=KEY.lower(), ens_decode='ipv4_literals'), SECOND]
    assert prepare_domain_decoders(domains, domains) == domains
    with pytest.raises(ValueError):
        prepare_domain_decoders([dict(target, ens_options={'unexpected': True})], domains)
    with pytest.raises(ValueError):
        prepare_domain_decoders([dict(target, ens_decode='fixture2_ipv4')])

    key = domain_storage_name(target)
    side = {'ens_decode': alias, 'ens_text_key': KEY, 'values': ['0xef788651'],
            'decoded_ips': ['8.8.8.8'], 'ens_watch': metadata, 'ts': 2}
    event = {'type': 'ENS', 'ts': 2, 'old': dict(side, values=['0xee798750'], decoded_ips=['9.9.9.9'], ts=1),
             'new': side}
    saved = {'current': {SERVER: dict(side, type='ENS')}, 'events': [event], 'meta': {}}
    assert persist_history_entry(tmp_path, key, saved)
    path = Path(history_file_path(tmp_path, key))
    original = path.read_bytes()
    history = load_history_files(tmp_path)
    assert path.read_bytes() == original
    current = restore_current_results(history)
    repo = MonitorStateRepository(current, history, str(tmp_path), domains, startup=True)
    repo.configure({'domains': domains, 'ens_rpc_url': SERVER})
    assert current[key][SERVER]['decoded_ips'] == side['decoded_ips']
    for item in (current[key][SERVER], history[key]['events'][0]['old'], history[key]['events'][0]['new']):
        assert item['ens_watch'] == {'name': FIRST['name'], 'text_key': KEY}
        assert item['ens_decode'] == METHOD
    for value, count in [('0xef788651', 1), ('bad', 1), ('0xef788650', 2)]:
        with patch('monitor.collect.fetch_ens_text_record', return_value=value) as fetch:
            run_domain_cycle(domain=DomainSpec(**target), servers=[SERVER], current_results=current,
                             history=history, history_dir=str(tmp_path), query_fail_counts={})
        assert fetch.call_args.kwargs['watch_profile']
        assert len(history[key]['events']) == count
    assert load_history_files(tmp_path)[key]['current'][SERVER]['decoded_ips'] == ['8.8.8.9']
    metadata['candidate_tcp_ports'] = [54321]
    assert persist_history_entry(tmp_path, key, saved)
    assert key not in load_history_files(tmp_path)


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

    key = domain_storage_name(FIRST)
    other = 'https://second.invalid'
    local = app_factory(tmp_path, config={'domains': [FIRST], 'servers': [], 'ens_rpc_url': SERVER})
    local.lookup = LookupRuntime(local.repo)

    def view():
        captured = capture_read_inputs(local.cfg.raw, local.cfg.lock, local.current, local.history, None)
        assert captured is not None
        return build_read_views(captured[1])

    try:
        with patch('monitor.collect.fetch_ens_text_record', side_effect=['0xef788651', '0xef788650', 'bad', '0xef788653']):
            assert owned_scan(local).complete and owned_scan(local).complete
            assert local.service.commit('config', {'ens_rpc_url': other}, expected_revision=0)['revision'] == 1
            after = view()['results']
            assert not after['results'][key] and 'ens_watch_attempt' not in after['domain_meta'][key]
            assert not owned_scan(local).complete
            assert not view()['results']['results_agg'][key]['decoded_ips']
            assert owned_scan(local).complete
        current = view()
        assert current['results']['results_agg'][key]['decoded_ips'] == ['8.8.8.10']
        assert current['domains'][0]['decoded_ips'] == ['8.8.8.10']
        assert SERVER not in str(snapshot_history_domain(local.history, key)[1])
        assert SERVER not in str(current['results'])
        assert set(local.history[key]['current']) == {SERVER, other}
    finally:
        local.lookup.stop()
        local.delivery.stop()
    saved = load_history_files(tmp_path)
    restored = restore_current_results(saved)
    repo = MonitorStateRepository(restored, saved, str(tmp_path), [FIRST], startup=True)
    repo.configure({'domains': [FIRST], 'ens_rpc_url': SERVER})
    assert set(restored[key]) == {SERVER} and 'ens_watch_attempt' not in saved[key]['meta']
    assert restored[key][SERVER]['decoded_ips'] == ['8.8.8.9']
    repo.configure({'domains': [dict(FIRST, ens_decode='none')], 'ens_rpc_url': SERVER})
    assert not restored[key]


def test_invalid_saved_watch_cannot_reactivate_matching_history(tmp_path):
    from config_manager import domain_storage_name
    from dns_monitor import restore_current_results
    from history_manager import load_history_files
    from monitor.engine import run_domain_cycle
    from monitor.repository import MonitorStateRepository

    key = domain_storage_name(FIRST)
    with patch('monitor.collect.fetch_ens_text_record', return_value='0xef788651'):
        run_domain_cycle(domain=DomainSpec(**FIRST), servers=[SERVER], current_results={},
                         history={}, history_dir=str(tmp_path), query_fail_counts={})
    saved = load_history_files(tmp_path)
    restored = restore_current_results(saved)
    assert restored[key][SERVER]['decoded_ips'] == ['8.8.8.8']
    invalid = dict(FIRST, ens_options='[]')
    repo = MonitorStateRepository(restored, saved, str(tmp_path), [invalid], startup=True)
    repo.configure({'domains': [invalid], 'ens_rpc_url': SERVER})
    assert not restored[key] and 'ens_watch_attempt' not in saved[key]['meta']
    assert saved[key]['current'][SERVER]['decoded_ips'] == ['8.8.8.8']
    repo.configure({'domains': [FIRST], 'ens_rpc_url': SERVER})
    assert restored[key][SERVER]['decoded_ips'] == ['8.8.8.8']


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

    key = domain_storage_name(FIRST)
    with patch('monitor.collect.fetch_ens_text_record', side_effect=TimeoutError()):
        run_domain_cycle(domain=DomainSpec(**FIRST), servers=[SERVER], current_results={},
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
    for value in ('0xef788651', 'invalid', 'invalid', 'invalid'):
        with patch('monitor.collect.fetch_ens_text_record', return_value=value):
            run_domain_cycle(domain=DomainSpec(**FIRST), servers=[SERVER], current_results=current,
                             history=history, history_dir=str(tmp_path), query_fail_counts=counts)
    key = domain_storage_name(FIRST)
    assert current[key][SERVER]['decoded_ips'] == ['8.8.8.8']
    assert not history[key]['events']
    with patch('monitor.collect.fetch_ens_text_record', side_effect=TimeoutError()):
        run_domain_cycle(domain=DomainSpec(**FIRST), servers=[SERVER], current_results=current,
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
    local = app_factory(tmp_path, config={'domains': [FIRST], 'servers': [], 'ens_rpc_url': SERVER})
    local.lookup = LookupRuntime(local.repo, clock=clock)
    name = domain_storage_name(FIRST)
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
    local = app_factory(tmp_path, config={'domains': [FIRST], 'servers': [], 'ens_rpc_url': SERVER})
    local.lookup = LookupRuntime(local.repo, clock=clock)
    name = domain_storage_name(FIRST)
    entered, release = threading.Event(), threading.Event()

    def stall(*args, **kwargs):
        entered.set()
        assert release.wait(8)
        return '0xef788651'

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
            view = build_read_views((local.current, saved, [FIRST]))['results']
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

    argv = ['ens_ipv6_decoder.py', FIRST['name'], '--rpc', SERVER, '--key', KEY, '--decode-method', METHOD]
    monkeypatch.setattr('sys.argv', argv)
    with patch.object(cli, 'fetch_ens_text_record', return_value='0xef788651') as fetch:
        assert cli.main() == 0
        assert '8.8.8.8' in capsys.readouterr().out
        assert fetch.call_args.kwargs['watch_profile']
        fetch.return_value = '0xinvalid'
        assert cli.main() == 1
        fetch.reset_mock()
        for override in (['--ens-node', '0x' + '00' * 32], ['--xor-byte', '0xA5'], ['--ens-options', '{"role":"test"}']):
            monkeypatch.setattr('sys.argv', argv + override)
            assert cli.main() == 1
        fetch.assert_not_called()
