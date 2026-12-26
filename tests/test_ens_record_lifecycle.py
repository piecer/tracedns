"""ENS observation contract, from the saved loopback provider to the delivery ledger."""
from collections import Counter
from contextlib import contextmanager
from copy import deepcopy
import json
from pathlib import Path
import threading
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from config_manager import domain_storage_name, read_config, write_config
from dns_monitor import restore_current_results
from ens_record_loopback import record_source
from history_manager import history_file_path, load_history_files
from http_api.basic_handlers import _build_results_payload
from models import DomainSpec, Snapshot
from monitor.collect import collect_snapshot
from monitor.config_service import ConfigService
from monitor.delivery_runtime import DeliveryRuntime
from monitor.engine import reconcile_scan
from monitor.lookup_runtime import LookupRuntime
from monitor.repository import MonitorStateRepository
from monitor.stores import ConfigStore
from test_http_auth_integration import app as http_app
from test_ip_history import read_rows
from test_lookup_liveness import background_scan, owned_scan, wait_for
from test_stage3_core_runtime import Clock, rows

app = http_app
METHOD = 'ipv6_last4_xor32_le_v1'
LEGACY = 'ipv6_last4_xor32'
DOMAIN: dict = {'name': 'alpha.eth', 'type': 'ENS', 'ens_text_key': 'description',
          'ens_decode': METHOD, 'ens_options': {'key_u32': 0}}
TARGET = domain_storage_name(DOMAIN)
PARKED, A, B = '::100:7f', '::808:808', '::909:909'
IP_A, IP_B = '8.8.8.8', '9.9.9.9'
MIXED = f'{A},{PARKED}'


@pytest.fixture
def rpc(monkeypatch):
    monkeypatch.setenv('NO_PROXY', '127.0.0.1')
    monkeypatch.setenv('no_proxy', '127.0.0.1')
    with record_source() as source:
        yield source


@pytest.fixture(params=['', '/api/v1'], ids=['legacy-http', 'v1'])
def api(request, app, rpc, tmp_path):
    _, client, config = app
    config['_config_service'].config_path = str(tmp_path / 'saved.json')
    config['ens_rpc_url'] = rpc.url
    assert client.login()[0] == 200

    def call(method, path, body=None, *, expected=200):
        code, result = client.call(method, request.param + path, body)
        assert code == expected, result
        return result

    return call


def test_registration_and_rejection_before_rpc(api, rpc, tmp_path):
    catalog = api('GET', '/decoders')
    revision = catalog['revision']
    target = dict(DOMAIN, ens_text_key='Description')
    for bad in (dict(target, ens_options={'key_u32': False}),
                dict(target, ens_options={}), {k: v for k, v in target.items() if k != 'ens_text_key'}):
        api('POST', '/domain-precheck', dict(bad, domain=target['name'], include_vt=False), expected=400)
        api('POST', '/config', {'revision': revision, 'domains': [bad]}, expected=400)
    api('POST', '/domain-precheck', dict(target, domain=target['name'], include_vt=False,
                                       ens_rpc_url=rpc.url + '/other'), expected=400)
    assert not rpc.requests
    assert api('GET', '/config')['revision'] == revision
    assert METHOD in catalog['ens_decoders']
    payload = {'revision': revision, 'domains': [target]}
    saved = api('POST', '/config', payload)
    api('POST', '/config', dict(payload, domains=[]), expected=409)
    restored = api('GET', '/config')
    assert restored['revision'] == saved['revision'] == revision + 1
    assert restored['domains'] == json.loads((tmp_path / 'saved.json').read_text())['domains'] == [target]
    assert not rpc.requests


@pytest.mark.parametrize('mode', ['inline', 'prepare'])
def test_verify_record_states_and_vt_targets(api, rpc, monkeypatch, mode):
    report = Mock(return_value={})
    monkeypatch.setattr('http_api_handlers.get_ip_report', report)
    monkeypatch.setattr('http_api_handlers.begin_cache_batch', Mock())
    monkeypatch.setattr('http_api_handlers.end_cache_batch', Mock())
    request = dict(DOMAIN, domain=DOMAIN['name'], ens_text_key='Description', include_vt=True,
                   analyze_decoders=True)
    if mode == 'prepare':
        request['vt_mode'] = mode
    for raw, state, ips in [(PARKED, 'parked', []), (MIXED, 'invalid', []), (None, 'invalid', []),
                            (f'{B}, {A},{B}', 'candidate', [IP_A, IP_B])]:
        rpc.raw = raw
        before = len(rpc.reads)
        report.reset_mock()
        result = api('POST', '/domain-precheck', request)
        assert rpc.reads[before:] == [('/', 'Description')]
        server, = result['by_server']
        assert result['record_state'] == server['record_state'] == state
        assert result['can_add'] is (state != 'invalid')
        assert result['managed_ips'] == server['managed_ips'] == ips
        assert result['decoded_endpoints'] == server['decoded_endpoints'] == []
        assert [row['ip'] for row in result['ip_rows']] == ips
        assert not result['decoder_candidates']
        if state == 'invalid':
            assert server['status'] == 'error' and server['error']
            assert ('invalid_ens_record' in server['error']) is (raw is not None)
        else:
            assert server['status'] == 'ok' and server['values'] == [raw]
            assert result['domain_object'] == dict(DOMAIN, ens_text_key='Description')
        if mode == 'prepare':
            report.assert_not_called()
            assert result['vt_plan']['ips'] == ips and result['vt_plan']['candidates'] == []
        else:
            assert [call.args[0] for call in report.call_args_list] == ips


def test_legacy_precheck_does_not_publish_state(api, rpc):
    rpc.raw = A
    request = dict(DOMAIN, domain=DOMAIN['name'], ens_decode=LEGACY, include_vt=False)
    result = api('POST', '/domain-precheck', request)
    assert result['managed_ips'] == [IP_A] and rpc.reads == [('/', 'description')]
    assert 'record_state' not in result and 'record_state' not in result['by_server'][0]


@pytest.mark.parametrize('raw,state,ips', [
    (PARKED, 'parked', []), (f'{B},{A},{B}', 'candidate', [IP_A, IP_B]),
    (MIXED, 'invalid', []), (None, 'invalid', []),
])
def test_collect_exact_key_and_no_success_snapshot_on_error(rpc, raw, state, ips):
    rpc.raw = raw
    result = collect_snapshot(DomainSpec(**dict(DOMAIN, ens_text_key='Description')), rpc.url)
    assert rpc.reads == [('/', 'Description')]
    if state == 'invalid':
        assert result.query.status == 'error' and result.snapshot is None
        assert result.query.error and ('invalid_ens_record' in result.query.error) is (raw is not None)
        return
    assert result.query.status == 'ok' and result.query.values == [raw]
    assert result.snapshot is not None
    assert result.snapshot.managed_ips() == set(ips)
    snapshot = result.snapshot.to_dict()
    assert snapshot['record_state'] == state and snapshot['values'] == [raw]
    assert snapshot['decoded_ips'] == ips and snapshot['decoded_endpoints'] == []
    assert Snapshot.from_legacy(snapshot).to_dict() == snapshot


@contextmanager
def monitor(root, rpc, *, method=METHOD):
    # Reopen config, JSON history and the same SQLite stores on restart. Never
    # start the dispatch worker: count real admissions, not outbound requests.
    path = root / 'config.json'
    directory = root / 'history'
    directory.mkdir(exist_ok=True)
    if not path.exists():
        write_config(path, {'domains': [dict(DOMAIN, ens_decode=method)], 'ens_rpc_url': rpc.url,
                            'servers': [], 'max_workers': 1, 'alerts': {
                                'teams_webhook': 'https://127.0.0.1:1/teams',
                                'misp_url': 'https://127.0.0.1:1/misp', 'api_key': 'fixture-key',
                                'push_event_id': '7', 'misp_remove_on_absent': True}})
    config = read_config(path)
    history = load_history_files(directory)
    current = restore_current_results(history)
    repo = MonitorStateRepository(current, history, str(directory), config['domains'], startup=True)
    cfg = ConfigStore(config, threading.RLock(), repo)
    service = ConfigService(config, cfg.lock, str(path), state_repository=repo, current_results=current,
                            history=history, history_dir=str(directory))
    clock = Clock()
    delivery = DeliveryRuntime(cfg, history_dir=str(directory), clock=clock, ini_path=str(root / 'unused.ini'))
    service.delivery_runtime = delivery
    lookup = LookupRuntime(repo)
    try:
        yield SimpleNamespace(cfg=cfg, repo=repo, current=current, history=history, lookup=lookup,
                              delivery=delivery, service=service, clock=clock, directory=directory)
    finally:
        stopped = lookup.stop()
        closed = delivery.stop()
        assert stopped['stopped'] and closed['closed']


def scan(local, rpc, raw):
    rpc.raw = raw
    start = len(rpc.reads)
    snapshot = local.cfg.snapshot()
    result = owned_scan(local)
    assert reconcile_scan(local.cfg, snapshot, {}, result, None)[0]
    assert rpc.reads[start:] == [('/', 'description')]
    return result


def check_ledger(local, counts, added, missing=(), removed=()):
    observed = read_rows(local.directory) if (local.directory / 'ip_history.sqlite').exists() else []
    assert {(name, ip): n for name, ip, _, _, n in observed} == {(TARGET, ip): n for ip, n in counts.items()}
    assert {row['ip'] for row in rows(local, 'grace')} == set(missing)
    assert Counter((r['channel'], r['action'], r['ip']) for r in rows(local, 'receipt')) == Counter(
        (channel, action, ip) for channel in ('misp', 'teams')
        for action, ips in (('Added', added), ('Removed', removed)) for ip in ips)


def check_state(item, state):
    if state is None:
        assert 'record_state' not in item
    else:
        assert item['record_state'] == state


@pytest.mark.parametrize('method,empty', [(LEGACY, 'no address'), (METHOD, PARKED)])
def test_owned_cycle_restart_history_and_grace(tmp_path, rpc, method, empty):
    # Run the same storage and alert oracle against the existing decoder too;
    # only the new profile is allowed to attach record_state to these shapes.
    events = []

    def check(local, raw, ips):
        state = ('candidate' if ips else 'parked') if method == METHOD else None
        saved = json.loads(Path(history_file_path(local.directory, TARGET)).read_text())
        payload = _build_results_payload(local.current, {}, include_raw=True)
        detail, = payload['results'][TARGET].values()
        current, = saved['current'].values()
        aggregate = _build_results_payload(local.current, {}, include_raw=False)['results_agg'][TARGET]
        for item in (current, detail, payload['results_agg'][TARGET], aggregate):
            check_state(item, state)
            assert item['values'] == [raw] and item['decoded_ips'] == ips
            assert item['decoded_endpoints'] == []
        assert len(saved['events']) == len(events)
        for event, (old, new) in zip(saved['events'], events):
            for side, value in [('old', old), ('new', new)]:
                snapshot = event[side]
                assert snapshot['values'] == [value] and snapshot['ens_decode'] == method
                expected = 'parked' if value == empty else 'candidate'
                check_state(snapshot, expected if method == METHOD else None)
        return current

    with monitor(tmp_path, rpc, method=method) as local:
        initial = scan(local, rpc, empty)
        assert initial.complete and not initial and not initial.positive
        check(local, empty, [])
        check_ledger(local, {}, [])
        events.append((empty, A))
        for n in (1, 2):
            good = scan(local, rpc, A)
            assert good.complete and set(good.positive) == set(good) == {IP_A}
            previous = check(local, A, [IP_A])
            check_ledger(local, {IP_A: n}, [IP_A])
        for bad in ([MIXED, None, MIXED] if method == METHOD else [None]):
            failed = scan(local, rpc, bad)
            assert not failed.complete and not failed.positive and set(failed) == {IP_A}
            assert check(local, A, [IP_A]) == previous
            check_ledger(local, {IP_A: 2}, [IP_A])

    with monitor(tmp_path, rpc, method=method) as local:
        assert check(local, A, [IP_A]) == previous
        check_ledger(local, {IP_A: 2}, [IP_A])
        rotated = scan(local, rpc, B)
        assert rotated.complete and set(rotated.positive) == set(rotated) == {IP_B}
        events.append((A, B))
        check(local, B, [IP_B])
        counts = {IP_A: 2, IP_B: 1}
        check_ledger(local, counts, [IP_A, IP_B], missing=[IP_A])
        parked = scan(local, rpc, empty)
        assert parked.complete and not parked and not parked.positive
        events.append((B, empty))
        check(local, empty, [])
        check_ledger(local, counts, [IP_A, IP_B], missing=[IP_A, IP_B])
        local.clock.now += 86400
        # Even after the grace deadline a failed read cannot vote for removal.
        assert not scan(local, rpc, None).complete
        check(local, empty, [])
        check_ledger(local, counts, [IP_A, IP_B], missing=[IP_A, IP_B])
        assert scan(local, rpc, empty).complete
        check(local, empty, [])
        check_ledger(local, counts, [IP_A, IP_B], removed=[IP_A, IP_B])


def test_profile_and_provider_changes_do_not_relabel_cached_answers(tmp_path, rpc):
    with monitor(tmp_path, rpc, method=LEGACY) as local:
        assert scan(local, rpc, A).complete and scan(local, rpc, B).complete
        legacy = local.current[TARGET][rpc.url]
        original, = deepcopy(local.history[TARGET]['events'])
        assert 'record_state' not in original['new']
        local.service.commit('config', {'domains': [DOMAIN]}, expected_revision=0)
        assert not local.current.get(TARGET)
        assert scan(local, rpc, PARKED).complete
        modern = local.current[TARGET][rpc.url]
        assert modern['record_state'] == 'parked'
        mixed = {TARGET: {rpc.url: modern, rpc.url + '/old': legacy}}
        assert 'record_state' not in _build_results_payload(mixed, {}, False)['results_agg'][TARGET]
        local.service.commit('config', {'ens_rpc_url': rpc.url + '/new'}, expected_revision=1)
        assert not local.current.get(TARGET)
    with monitor(tmp_path, rpc) as local:
        assert not local.current.get(TARGET)
        assert local.history[TARGET]['events'][0] == original
        rpc.raw = A
        assert owned_scan(local).complete and rpc.reads[-1] == ('/new', 'description')
        current, = local.current[TARGET].values()
        assert current['record_state'] == 'candidate' and current['decoded_ips'] == [IP_A]


@pytest.mark.parametrize('retire', ['cancel', 'replace'])
def test_late_provider_answer_cannot_publish(tmp_path, rpc, retire):
    with monitor(tmp_path, rpc) as local:
        rpc.raw = A
        rpc.release.clear()
        thread, results, errors = background_scan(local)
        try:
            assert rpc.entered.wait(5), 'collector did not reach resolver text request'
            if retire == 'cancel':
                local.lookup.fence()
            else:
                local.service.commit('config', {'ens_rpc_url': rpc.url + '/next'}, expected_revision=0)
        finally:
            rpc.release.set()
            thread.join(5)
        assert not thread.is_alive() and not errors
        result, = results
        assert not result.complete and not result.positive
        assert wait_for(lambda: not local.lookup.status()['active'] and not local.lookup.status()['controllers'])
        assert not local.current.get(TARGET)
        assert not load_history_files(local.directory).get(TARGET, {}).get('current')
        check_ledger(local, {}, [])
        if retire == 'replace':
            rpc.raw = B
            next_result = owned_scan(local)
            assert rpc.reads[-1] == ('/next', 'description')
            assert next_result.complete and set(next_result.positive) == {IP_B}
