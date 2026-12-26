"""Synthetic DNS only: observed A sets are evidence, never implicit managed IPs."""
import json
from types import SimpleNamespace

import pytest

import http_api_handlers as legacy
from a_decoder import A_DECODE_METHODS, create_custom_a_decoder
from dns_monitor import restore_current_results
from history_manager import load_history_files, persist_history_entry
from http_api.read_source import build_read_views, capture_read_inputs
from http_api.relationship_scoring import _compare_features
from models import DomainSpec, Snapshot
from monitor import collect, engine
from monitor.runtime_state import get_state_version
from test_background_read_http import request as http_request
from test_domain_precheck_service import run_precheck as run_precheck
from test_ip_history import read_rows
from test_raw_history_retry import entries
from test_stage3_core_runtime import app_factory, rows


NAME = 'evidence.test'
SERVER = 'fixture'
SPEC = DomainSpec(NAME, a_decode='2byte_swap')


@pytest.fixture
def answer(monkeypatch):
    source = SimpleNamespace(values=['192.0.2.2', '192.0.2.1', '192.0.2.2'], ts=100, status='ok')

    def query(server, name, *, rtype, with_meta, **kwargs):
        assert (server, name, rtype, with_meta) == (SERVER, NAME, 'A', True)
        return {'values': list(source.values), 'status': source.status}

    monkeypatch.setattr(collect, 'query_dns', query)
    monkeypatch.setattr(legacy, 'query_dns', query)
    monkeypatch.setattr(collect, 'time', SimpleNamespace(time=lambda: source.ts))
    return source


def test_collector_preserves_precheck_evidence_across_restart(answer, run_precheck, tmp_path):
    result = run_precheck()({'domain': NAME, 'servers': [SERVER], 'type': 'A',
                             'a_decode': SPEC.a_decode, 'include_vt': False}).response
    observed = collect.collect_snapshot(SPEC, SERVER)
    assert observed.query.values == answer.values
    snap = observed.snapshot
    assert snap is not None
    assert snap.values == result['managed_ips'] == ['2.1.192.0', '2.2.192.0']
    assert snap.managed_ips() == set(snap.values) and snap.decoded_ips == []
    saved = snap.to_dict()
    assert persist_history_entry(tmp_path, NAME, {'current': {SERVER: saved}, 'events': []})
    history = load_history_files(tmp_path)
    restored = restore_current_results(history)[NAME][SERVER]
    assert restored['raw_a_values'] == result['resolved_ips'] == ['192.0.2.1', '192.0.2.2']
    assert restored['raw_a_ts'] == restored['ts'] == answer.ts
    assert Snapshot.from_legacy(restored).to_dict() == restored == saved
    restored['raw_a_values'].clear()
    assert history[NAME]['current'][SERVER]['raw_a_values'] == result['resolved_ips']


@pytest.mark.parametrize('count', [0, 256, 257])
def test_raw_limit_is_all_or_none_without_truncating_managed_answers(answer, count):
    answer.values = [f'192.0.{i // 256}.{i % 256}' for i in range(count)]
    answer.status = 'ok' if count else 'nodata'
    saved = collect.collect_snapshot(SPEC, SERVER).snapshot.to_dict()
    assert len(saved['values']) == count
    assert saved['raw_a_ts'] == answer.ts
    if count <= 256:
        assert saved['raw_a_values'] == sorted(answer.values)
        assert 'raw_a_omitted' not in saved
    else:
        assert 'raw_a_values' not in saved
        assert saved['raw_a_omitted'] is True and saved['raw_a_count'] == 257
    assert Snapshot.from_legacy(saved).to_dict() == saved


def test_plain_and_unretained_answers_are_not_reinterpreted(answer):
    plain = collect.collect_snapshot(DomainSpec(NAME), SERVER).snapshot.to_dict()
    assert plain['values'] == answer.values
    old = Snapshot.from_legacy(dict(plain, a_decode=SPEC.a_decode)).to_dict()
    for snapshot in (plain, old):
        assert not any(key.startswith('raw_a_') for key in snapshot)
    answer.status = 'error'
    assert collect.collect_snapshot(SPEC, SERVER).snapshot is None


def test_previous_a_evidence_survives_record_type_change(answer, tmp_path, monkeypatch):
    # The DNS target keeps its storage name. The event type describes the new side.
    current, history = {}, {}
    args = dict(servers=[SERVER], current_results=current, history=history,
                history_dir=str(tmp_path), query_fail_counts={})
    engine.run_domain_cycle(domain=SPEC, **args)
    monkeypatch.setattr(collect, 'query_dns', lambda *a, **kw: {'status': 'ok', 'values': ['2001:db8::1']})
    engine.run_domain_cycle(domain=DomainSpec(NAME, type='AAAA'), **args)
    saved = load_history_files(tmp_path)
    assert restore_current_results(saved) == current
    event, = saved[NAME]['events']
    assert event['type'] == 'AAAA' and event['old']['raw_a_values'] == sorted(set(answer.values))
    assert 'raw_a_values' not in event['new']


@pytest.fixture
def custom(monkeypatch, answer):
    method = 'fixture_subset'
    decoder = create_custom_a_decoder([
        {'op': 'regex', 'pattern': r'^(192\.0\.2\.(?:9|10))$'},
        {'op': 'xor32_ipv4', 'key': '1'},
    ])
    assert decoder is not None
    monkeypatch.setitem(A_DECODE_METHODS, method, decoder)
    answer.values = ['192.0.2.9', '192.0.2.1']
    return DomainSpec(NAME, a_decode=method)


def managed_facts(current, history):
    handler = http_request(None, current, history)
    handler._handle_ips({'include_vt': ['0']})
    row, = json.loads(handler.wfile.getvalue())['ips']
    assert row['ip'] == '192.0.2.8'
    peer = {'domains': [NAME], 'decoders': ['A:fixture_subset'], 'change_timestamps': [200]}
    score = _compare_features(row['ip'], '198.51.100.1', {'local_dns': row}, {'local_dns': peer})
    handler = http_request(None, current, history)
    handler._handle_ip_query(row['ip'])
    matches = json.loads(handler.wfile.getvalue())['matches']
    assert [match['type'] for match in matches] == ['current']
    return row, score, len(matches)


def test_only_raw_set_changes_refresh_current_not_alerts_or_managed_facts(answer, custom, tmp_path, monkeypatch):
    current, history, alerts = {}, {}, []
    monkeypatch.setattr(engine, '_ALERT_DEDUPE', {})
    monkeypatch.setattr(engine, 'alert_new_ips', lambda items, **kw: alerts.append(('added', items)))
    monkeypatch.setattr(engine, 'alert_removed_ips', lambda items, **kw: alerts.append(('removed', items)))

    def scan():
        return engine.run_full_cycle(domains_raw=[custom], servers=[SERVER], current_results=current,
                                     history=history, history_dir=str(tmp_path), query_fail_counts={})

    first = scan()
    assert first == {'192.0.2.8': {NAME}}
    before = managed_facts(current, history)
    version = get_state_version()
    answer.ts = 150
    answer.values = ['192.0.2.1', '192.0.2.9', '192.0.2.1']
    assert scan() == first and current[NAME][SERVER]['raw_a_ts'] == 100
    answer.ts = 200
    answer.values = ['192.0.2.9', '192.0.2.3']
    after = scan()
    engine.reconcile_removed_ips(first, after)
    assert current[NAME][SERVER]['raw_a_values'] == sorted(answer.values)
    assert current[NAME][SERVER]['raw_a_ts'] == 200
    assert get_state_version() > version
    assert restore_current_results(load_history_files(tmp_path)) == current
    assert history[NAME]['events'] == []
    assert history[NAME]['meta']['last_changed'] == current[NAME][SERVER]['ts'] == 100
    assert managed_facts(current, history) == before
    assert alerts == [('added', [('192.0.2.8', NAME, 'A')])]


def test_legacy_backfill_and_retention_transitions_only_change_raw_fields(answer, custom, tmp_path):
    old = Snapshot(type='A', values=['192.0.2.8'], ts=10, a_decode=custom.a_decode).to_dict()
    history = {NAME: {'meta': {'last_changed': 10}, 'current': {SERVER: old}, 'events': []}}
    current = restore_current_results(history)

    def cycle(ts, values):
        answer.ts, answer.values = ts, values
        engine.run_domain_cycle(domain=custom, servers=[SERVER], current_results=current,
                                history=history, history_dir=str(tmp_path), query_fail_counts={})
        saved = load_history_files(tmp_path)
        assert restore_current_results(saved) == current
        return saved[NAME]['current'][SERVER]

    assert cycle(100, answer.values) == dict(old, raw_a_values=sorted(answer.values), raw_a_ts=100)
    large = ['192.0.2.9'] + [f'198.51.100.{i}' for i in range(256)]
    assert cycle(200, large) == dict(old, raw_a_omitted=True, raw_a_count=257, raw_a_ts=200)
    assert cycle(250, large + ['203.0.113.1']) == dict(old, raw_a_omitted=True, raw_a_count=258, raw_a_ts=250)
    assert cycle(300, ['192.0.2.9']) == dict(old, raw_a_values=['192.0.2.9'], raw_a_ts=300)
    assert not history[NAME]['events'] and history[NAME]['meta']['last_changed'] == 10
    cycle(400, ['192.0.2.10'] + large[1:])
    cycle(500, [])
    first, second = load_history_files(tmp_path)[NAME]['events']
    assert first['old']['raw_a_values'] == ['192.0.2.9'] and first['old']['raw_a_ts'] == 300
    assert first['old']['ts'] == 10 and first['new']['values'] == ['192.0.2.11']
    assert first['new'] == second['old']
    assert first['new']['raw_a_omitted'] is True and first['new']['raw_a_count'] == 257
    assert second['new']['raw_a_values'] == [] and second['new']['raw_a_ts'] == 500


def test_admission_and_json_replay_never_recount_raw_or_managed_ips(answer, custom, tmp_path, monkeypatch):
    def start():
        return app_factory(tmp_path, config={'domains': [{'name': NAME, 'type': 'A', 'a_decode': custom.a_decode}],
            'servers': [SERVER], 'alerts': {'teams_webhook': 'https://teams.invalid/hook'}})

    app = start()
    try:
        def scan():
            return engine.run_domain_cycle(domain=custom, servers=[SERVER], current_results=app.current,
                history=app.history, history_dir=str(tmp_path), query_fail_counts={}, state_repository=app.repo,
                target_lease=app.repo.capture()[NAME])

        assert scan() == [('192.0.2.8', NAME, 'A')]
        # Seal before comparing receipts: orderly shutdown otherwise seals them.
        assert app.delivery.store.seal_cycle(None)['sealed_batches'] == 1
        initial = rows(app, 'receipt')
        assert len(initial) == 1
        answer.ts, answer.values = 200, ['192.0.2.9', '192.0.2.3']
        with monkeypatch.context() as denied:
            denied.setattr(app.repo, 'accept_observation', lambda *a, **kw: False)
            assert scan() == []
        assert app.current[NAME][SERVER]['raw_a_ts'] == 100
        assert read_rows(tmp_path) == [(NAME, '192.0.2.8', 100, 100, 1)]
        with monkeypatch.context() as failure:
            failure.setattr(app.repo, 'commit_history', lambda *a, **kw: False)
            assert scan() == []
        assert entries(tmp_path) and rows(app, 'receipt') == initial
        assert read_rows(tmp_path) == [(NAME, '192.0.2.8', 100, 200, 2)]
    finally:
        app.delivery.stop()
    reopened = start()
    try:
        assert not entries(tmp_path)
        assert reopened.current[NAME][SERVER]['raw_a_ts'] == 200
        assert restore_current_results(load_history_files(tmp_path)) == reopened.current
        assert read_rows(tmp_path) == [(NAME, '192.0.2.8', 100, 200, 2)]
        assert rows(reopened, 'receipt') == initial
    finally:
        reopened.delivery.stop()


@pytest.mark.parametrize('bad', [
    {'raw_a_values': [], 'raw_a_ts': None}, {'raw_a_values': None}, {'raw_a_values': ['not-an-IP']},
    {'raw_a_values': ['192.0.2.1'] * 257}, {'raw_a_omitted': True, 'raw_a_count': 256},
    {'raw_a_omitted': True, 'raw_a_count': 257, 'raw_a_values': []},
])
def test_history_rejects_inconsistent_evidence(tmp_path, bad):
    snapshot = {'type': 'A', 'a_decode': '2byte_swap', 'ts': 10, 'raw_a_ts': 20, **bad}
    assert persist_history_entry(tmp_path, NAME, {'current': {SERVER: snapshot}, 'events': []})
    assert not load_history_files(tmp_path)


def test_documented_raw_evidence_accepts_actual_server_and_history_shapes(answer):
    from jsonschema import Draft202012Validator
    from http_api.openapi import READ_RESPONSES

    observed = collect.collect_snapshot(SPEC, SERVER).snapshot
    assert observed is not None
    snap = observed.to_dict()
    large = {k: v for k, v in snap.items() if k != 'raw_a_values'}
    large.update(raw_a_omitted=True, raw_a_count=257)
    for route in ('/results', '/history'):
        validator = Draft202012Validator(READ_RESPONSES[route])

        def accepted(value):
            servers = {SERVER: value}
            if route == '/history':
                return validator.is_valid({'domain': NAME, 'history': {'current': servers, 'events': []}})
            return validator.is_valid({'results': {NAME: servers}, 'results_agg': {}, 'domain_meta': {}})

        assert accepted(snap) and accepted(large) and accepted(dict(snap, raw_a_values=[]))
        assert accepted({k: v for k, v in snap.items() if not k.startswith('raw_a_')})
        assert not accepted(dict(large, raw_a_count=256))
        assert not accepted(dict(large, raw_a_values=[]))
        assert not accepted(dict(snap, raw_a_ts=False))
        assert not accepted(dict(snap, raw_a_values=['192.0.2.1'] * 257))


def publication(current, history):
    token, captured = capture_read_inputs({}, None, current, history, None)
    views = build_read_views(captured)
    return SimpleNamespace(read=lambda: (views, {'ready': True, 'source_version': token}))


@pytest.mark.parametrize('mode', ['sync', 'background'])
def test_only_server_level_results_and_history_carry_raw_evidence(answer, custom, mode):
    snap = collect.collect_snapshot(custom, SERVER).snapshot.to_dict()
    snap['ts'] = 10
    omitted = dict(snap, raw_a_omitted=True, raw_a_count=257)
    del omitted['raw_a_values']
    current = {NAME: {SERVER: snap, 'large': omitted}}
    history = {NAME: {'current': current[NAME], 'events': []}}
    model = publication(current, history)
    for raw in ('0', '1'):
        handler = http_request(model, current, history)
        handler._handle_results({'include_raw': [raw], 'read_mode': [mode]})
        assert handler.status == 200
        result = json.loads(handler.wfile.getvalue())
        aggregate = result['results_agg'][NAME]
        assert aggregate['values'] == ['192.0.2.8'] and aggregate['ts'] == 10
        assert 'raw_a_' not in json.dumps(aggregate)
        if raw == '1':
            assert result['results'] == current
        else:
            assert 'results' not in result and 'raw_a_' not in json.dumps(result)
    handler = http_request(model, current, history)
    handler._handle_history(NAME)
    assert json.loads(handler.wfile.getvalue())['history']['current'] == current[NAME]


@pytest.mark.parametrize('mode', ['sync', 'background'])
def test_transformed_role_does_not_displace_independent_plain_observation(answer, custom, mode):
    snap = collect.collect_snapshot(custom, SERVER).snapshot.to_dict()
    plain = Snapshot(type='A', values=['192.0.2.1', '192.0.2.8'], ts=50).to_dict()
    current = {NAME: {SERVER: snap, 'other': plain}}
    model = publication(current, {})
    handler = http_request(model, current)
    handler._handle_domain_analysis({'include_vt': ['0'], 'read_mode': [mode]})
    row, = json.loads(handler.wfile.getvalue())['domains']
    assert row['resolved_ips'] == plain['values']
    assert row['decoded_ips'] == snap['values']
    assert [(i['ip'], i['role']) for i in row['ip_rows']] == [
        ('192.0.2.1', 'resolved'), ('192.0.2.8', 'resolved'), ('192.0.2.8', 'decoded')]
    handler = http_request(model, current)
    handler._handle_ips({'include_vt': ['0'], 'read_mode': [mode]})
    managed, independent = json.loads(handler.wfile.getvalue())['ips']
    assert managed['decoders'] == ['A:fixture_subset'] and managed['count'] == 2
    assert independent['decoders'] == [] and independent['count'] == 1
    handler = http_request(model, current)
    handler._handle_ip_query('192.0.2.9')
    assert json.loads(handler.wfile.getvalue())['matches'] == []


def test_prepared_limit_counts_original_sets_without_charging_aggregate(answer, custom):
    answer.values = [f'192.0.2.{i}' for i in range(256)]
    snap = collect.collect_snapshot(custom, SERVER).snapshot.to_dict()
    model = publication({NAME: {f'dns-{i}': snap for i in range(350)}}, {})
    for raw, expected in (('0', 200), ('1', 422)):
        handler = http_request(model)
        handler._handle_results({'include_raw': [raw], 'read_mode': ['background']})
        assert len(handler.wfile.getvalue()) <= 1024 * 1024
        assert handler.status == expected


@pytest.mark.parametrize('mode', ['inline', 'prepare'])
@pytest.mark.parametrize('method', [{}, {'a_decode': 'none'}, {'a_decode': 'xor32_ipv4'}])
def test_key_implied_decoder_matches_collector_before_vt(run_precheck, monkeypatch, answer, mode, method):
    run = run_precheck()
    answer.values = ['192.0.2.9']
    calls = []
    monkeypatch.setattr(legacy, '_is_global_external_lookup_ip', lambda ip: True)
    monkeypatch.setattr(legacy, 'get_ip_report', lambda ip: calls.append(ip) or {'asn': 1})
    monkeypatch.setattr(legacy, 'begin_cache_batch', lambda: None)
    monkeypatch.setattr(legacy, 'end_cache_batch', lambda **kw: None)
    result = run({'domain': NAME, 'type': 'A', 'servers': [SERVER], 'a_xor_key': '1',
                  'include_vt': True, 'vt_mode': mode, **method}).response
    snapshot = collect.collect_snapshot(DomainSpec(**result['domain_object']), SERVER).snapshot
    assert snapshot is not None and snapshot.raw_a_values == result['resolved_ips'] == answer.values
    assert snapshot.values == ['192.0.2.8']
    assert (calls if mode == 'inline' else result['vt_plan']['ips']) == snapshot.values
    assert result['managed_ips'] == snapshot.values


@pytest.mark.parametrize('mode', ['inline', 'prepare'])
@pytest.mark.parametrize('method', ['fixture_subset', 'none'])
def test_precheck_shows_raw_but_excludes_raw_only_from_selected_and_candidate_vt(
        run_precheck, monkeypatch, answer, custom, mode, method):
    run = run_precheck()
    calls, classified = [], []
    raw, overlap, managed, candidate = '192.0.2.1', '192.0.2.8', '192.0.2.9', '198.51.100.3'
    answer.values = [raw, overlap, managed]  # .9 decodes to .8, also present in the response.
    monkeypatch.setattr(legacy, 'query_dns', lambda *a, **kw: ['text'] if kw['rtype'] == 'TXT' else answer.values)
    monkeypatch.setattr(legacy, 'decode_txt_hidden_ips', lambda *a, **kw: [])
    monkeypatch.setattr(legacy, 'analyze_domain_decoding', lambda *a: {'analysis': {
        'candidate': {'score': 10, 'ips': [raw, candidate]}}})
    # Make reserved test IPs eligible locally so network policy cannot mask provenance bugs.
    monkeypatch.setattr(legacy, '_is_global_external_lookup_ip', lambda ip: classified.append(ip) or True)
    monkeypatch.setattr(legacy, 'get_ip_report', lambda ip: calls.append(ip) or {'asn': 1})
    monkeypatch.setattr(legacy, 'begin_cache_batch', lambda: None)
    monkeypatch.setattr(legacy, 'end_cache_batch', lambda **kw: None)
    result = run({'domain': NAME, 'type': 'AUTO', 'servers': [SERVER], 'a_decode': method,
                  'include_vt': True, 'vt_mode': mode, 'analyze_decoders': True, 'vt_lookup_budget': 1}).response
    assert result['selected_type'] == 'A' and result['resolved_ips'] == answer.values
    assert result['by_server'][1]['values'] == answer.values
    selected = result['managed_ips']
    assert selected == (answer.values if method == 'none' else [overlap])
    excluded = set(answer.values) - set(selected)
    assert not excluded.intersection(classified)
    if mode == 'inline':
        assert calls == selected + [raw if method == 'none' else candidate]
        assert all((row['vt'] is None) == (row['ip'] in excluded) for row in result['ip_rows'])
    else:
        plan = result['vt_plan']
        assert not calls and plan['status'] == 'ready'
        assert set(selected + [candidate]) <= set(plan['ips']) and not excluded.intersection(plan['ips'])
        assert plan['candidates'] and '_vt_ips' not in json.dumps(result)
        for cohort in plan['candidates']:
            assert not excluded.intersection(cohort['ips']) and cohort['ip_count'] == len(cohort['ips'])
