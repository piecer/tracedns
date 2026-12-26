"""Synthetic configured DNS views only. No live resolver calls."""
import json
import re
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from urllib.parse import quote
from unittest.mock import Mock

import pytest

import dns_monitor
from history_manager import history_file_path, load_history_files, persist_history_entry
from http_api.config_post import handle_config_post
from monitor.config_service import ConfigError, ConfigService
from tests.test_config_revision import context, request
from tests.test_stage2_force import admit, context as force_context, execute
from test_http_auth_integration import app as http_app
from test_lookup_liveness import background_scan, owned_app, owned_scan
from test_stage3_core_runtime import rows


SERVERS = ['192.0.2.1', '192.0.2.2', '192.0.2.3']
A = dict(name='app.example', type='A', resolver_group_id='west', resolver_servers=SERVERS[:1])
TXT = dict(A, type='TXT')
AAAA = dict(A, type='AAAA', resolver_group_id='east', resolver_servers=SERVERS[1:])
app = http_app


def test_documented_view_requests_on_versioned_routes(app):
    doc = (Path(__file__).resolve().parents[1] / 'docs' / 'DNS_VIEWS.md').read_text(encoding='utf-8')
    update, force = [json.loads(s) for s in re.findall(r'```json\n(.*?)\n```', doc, re.S)]
    _, client, _ = app
    assert client.login()[0] == 200
    code, before = client.call('GET', '/api/v1/config')
    assert code == 200
    code, setup = client.call('PATCH', '/api/v1/config', {
        'revision': before['revision'], 'servers': SERVERS[:2], 'domains': update['domains'][:1]})
    assert code == 200
    update['revision'] = setup['revision']
    code, saved = client.call('PATCH', '/api/v1/config', update)
    assert code == 200 and saved['config']['domains'] == update['domains']
    assert 'dns_view_revisions' not in saved['config']
    assert 'dns_view_revisions' not in client.call('GET', '/api/v1/config')[1]
    assert client.call('POST', '/api/v1/resolve', dict(force, servers=SERVERS[:2]))[0] == 400
    assert client.call('POST', '/api/v1/resolve', force)[0] == 200
    label = 'app.example [DNS:TXT:west]'
    code, result = client.call('GET', '/api/v1/domains')
    assert code == 200 and label in {d['name'] for d in result['domains']}
    path = '/api/v1/history?domain=' + quote(label)
    assert path in doc
    code, result = client.call('GET', path)
    assert code == 200 and result['domain'] == label
    assert not {'dns_view_servers', 'dns_view_revision'} & result['history']['meta'].keys()


@pytest.mark.parametrize('invalid', [
    *[{k: v for k, v in A.items() if k != field} for field in A],
    *[dict(A, resolver_group_id=value) for value in (None, 1, '', ' west', 'a|b', 'a\n', '한', 'a' * 33)],
    *[dict(A, resolver_servers=value) for value in (
        None, [], SERVERS[0], [True], [{}], [''], [SERVERS[0], ''], SERVERS[:1] * 2,
        [SERVERS[0], '192.0.2.99'], [SERVERS[0] + ' '])],
    *[dict(A, type=value) for value in (None, 'MX', 'ENS', 'SNS', 'DHT', 'RPC')],
    *[dict(A, name=name) for name in ('', None, '*.example', 'app.example [DNS:A:east]', 'a.' * 120 + 'test')],
    dict(A, resolver_servers=SERVERS[1:]),  # duplicate that normalization would drop
    dict(TXT, resolver_servers=SERVERS[1:]),  # one id cannot describe different memberships
    'app.example [DNS:A:west]',  # legacy storage label collision
])
def test_dns_view_config_rejects_raw_row_before_normalization_or_publication(tmp_path, invalid):
    ctx = context(domains=[A], servers=SERVERS)
    ctx.config_path = str(tmp_path / 'config')
    req = request({'revision': 0, 'domains': [A, invalid]})
    handle_config_post(ctx, req)
    assert req.status == 400
    assert ctx.shared_config['domains'] == [A] and '_config_revision' not in ctx.shared_config
    assert not (tmp_path / 'config').exists()
    with pytest.raises(ConfigError):
        ConfigService(dict(domains=[A, invalid], servers=SERVERS), None, '').initialize_decoders()


def test_dns_view_validates_partial_server_edits_and_detaches_membership(tmp_path):
    path = tmp_path / 'config'
    service = ConfigService(dict(servers=SERVERS), None, str(path))
    submitted = [dict(A, resolver_servers=SERVERS[:2]), dict(TXT, resolver_servers=SERVERS[1::-1]), AAAA]
    snapshot = service.commit('config', {'domains': submitted}, expected_revision=0)['config']
    assert snapshot['domains'] == submitted
    assert set(snapshot['domain_metadata']) == {
        'app.example|DNS|A|west', 'app.example|DNS|TXT|west', 'app.example|DNS|AAAA|east'}
    submitted[0]['resolver_servers'].clear()
    original = path.read_bytes()
    for servers in [[], SERVERS[1:], [*SERVERS, None], [True], '192.0.2.1']:
        with pytest.raises(ConfigError):
            service.commit('config', {'servers': servers}, expected_revision=1)
        assert path.read_bytes() == original and service.snapshot() == snapshot
    updated = service.commit('config', {'servers': SERVERS[:1], 'domains': [A]}, expected_revision=1)
    assert updated['config']['domains'] == [A]
    assert json.loads(path.read_bytes()) == updated['config']


@pytest.mark.parametrize('patch', [
    {}, {'servers': None}, {'servers': '8.8.8.8'}, {'servers': [None]}, {'servers': []},
    {'servers': SERVERS}, {'servers': SERVERS, 'domains': [dict(A, resolver_servers=[])]},
    {'servers': SERVERS, 'domains': [dict(name=A['name'], type='A', resolver_group_id='west')]},
])
def test_dns_view_saved_config_never_uses_cli_defaults_or_starts_cleanup(tmp_path, monkeypatch, patch):
    path = tmp_path / 'config'
    # A default server is not an explicit approval in a file without servers.
    saved = {'domains': [dict(A, resolver_servers=['8.8.8.8'])], **patch}
    path.write_text(json.dumps(saved))
    monkeypatch.setattr('sys.argv', ['dns_monitor.py', '--config', str(path)])
    monkeypatch.setattr('security.startup.open_security', lambda args: Mock())
    monkeypatch.setattr(dns_monitor, 'ensure_history_dir', lambda *_: pytest.fail('startup reached history'))
    with pytest.raises(SystemExit) as stopped:
        dns_monitor.main()
    assert stopped.value.code == 2 and json.loads(path.read_bytes()) == saved


@pytest.mark.parametrize('bad', [[], {'west': False}, {'west': -1}, {'west': 2}])
def test_view_revisions_are_bounded_by_the_committed_config_and_not_writable(bad):
    cfg = dict(domains=[A], servers=SERVERS, config_revision=1)
    with pytest.raises(ConfigError):
        ConfigService(dict(cfg, dns_view_revisions=bad), None, '').initialize_decoders()
    with pytest.raises(ConfigError):
        ConfigService(cfg, None, '').commit('config', {'dns_view_revisions': {'west': 0}}, expected_revision=1)


@pytest.mark.parametrize('body', [
    {'domains': [dict(A, resolver_group_id='missing')]},
    {'domains': [dict(A, resolver_servers=SERVERS)]},
    {'domains': [A, dict(A, resolver_servers=[])]},
    {'domains': [dict(name=A['name'], resolver_group_id='west')]},
    {'domains': [A], 'servers': []},
    {'domains': [A], 'servers': SERVERS[:2]},
    {'domains': [A], 'servers': [SERVERS[0], None]},
    {'domains': [A, AAAA], 'servers': SERVERS[1:]},
    {'domain': A['name'], 'resolver_group_id': 'west'},
])
def test_force_cannot_redefine_or_widen_a_view(tmp_path, body):
    ctx = force_context(tmp_path, [A['name'], A, AAAA], SERVERS)
    handler = admit(ctx, body)
    assert handler.status == 400 and not ctx.shared_config.get('_force_resolve_queue')
    handler.security_store.audit.assert_not_called()


def test_force_rejects_broken_saved_membership_before_queue():
    ctx = context(domains=[dict(A, resolver_servers=[*SERVERS, '192.0.2.99'])], servers=SERVERS)
    assert admit(ctx, {'domains': [A]}).status == 400
    assert not ctx.shared_config.get('_force_resolve_queue')


def test_partial_missing_group_is_not_a_valid_scheduled_subset(tmp_path, monkeypatch):
    from monitor.engine import run_full_cycle
    from monitor.targets import active_target_projection

    query = Mock(return_value={'status': 'ok', 'values': []})
    monkeypatch.setattr('monitor.collect.query_dns', query)
    result = run_full_cycle(domains_raw=[AAAA], servers=SERVERS[:2], current_results={},
                            history={}, history_dir=str(tmp_path), query_fail_counts={})
    query.assert_not_called()
    assert not result.complete
    assert active_target_projection([AAAA], SERVERS[:2]) == {'app.example [DNS:AAAA:east]': set()}


def test_precheck_fails_closed_before_any_fallback(monkeypatch):
    import http_api_handlers
    from http_api.domain_precheck import handle_domain_precheck
    from tests.test_domain_precheck_service import Request, explicit_dependencies

    query = Mock(return_value={'status': 'ok', 'values': []})
    monkeypatch.setattr(http_api_handlers, 'query_dns', query)
    precheck = Request({'domain': A['name'], 'type': 'A', 'resolver_group_id': 'west', 'include_vt': False})
    handle_domain_precheck(precheck, {}, context().config_lock, explicit_dependencies())
    assert precheck.status == 400
    query.assert_not_called()


def test_scheduled_and_forced_lookups_use_only_bound_providers(tmp_path, monkeypatch):
    from monitor.scheduler import MonitorScheduler

    app = owned_app(tmp_path, domains=[A, TXT, AAAA], servers=SERVERS)
    ctx = SimpleNamespace(shared_config=app.cfg.raw, state_repository=app.repo,
                          config_lock=app.cfg.lock, max_body_bytes=10000)
    scheduler = MonitorScheduler(app.cfg)
    calls = []

    def query(server, name, *, rtype, **_):
        calls.append((name, rtype, server))
        return {'status': 'nxdomain' if rtype == 'TXT' else 'ok', 'values': []}

    monkeypatch.setattr('monitor.collect.query_dns', query)
    try:
        full = scheduler.next_scan(block=False)
        result = owned_scan(app)
        assert result.complete and app.delivery.complete(full, result)
        scheduler.completed(full, accepted=True)
        assert sorted(calls) == sorted((row['name'], row['type'], s)
                                       for row in (A, TXT, AAAA) for s in row['resolver_servers'])
        assert app.history['app.example [DNS:TXT:west]']['meta']['nxdomain_active']
        assert not app.history['app.example [DNS:A:west]']['meta'].get('nxdomain_active')
        assert app.history['app.example [DNS:AAAA:east]']['meta']['dns_cycle_total'] == 2
        assert admit(ctx, {'domain': A['name']}).status == 400
        for body, expected in [
            ({'domains': [dict(name='APP.EXAMPLE.', type='txt', resolver_group_id='west')]}, [('TXT', SERVERS[0])]),
            ({'domains': [AAAA], 'servers': SERVERS[2:]}, [('AAAA', SERVERS[2])]),
            ({'domains': [A, AAAA]}, [('A', SERVERS[0]), ('AAAA', SERVERS[1]), ('AAAA', SERVERS[2])]),
        ]:
            calls.clear()
            assert admit(ctx, body).status == 200
            snap = scheduler.next_scan(block=False)
            assert snap.force_req is not None
            forced = owned_scan(app, force_req=snap.force_req)
            assert app.delivery.complete(snap, forced)
            assert sorted(calls) == [(A['name'], kind, server) for kind, server in expected]
    finally:
        app.lookup.stop()
        app.delivery.stop()


def test_force_compatibility_path_does_not_expand_subset(tmp_path, monkeypatch):
    ctx = force_context(tmp_path, [A, AAAA], SERVERS)
    query = Mock(return_value={'status': 'nxdomain', 'values': []})
    monkeypatch.setattr('monitor.collect.query_dns', query)
    assert admit(ctx, {'domains': [AAAA], 'servers': SERVERS[1:2]}).status == 200
    execute(ctx, ctx.shared_config['_force_resolve_queue'][0])
    query.assert_called_once_with(SERVERS[1], A['name'], rtype='AAAA', with_meta=True)
    meta = ctx.state_repository.history['app.example [DNS:AAAA:east]']['meta']
    assert not meta.get('nxdomain_active')  # only one member voted


def test_direct_cycle_and_helper_force_cannot_bypass_bound_servers(tmp_path, monkeypatch):
    from monitor.engine import run_domain_cycle, run_full_cycle
    from monitor.repository import normalized_domain_specs

    query = Mock(return_value={'status': 'ok', 'values': []})
    monkeypatch.setattr('monitor.collect.query_dns', query)
    args = dict(servers=SERVERS, current_results={}, history={}, history_dir=str(tmp_path), query_fail_counts={})
    spec, = normalized_domain_specs([A])
    run_domain_cycle(domain=spec, **args)
    assert [call.args[0] for call in query.call_args_list] == SERVERS[:1]
    query.reset_mock()
    run_full_cycle(domains_raw=[A], force_req={'domains': [dict(A, resolver_servers=SERVERS)]}, **args)
    assert [call.args[0] for call in query.call_args_list] == SERVERS[:1]


@pytest.mark.parametrize('reverse', [True, False])
def test_storage_label_cannot_be_reassigned_between_legacy_and_view(tmp_path, reverse):
    legacy = 'app.example [DNS:A:west]'
    old, new = (legacy, A) if reverse else (A, legacy)
    service = ConfigService(dict(servers=SERVERS, domains=[old]), None, str(tmp_path / 'config'))
    with pytest.raises(ConfigError):
        service.commit('config', {'domains': [new]}, expected_revision=0)
    assert service.snapshot()['domains'] == [old]
    assert not (tmp_path / 'config').exists()


def test_domains_without_observations_never_inherit_plain_sibling_state(tmp_path):
    from http_server import make_handler

    current = {'app.example': {SERVERS[0]: {'type': 'A', 'values': ['192.0.2.20'], 'ts': 123}}}
    history = {'app.example': {'meta': {'nxdomain_active': True, 'nxdomain_since': 456}}}
    cfg = context(domains=['app.example', TXT], servers=SERVERS)
    handler = object.__new__(make_handler(cfg.shared_config, cfg.config_lock, '', str(tmp_path), current, history))
    handler._send_json = Mock()
    handler._handle_domains()
    result = {row['name']: row for row in handler._send_json.call_args.args[0]['domains']}
    assert result['app.example']['samples'] == ['192.0.2.20']
    view = result['app.example [DNS:TXT:west]']
    assert not view['nxdomain_active'] and not view['resolving'] and not view['samples']


def test_view_rebind_restart_filters_old_votes_and_lifecycle_but_preserves_history(tmp_path, monkeypatch):
    from monitor.repository import MonitorStateRepository
    from monitor.stores import ConfigStore

    app = owned_app(tmp_path, domains=[A, AAAA], servers=SERVERS)
    key = 'app.example [DNS:A:west]'
    sibling = 'app.example [DNS:AAAA:east]'
    answer = {'status': 'ok', 'values': ['192.0.2.20']}
    monkeypatch.setattr('monitor.collect.query_dns', lambda *a, **kw: answer if kw['rtype'] == 'A'
                        else {'status': 'ok', 'values': ['2001:db8::1']})
    try:
        assert owned_scan(app).complete
        answer.update(status='nxdomain', values=[])
        assert owned_scan(app).complete
        assert app.history[key]['meta']['nxdomain_active']
        events = list(app.history[key]['events'])
        sibling_raw = Path(history_file_path(tmp_path, sibling)).read_bytes()
        assert events and set(app.current[key]) == {SERVERS[0]}
        changed = [dict(A, resolver_servers=SERVERS[1:2]), AAAA]
        app.service.commit('config', {'domains': changed}, expected_revision=0)
        assert not app.current[key] and not app.history[key]['meta'].get('nxdomain_active')
        assert app.history[key]['events'] == events
    finally:
        app.lookup.stop()
        app.delivery.stop()

    # Restart between configuration publication and the first new answer.
    cfg = json.loads((tmp_path / 'config').read_bytes())
    history = load_history_files(tmp_path)
    current = dns_monitor.restore_current_results(history)
    repo = MonitorStateRepository(current, history, str(tmp_path), cfg['domains'], startup=True)
    store = ConfigStore(cfg, context().config_lock, repo)
    assert store.snapshot().domains == changed
    assert not current[key] and not history[key]['meta'].get('nxdomain_active')
    assert history[key]['events'] == events and set(current[sibling]) == set(SERVERS[1:])
    assert Path(history_file_path(tmp_path, sibling)).read_bytes() == sibling_raw


def _startup(monkeypatch, path, check, *cli):
    """Use real startup, recovery and teardown; stop before opening a socket."""
    class Checked(Exception):
        pass

    def inspect(*args, config_service, state_repository, **kwargs):
        repo = state_repository
        check(SimpleNamespace(service=config_service, repo=repo, current=repo.current, history=repo.history,
                              cfg=repo.delivery_runtime.config, lookup=repo.lookup_runtime))
        raise Checked

    monkeypatch.setattr('sys.argv', ['dns_monitor.py', '--config', str(path), *cli])
    monkeypatch.setattr('security.startup.open_security', lambda args: Mock())
    monkeypatch.setattr(dns_monitor, 'make_handler', inspect)
    with pytest.raises(Checked):
        dns_monitor.main()


def _config_request(app, role, **fields):
    ctx = context()
    ctx.shared_config, ctx.config_lock, ctx.config_service = app.cfg.raw, app.cfg.lock, app.service
    req = request(dict(revision=app.service.snapshot()['config_revision'], **fields), role=role)
    handle_config_post(ctx, req)
    assert 'dns_view_revisions' not in req.wfile.getvalue().decode()
    return req.status


@pytest.mark.parametrize('unrelated_save', [False, True])
def test_implicit_servers_never_grant_views_even_after_save_and_restart(tmp_path, monkeypatch, unrelated_save):
    path = tmp_path / 'config'
    legacy = ['legacy.example']
    path.write_text(json.dumps({'domains': legacy}))
    defaults = ['8.8.8.8', '1.1.1.1']
    view = dict(A, resolver_servers=defaults[:1])

    def save(app):
        assert _config_request(app, 'admin', interval=42) == 200
        assert _config_request(app, 'operator', domains=legacy) == 200
        app.service.commit('settings', {'alerts': {}}, expected_revision=2)
        assert app.cfg.snapshot().servers == defaults

    def check(app):
        assert app.cfg.snapshot().servers == defaults  # legacy DNS still uses the defaults
        before = path.read_bytes()
        with monkeypatch.context() as patch:
            patch.setattr('config_manager.write_config', Mock(side_effect=OSError))
            assert _config_request(app, 'admin', servers=defaults) == 500
        assert _config_request(app, 'operator', domains=[view]) == 400
        assert path.read_bytes() == before and app.cfg.snapshot().domains[0]['name'] == legacy[0]
        assert 'servers' not in json.loads(before)
        assert _config_request(app, 'admin', servers=defaults) == 200
        assert _config_request(app, 'operator', domains=[view]) == 200

    def approved(app):
        assert app.cfg.snapshot().domains == [view]
        assert _config_request(app, 'operator', domains=[view]) == 200
        assert json.loads(path.read_bytes())['servers'] == defaults
        assert not any(k.startswith('_') for k in json.loads(path.read_bytes()))

    if unrelated_save:
        _startup(monkeypatch, path, save)
    _startup(monkeypatch, path, check)
    _startup(monkeypatch, path, approved)


def test_explicit_cli_servers_can_authorize_a_view_across_restart(tmp_path, monkeypatch):
    path = tmp_path / 'config'
    view = dict(A, resolver_servers=['8.8.8.8'])

    def approve(app):
        assert _config_request(app, 'operator', domains=[view]) == 200
        assert json.loads(path.read_bytes())['servers'] == view['resolver_servers']

    _startup(monkeypatch, path, approve, '--servers', '8.8.8.8')
    _startup(monkeypatch, path, approve)


@pytest.mark.parametrize('offline', [False, True])
def test_unscanned_membership_round_trip_cannot_revive_votes_on_restart(tmp_path, monkeypatch, offline):
    path = tmp_path / 'config'
    path.write_text(json.dumps({'domains': [A, AAAA], 'servers': SERVERS}))
    key = 'app.example [DNS:A:west]'
    sibling = 'app.example [DNS:AAAA:east]'
    sibling_path = Path(history_file_path(str(path) + '.history', sibling))
    before = {}
    answer = {'status': 'ok', 'values': ['192.0.2.20']}
    monkeypatch.setattr('monitor.collect.query_dns', lambda *a, **kw: answer if kw['rtype'] == 'A'
                        else {'status': 'nxdomain', 'values': []})

    def rebind(service):
        changed = dict(A, resolver_servers=SERVERS[1:2])
        service.commit('config', {'domains': [changed, AAAA]}, expected_revision=0)
        service.commit('config', {'domains': [A, AAAA]}, expected_revision=1)
        service.commit('config', {'interval': 7}, expected_revision=2)

    def observe(app):
        assert owned_scan(app).complete
        answer.update(status='nxdomain', values=[])
        # In the offline case leave the final NXDOMAIN in the real retry
        # journal, not the canonical file. Neither is a new lifetime's vote.
        def save(directory, name, entry, **kwargs):
            if name == key and entry['meta'].get('nxdomain_active'):
                return 'failed'
            return persist_history_entry(directory, name, entry, **kwargs)

        with monkeypatch.context() as patch:
            if offline:
                patch.setattr('monitor.engine.persist_history_entry', save)
            assert owned_scan(app).complete
        if offline:
            assert list(sibling_path.parent.glob('.raw-history-v1/*.rec'))
            assert not load_history_files(sibling_path.parent)[key]['meta'].get('nxdomain_active')
        assert app.history[key]['meta']['nxdomain_active'] and app.current[key]
        assert app.history[sibling]['meta']['nxdomain_active'] and app.current[sibling]
        before.update(events=list(app.history[key]['events']), sibling=sibling_path.read_bytes())
        assert before['events']
        if not offline:
            rebind(app.service)

    def check_restart(app):
        assert not app.current[key]
        assert not app.history[key]['current']
        assert not app.history[key]['meta'].get('nxdomain_active')
        assert 'dns_cycle_total' not in app.history[key]['meta']
        assert app.history[key]['events'] == before['events']
        assert app.history[sibling]['meta']['nxdomain_active']
        assert set(app.current[sibling]) == set(SERVERS[1:])
        assert sibling_path.read_bytes() == before['sibling']
        answer.update(status='ok', values=['192.0.2.21'])
        assert owned_scan(app).complete
        reordered = dict(AAAA, resolver_servers=list(reversed(AAAA['resolver_servers'])))
        assert _config_request(app, 'operator', domains=[A, reordered]) == 200

    def fresh(app):
        assert app.current[key][SERVERS[0]]['values'] == ['192.0.2.21']
        assert app.history[key]['events'] == before['events']
        assert app.history[sibling]['meta']['nxdomain_active']

    _startup(monkeypatch, path, observe)
    if offline:
        rebind(ConfigService(json.loads(path.read_bytes()), None, str(path)))
    _startup(monkeypatch, path, check_restart)
    _startup(monkeypatch, path, fresh)


def test_invalid_view_fields_at_config_root_never_downgrade_to_legacy():
    cfg = context(domains=[A], servers=SERVERS)
    req = request({'revision': 0, 'domains': [A['name']], 'resolver_group_id': 'west'})
    handle_config_post(cfg, req)
    assert req.status == 400 and cfg.shared_config['domains'] == [A]


def test_typed_view_keeps_its_membership_and_empty_selection_is_not_a_fallback():
    from monitor.repository import normalized_domain_specs
    from monitor.targets import providers_for

    west, = normalized_domain_specs([A])
    with pytest.raises(ValueError):
        normalized_domain_specs([west, dict(TXT, resolver_servers=SERVERS[1:])])
    assert providers_for(west, servers=[]) == ()
    assert providers_for(west, servers=SERVERS, selection=[]) == ()


def test_late_and_queued_work_cannot_resurrect_deleted_view_or_cancel_grace(tmp_path, monkeypatch):
    app = owned_app(tmp_path, domains=[A, TXT], servers=SERVERS)
    key = 'app.example [DNS:A:west]'
    sibling = 'app.example [DNS:TXT:west]'
    ctx = SimpleNamespace(shared_config=app.cfg.raw, config_lock=app.cfg.lock,
                          max_body_bytes=10000, state_repository=app.repo)
    ip = '192.0.2.42'
    values = [ip]
    entered, release = Event(), Event()
    delayed = False
    calls = []

    def query(server, name, *, rtype, **_):
        calls.append((rtype, server))
        if rtype == 'TXT':
            return {'status': 'ok', 'values': ['evidence']}
        if delayed:
            entered.set()
            assert release.wait(5)
        return {'status': 'ok', 'values': list(values)}

    monkeypatch.setattr('monitor.collect.query_dns', query)
    thread = None
    try:
        for answers in ([ip], []):
            values[:] = answers
            snap = app.cfg.snapshot()
            result = owned_scan(app)
            assert result.complete and app.delivery.complete(snap, result)
        grace = rows(app, 'grace')
        assert len(grace) == 1 and json.loads(grace[0]['labels']) == [key]
        assert grace[0]['ip'] == ip
        sibling_file = Path(history_file_path(tmp_path, sibling))
        before = sibling_file.read_bytes()
        jobs = []
        for _ in range(2):
            assert admit(ctx, {'domains': [A]}).status == 200
            jobs.append(app.cfg.dequeue_force())
        calls.clear()
        delayed = True
        values.append(ip)
        thread, results, errors = background_scan(app, force_req=jobs[0])
        assert entered.wait(2)
        app.service.commit('config', {'domains': [TXT]}, expected_revision=0)
        assert not Path(history_file_path(tmp_path, key)).exists()
        app.service.commit('config', {'domains': [TXT, A]}, expected_revision=1)
        release.set()
        thread.join(3)
        assert not thread.is_alive() and not errors and not results[0].complete
        assert not owned_scan(app, force_req=jobs[1]).complete
        assert calls == [('A', SERVERS[0])]
        assert not app.current[key] and not Path(history_file_path(tmp_path, key)).exists()
        assert rows(app, 'grace') == grace
        assert sibling_file.read_bytes() == before and set(load_history_files(tmp_path)) == {sibling}
        assert app.current[sibling][SERVERS[0]]['values'] == ['evidence']
    finally:
        release.set()
        if thread is not None:
            thread.join(5)
        app.lookup.stop()
        app.delivery.stop()
