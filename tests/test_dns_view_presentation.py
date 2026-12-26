"""Presentation of saved resolver views without a live DNS or HTTP server."""
import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from history_manager import history_file_path, load_history_files, persist_history_entry
from http_api.basic_handlers import handle_config
from http_api.config_post import handle_config_post
from http_server import make_handler
from monitor.config_service import get_config_service
from monitor.repository import MonitorStateRepository
from tests.test_config_revision import context, request
from tests.test_stage2_force import admit


SERVERS = ['192.0.2.1', '192.0.2.2']
VIEW = dict(name='app.example', type='TXT', resolver_group_id='west', resolver_servers=SERVERS[:1])
LABEL = 'app.example [DNS:TXT:west]'


def domain_rows(ctx, tmp_path):
    handler = object.__new__(make_handler(ctx.shared_config, ctx.config_lock, '', str(tmp_path),
                                          ctx.current_results, ctx.history,
                                          state_repository=ctx.state_repository))
    handler._send_json = Mock()
    handler._handle_domains()
    return handler._send_json.call_args.args[0]['domains']


def test_domains_rebound_view_needs_its_own_observation_not_history_or_sibling(tmp_path):
    plain = VIEW['name']
    ctx = context(domains=[plain, VIEW], servers=SERVERS)
    ctx.state_repository = MonitorStateRepository(ctx.current_results, ctx.history, str(tmp_path), [plain, VIEW])
    ctx.state_repository.configure(ctx.shared_config)
    ctx.current_results[plain] = {SERVERS[1]: {'type': 'A', 'values': ['192.0.2.42'], 'ts': 123}}
    ctx.current_results[LABEL] = {SERVERS[0]: {'type': 'TXT', 'values': ['original'], 'ts': 456}}
    ctx.history[plain] = {'meta': {'nxdomain_active': True, 'nxdomain_since': 789}}
    ctx.history[LABEL]['meta'].update(first_seen=100, last_changed=456)
    before = {r['name']: r for r in domain_rows(ctx, tmp_path)}
    assert before[LABEL]['resolving'] and before[LABEL]['servers'] == SERVERS[:1]

    changed = dict(VIEW, resolver_servers=SERVERS[1:])
    get_config_service(ctx).commit('config', {'domains': [plain, changed]}, expected_revision=0)
    assert ctx.history[LABEL]['meta']['last_changed'] == 456
    assert not ctx.current_results[LABEL]
    after = {r['name']: r for r in domain_rows(ctx, tmp_path)}
    assert after[plain] == before[plain]
    view = after[LABEL]
    assert not view['resolving']
    assert view['servers'] == view['samples'] == []
    assert not view['nxdomain_active'] and view['nxdomain_since'] == 0


@pytest.mark.parametrize('raw, expected', [
    (['app.example,other.example', VIEW], [('app.example', 'A'), ('other.example', 'A'), (LABEL, 'TXT')]),
    (' App.Example. , \r\nother.example\nAPP.EXAMPLE ', [('App.Example', 'A'), ('other.example', 'A')]),
    (VIEW, [(LABEL, 'TXT')]),
])
def test_domains_lists_startup_targets_once_before_any_save(tmp_path, raw, expected):
    ctx = context(domains=raw, servers=SERVERS)
    ctx.state_repository = MonitorStateRepository(ctx.current_results, ctx.history, str(tmp_path), raw)
    ctx.state_repository.configure(ctx.shared_config)
    rows = domain_rows(ctx, tmp_path)
    assert [(r['name'], r['type']) for r in rows] == expected
    assert not any(r['resolving'] for r in rows)


@pytest.mark.parametrize('raw, labels', [
    (['app.example,other.example', VIEW], ['app.example', 'other.example', LABEL]),
    (' App.Example. , \r\nother.example\nAPP.EXAMPLE ', ['App.Example', 'other.example']),
    (VIEW, [LABEL]),
])
def test_startup_config_round_trip_preserves_history_for_list_clients(tmp_path, raw, labels):
    for name in labels:
        assert persist_history_entry(tmp_path, name, [{'ts': 123}])
    files = [Path(history_file_path(tmp_path, name)) for name in labels]
    before = [p.read_bytes() for p in files]
    ctx = context(domains=raw, servers=SERVERS)
    ctx.history = load_history_files(tmp_path)
    ctx.state_repository = MonitorStateRepository(ctx.current_results, ctx.history, str(tmp_path), raw, startup=True)
    ctx.state_repository.configure(ctx.shared_config)
    assert set(ctx.history) == set(labels)
    read = request({})
    handle_config(ctx, read)
    config = json.loads(read.wfile.getvalue())
    # Existing list clients turn each bare string into one editable A row.
    items = config['domains'] if isinstance(config['domains'], list) else []
    rows = [{'name': d, 'type': 'A'} if isinstance(d, str) else d for d in items]
    force = admit(ctx, {'domains': rows})
    write = request({'revision': config['revision'], 'domains': rows})
    handle_config_post(ctx, write)
    assert write.status == 200
    assert set(ctx.history) == set(labels)
    assert [p.read_bytes() for p in files] == before
    assert force.status == 200


def test_config_returns_server_dates_for_underscore_siblings_on_save_and_read():
    ctx = context(domains=[], servers=SERVERS)
    view = dict(VIEW, name='_Dmarc.Example.')
    write = request({'revision': 0, 'domains': [view['name'], view]})
    handle_config_post(ctx, write)
    assert write.status == 200
    dates = ctx.shared_config['domain_metadata']
    assert set(dates) == {'_dmarc.example', '_dmarc.example|DNS|TXT|west'}
    assert json.loads(write.wfile.getvalue())['config']['domain_metadata'] == dates
    read = request({})
    handle_config(ctx, read)
    assert json.loads(read.wfile.getvalue())['domain_metadata'] == dates


def test_only_configured_identities_and_public_date_fields_escape_redaction():
    key = '_dmarc.example|DNS|TXT|west'
    created = '2020-01-01T00:00:00+00:00'
    metadata = {
        key: {'created_at': created, 'updated_at': {'_data': 'PRIVATE'},
              '_private': 'PRIVATE', 'api_key': 'PRIVATE', 'extra': 'PRIVATE'},
        '_unconfigured.example|DNS|TXT|west': {'created_at': 'PRIVATE'},
        '_internal': {'updated_at': 'PRIVATE'},
        'stale.example': {'created_at': 'PRIVATE'},
    }
    ctx = context(domains=dict(VIEW, name='_dmarc.example', _hidden='PRIVATE'), servers=SERVERS,
                  domain_metadata=metadata, alerts={'_private': 'PRIVATE', 'api_key': 'PRIVATE',
                                                    'domain_metadata': {key: {'created_at': 'PRIVATE'}}})
    read = request({})
    handle_config(ctx, read)
    body = read.wfile.getvalue()
    assert json.loads(body)['domain_metadata'] == {key: {'created_at': created}}
    assert b'PRIVATE' not in body
    assert metadata[key]['_private'] == 'PRIVATE'


def test_config_expands_only_strings_without_serializing_private_fields_or_migrating_options():
    ens = {'name': 'node.eth', 'type': 'ENS', 'ens_options': '{"legacy": true}'}
    literal = {'name': 'literal,label', 'type': 'A'}
    ctx = context(domains=['one.example\ntwo.example', ens, literal, [{'_internal': 'PRIVATE'}]])
    read = request({})
    handle_config(ctx, read)
    body = read.wfile.getvalue()
    assert b'PRIVATE' not in body
    assert json.loads(body)['domains'][:4] == ['one.example', 'two.example', ens, literal]
