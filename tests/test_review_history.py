"""Regression coverage at the configuration, history and delivery boundaries."""
import json
import sys
from pathlib import Path

import pytest

import decoder_registry
import dns_monitor
from history_manager import history_file_path, load_history_files, persist_history_entry
from monitor.delivery_runtime import DeliveryRuntime


@pytest.fixture
def startup(tmp_path, monkeypatch):
    """Use production startup through repository configuration, without starting services."""
    class Captured(Exception):
        pass

    path = tmp_path / 'settings.json'
    folder = tmp_path / 'settings.json.history'
    monkeypatch.setattr('security.startup.open_security', lambda _: None)
    registry = decoder_registry.snapshot_registry()
    service_type = dns_monitor.ConfigService
    owner = None

    def service(*args, **kwargs):
        nonlocal owner
        owner = service_type(*args, **kwargs)
        return owner

    def capture(store, *, history_dir):
        raise Captured(store)

    monkeypatch.setattr('monitor.delivery_runtime.DeliveryRuntime', capture)
    monkeypatch.setattr(dns_monitor, 'ConfigService', service)

    def run(*options, capture_service=False, capture_store=False):
        monkeypatch.setattr(sys, 'argv', ['dns_monitor.py', '-c', str(path), *options])
        try:
            dns_monitor.main()
        except Captured as result:
            if capture_store:
                return result.args[0], owner
            return owner if capture_service else result.args[0].state_repository
        pytest.fail('unexpected startup result')

    try:
        yield path, folder, run
    finally:
        decoder_registry.publish(registry)


@pytest.mark.parametrize('bad', ['{', 'null', '[]', '{"domains":null}', '{"domains":[{}]}', 'directory'])
def test_bad_configuration_stops_before_loading_or_cleaning_history(startup, bad, monkeypatch):
    path, folder, run = startup
    if bad == 'directory':
        path.mkdir()
    else:
        path.write_text(bad)
    monkeypatch.setattr(dns_monitor, 'load_history_files', lambda _: pytest.fail('history touched'))
    with pytest.raises(SystemExit) as exc:
        run()
    assert exc.value.code == 2
    assert not folder.exists()


@pytest.mark.parametrize('source', ['subset', 'empty-override', 'missing', 'no-domains', 'saved-deletion'])
def test_only_saved_membership_authorizes_startup_cleanup(startup, source):
    path, folder, run = startup
    cfg = {'domains': ['one.test', 'two.test']}
    for name in cfg['domains']:
        assert persist_history_entry(folder, name, {'events': [{'ts': 9}], 'current': {}})
    previous = Path(history_file_path(folder, 'two.test')).read_bytes()
    options = ()
    if source in ('subset', 'empty-override'):
        path.write_text(json.dumps(cfg))
        options = ('--domains=one.test' if source == 'subset' else '--domains=',)
    elif source == 'no-domains':
        path.write_text('{"interval": 15}')
    elif source == 'saved-deletion':
        path.write_text('{"domains": []}')
    repo = run(*options)
    assert set(repo.history) == ({'one.test'} if source == 'subset' else set())
    assert not repo.existing_lease('two.test')
    assert repo.retry_cleanup() == []
    if source == 'saved-deletion':
        assert not load_history_files(folder)
    else:
        assert Path(history_file_path(folder, 'two.test')).read_bytes() == previous
        path.write_text(json.dumps(cfg))
        assert run().history['two.test']['events'] == [{'ts': 9}]


@pytest.mark.parametrize('initial', [{}, {'domains': ['one.test', 'two.test']}])
def test_unrelated_save_does_not_authorize_cleanup_after_temporary_startup(startup, initial):
    path, folder, run = startup
    assert persist_history_entry(folder, 'two.test', {'events': [{'ts': 9}], 'current': {}})
    path.write_text(json.dumps(initial))
    options = ('--domains=one.test',) if initial else ()
    service = run(*options, capture_service=True)
    result = service.commit('config', {'interval': 90}, expected_revision=0)
    assert result['config']['domains'] == (['one.test'] if initial else [])
    restarted = run()
    saved = json.loads(path.read_text())
    assert saved.get('domains') == initial.get('domains') and saved['interval'] == 90
    assert load_history_files(folder)['two.test']['events'] == [{'ts': 9}]
    assert ('two.test' in restarted.history) == bool(initial)
    # An explicit full-list save, unlike an interval change, replaces membership.
    service = run(*options, capture_service=True)
    service.commit('config', {'domains': []}, expected_revision=1)
    service.commit('config', {'interval': 91}, expected_revision=2)
    assert json.loads(path.read_text())['domains'] == []
    run()
    assert not load_history_files(folder)


def test_temporary_selection_still_checks_persisted_view_membership(startup):
    from monitor.config_service import ConfigError

    path, _, run = startup
    saved = {'servers': ['192.0.2.4'], 'domains': [{'name': 'view.test', 'type': 'A',
             'resolver_group_id': 'east', 'resolver_servers': ['192.0.2.4']}]}
    path.write_text(json.dumps(saved))
    service = run('--domains=one.test', capture_service=True)
    with pytest.raises(ConfigError, match='subset'):
        service.commit('config', {'servers': ['192.0.2.9']}, expected_revision=0)
    assert json.loads(path.read_text()) == saved
    assert service.snapshot()['config_revision'] == 0


def test_temporary_selection_cannot_drop_a_saved_decoder_dependency(startup):
    from monitor.config_service import ConfigError

    path, _, run = startup
    saved = {'domains': [{'name': 'hidden.test', 'type': 'TXT', 'txt_decode': 'used'}],
             'custom_decoders': [{'name': 'used', 'steps': [{'op': 'ascii'}]}]}
    path.write_text(json.dumps(saved))
    service = run('--domains=other.test', capture_service=True)
    with pytest.raises(ConfigError, match='referenced'):
        service.commit('config', {'custom_decoders': []}, expected_revision=0)
    assert json.loads(path.read_text()) == saved


@pytest.mark.parametrize('kind', ['A', 'TXT', 'AAAA', 'CNAME', 'MX', 'NS', 'SRV', 'CAA'])
def test_plain_dns_case_edit_keeps_storage_and_registration_across_restart(tmp_path, kind):
    from monitor.repository import MonitorStateRepository
    from tests.test_stage3_core_runtime import app_factory

    name = 'App.Test'
    dates = {'created_at': '2023-01-01T00:00:00+00:00', 'updated_at': '2023-01-01T00:00:00+00:00'}
    cfg = {'domains': [name], 'servers': ['fake'], 'domain_metadata': {'app.test': dates}}
    current = {name: {'fake': {'values': ['192.0.2.1'], 'ts': 7, 'type': 'A'}}}
    app = app_factory(tmp_path, config=cfg, current=current)
    try:
        app.history[name]['events'] = [{'ts': 7, 'type': 'A', 'values': ['192.0.2.1']}]
        assert persist_history_entry(tmp_path, name, app.history[name])
        path = Path(history_file_path(tmp_path, name))
        before = path.read_bytes()
        lease = app.repo.capture()[name]
        edit = {'name': 'app.TEST.', 'type': kind}
        result = app.service.commit('config', {'domains': [edit]}, expected_revision=0)
        assert path.exists() and path.read_bytes() == before
        assert app.current[name] == lease.current and app.history[name] is lease.history
        assert app.repo.valid(lease) == (kind == 'A')
        assert edit['name'] == 'app.TEST.'
        saved = json.loads((tmp_path / 'config').read_text())
        assert saved['domains'] == result['config']['domains'] == [{'name': name, 'type': kind}]
        assert saved['domain_metadata']['app.test']['created_at'] == dates['created_at']
        restored = load_history_files(tmp_path)
        repo = MonitorStateRepository(dns_monitor.restore_current_results(restored), restored,
                                      str(tmp_path), saved['domains'], startup=True)
        assert repo.capture()[name].history['events'] == lease.history['events']
        app.service.commit('config', {'domains': ['other.test']}, expected_revision=1)
        assert not path.exists() and name not in app.history
    finally:
        app.delivery.stop()


@pytest.mark.parametrize('prior,value', [('AAAA', '2001:db8::8'), ('TXT', '192.0.2.99')])
def test_resend_and_ledger_use_only_matching_provider_types(tmp_path, prior, value):
    from tests.test_stage3_core_runtime import app_factory, rows

    name = 'test.example'
    old = {'type': prior, 'values': [value], 'ts': 7}
    app = app_factory(tmp_path, current={name: {'fake': old}})
    try:
        preview = app.delivery.preview_resend(name, ['teams'], 0, actor_id='actor')
        assert preview['reason'] == 'no_managed_ips', preview
        assert app.delivery.projection()[name]['ips'] == []
        assert not rows(app, 'receipt')
        app.service.commit('config', {'servers': ['fake', 'second']}, expected_revision=0)
        app.current[name]['second'] = {'type': 'A', 'values': ['192.0.2.3'], 'ts': 42}
        fresh = app.delivery.preview_resend(name, ['teams'], 1, actor_id='actor')
        assert fresh['status'] == 'ready' and fresh['ips'] == ['192.0.2.3']
        assert fresh['observed_at'] == 42 and fresh['retained']
        assert app.delivery.projection()[name]['ips'] == fresh['ips']
        assert app.current[name]['fake'] == old
        result = app.delivery.resend_target(fresh['request_id'], actor_id='actor')
        assert result['status'] == 'queued'
        receipt, = rows(app, 'receipt')
        assert json.loads(receipt['payload'])['entries'] == [['192.0.2.3', name, 'A']]
    finally:
        app.delivery.stop()


@pytest.mark.parametrize('keep', [False, True, 'case'])
def test_full_replacement_reconciles_hidden_history_before_restart(startup, monkeypatch, keep):
    from monitor import collect, engine
    from monitor.config_service import ConfigError

    path, folder, run = startup
    name = 'Two.test'
    path.write_text(json.dumps({'domains': ['one.test', name], 'servers': ['fake']}))
    old = {'type': 'A', 'values': ['192.0.2.1'], 'ts': 9}
    event = {'ts': 9, 'type': 'A', 'values': old['values']}
    assert persist_history_entry(folder, name, {'events': [event], 'current': {'fake': old}})
    file = Path(history_file_path(folder, name))
    prior = file.read_bytes()
    service = run('--domains=one.test', capture_service=True)
    repo = service.state_repository
    service.commit('config', {'interval': 15}, expected_revision=0)
    assert name not in repo.history and name not in repo.current
    assert name not in repo.capture() and file.read_bytes() == prior
    with pytest.raises(ConfigError):
        service.commit('config', {'domains': []}, expected_revision=0)
    assert file.read_bytes() == prior
    names = ['one.test', name.lower() if keep == 'case' else name] if keep else []
    service.commit('config', {'domains': names}, expected_revision=1)
    if not keep:
        assert not file.exists()
        assert not run('--domains=Two.test').capture()[name].history['events']
        return
    assert json.loads(path.read_text())['domains'][1]['name'] == name
    lease = repo.capture()[name]
    assert lease.history['events'] == [event] and lease.current['fake']['values'] == old['values']
    assert file.read_bytes() == prior
    monkeypatch.setattr(collect, 'query_dns', lambda *a, **kw: {'status': 'ok', 'values': ['192.0.2.2']})
    engine.run_domain_cycle(domain=lease.target.definition, servers=['fake'], current_results=repo.current,
                            history=repo.history, history_dir=str(folder), query_fail_counts={},
                            state_repository=repo, target_lease=lease)
    first, changed = load_history_files(folder)[name]['events']
    assert first == event and changed['old']['values'] == old['values']
    service.commit('config', {'domains': []}, expected_revision=2)
    service.commit('config', {'domains': [name]}, expected_revision=3)
    assert not repo.capture()[name].history['events'] and not file.exists()


def test_structured_labels_do_not_use_plain_name_separators(startup):
    from config_manager import domain_storage_name, validate_rpc_domain

    path, _, run = startup
    rpc = {'name': ',', 'type': 'RPC'}
    validate_rpc_domain(rpc)
    path.write_text(json.dumps({'domains': [rpc]}))
    assert list(run().capture()) == [domain_storage_name(rpc)]
    path.write_text(json.dumps({'domains': [',']}))
    with pytest.raises(SystemExit) as exc:
        run()
    assert exc.value.code == 2


@pytest.mark.parametrize('temporary', [True, False])
def test_startup_checkpoint_cleanup_requires_authoritative_membership(startup, temporary):
    from config_manager import domain_storage_name
    from monitor.delivery_store import DeliveryStore

    path, folder, run = startup
    hidden = {'name': 'saved', 'type': 'DHT', 'dht_public_key': 'ab' * 32}
    name = domain_storage_name(hidden)
    path.write_text(json.dumps({'domains': [hidden] if temporary else []}))
    ledger = DeliveryStore(folder)
    checkpoint = {'highwater': 7}
    try:
        ticket = ledger.begin_dht(name, checkpoint, lambda: False)
        assert ticket and ledger.finish_dht(name, ticket, checkpoint, lambda: False)
    finally:
        assert ledger.close(clean=True)
    options = ('--domains=one.test',) if temporary else ()
    store, service = run(*options, capture_store=True)
    runtime = DeliveryRuntime(store, history_dir=str(folder), ini_path=str(path.parent / 'absent.ini'))
    try:
        assert name not in store.state_repository.capture()
        assert runtime.store.load_dht_checkpoint(name) == (True, checkpoint if temporary else None)
        if temporary:
            service.delivery_runtime = runtime
            service.commit('config', {'domains': []}, expected_revision=0)
            assert runtime.store.load_dht_checkpoint(name) == (True, None)
    finally:
        assert runtime.stop()['closed']


@pytest.mark.parametrize('kind', ['DHT', 'RPC', 'ENS', 'SNS'])
def test_hidden_typed_rename_retires_exact_storage_before_readd(startup, kind):
    from config_manager import domain_identity, domain_storage_name
    from monitor.delivery_store import DeliveryStore
    from monitor.dht_support import checkpoint

    path, folder, run = startup
    original = {'name': 'Saved.test', 'type': kind}
    if kind == 'DHT':
        original['dht_public_key'] = 'ab' * 32
    renamed = dict(original, name='saved.test')
    old_key, new_key = map(domain_storage_name, [original, renamed])
    assert domain_identity(original) == domain_identity(renamed) and old_key != new_key
    path.write_text(json.dumps({'domains': [original]}))
    history = {'events': [{'ts': 7}], 'current': {}}
    assert persist_history_entry(folder, old_key, history)
    file = Path(history_file_path(folder, old_key))
    if kind == 'DHT':
        ledger = DeliveryStore(folder)
        try:
            ticket = ledger.begin_dht(old_key, checkpoint(history), lambda: False)
            assert ticket and ledger.finish_dht(old_key, ticket, checkpoint(history), lambda: False)
        finally:
            assert ledger.close(clean=True)
    store, service = run('--domains=one.test', capture_store=True)
    runtime = DeliveryRuntime(store, history_dir=str(folder), ini_path=str(path.parent / 'absent.ini'))
    try:
        service.delivery_runtime = runtime
        service.commit('config', {'interval': 15}, expected_revision=0)
        assert file.exists() and old_key not in store.state_repository.capture()
        if kind == 'DHT':
            assert runtime.store.load_dht_checkpoint(old_key) == (True, checkpoint(history))
        service.commit('config', {'domains': [renamed]}, expected_revision=1)
        assert not store.state_repository.capture()[new_key].history['events']
        after_rename = (file.exists(), runtime.store.load_dht_checkpoint(old_key))
        service.commit('config', {'domains': []}, expected_revision=2)
        service.commit('config', {'domains': [original]}, expected_revision=3)
        restored = store.state_repository.capture()[old_key]
        assert (after_rename, restored.history['events'], file.exists(), runtime.store.load_dht_checkpoint(old_key)) == (
            (False, (True, None)), [], False, (True, None))
    finally:
        assert runtime.stop()['closed']
