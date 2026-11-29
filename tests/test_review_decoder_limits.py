"""R23: bound each custom catalog before compilation or commit effects."""
from contextlib import ExitStack, contextmanager
from pathlib import Path
from types import SimpleNamespace
import threading
from unittest.mock import patch

import pytest

import a_decoder
import config_manager
import decoder_registry
import txt_decoder
from http_api import decoder_crud
from monitor.config_service import ConfigError, ConfigService, prepare_decoders
from monitor.stores import ConfigStore
from test_http_auth_integration import app as http_app

app = http_app
LIMIT = 256
COLLECTIONS = [('TXT', 'custom_decoders'), ('A', 'custom_a_decoders')]


def definition(kind, index):
    return {'name': f'review_{kind}_{index}', 'decoder_type': kind, 'steps': [{'op': 'ascii'}]}


def definitions(kind, count):
    return [definition(kind, index) for index in range(count)]


@pytest.fixture(autouse=True)
def restore_registry():
    previous = decoder_registry.snapshot_registry()
    try:
        yield
    finally:
        decoder_registry.publish(previous)


@pytest.fixture(params=['service', 'legacy-http', 'v1-http'])
def writer(request, tmp_path):
    path = tmp_path / 'catalog.json'
    if request.param == 'service':
        shared = {'domains': [], 'servers': [], 'interval': 60, 'max_workers': 8}
        lock = threading.RLock()
        service = ConfigService(shared, lock, str(path))
        service.initialize_decoders()

        def call(command, data):
            try:
                return 200, service.commit(command, data, expected_revision=data['revision'])
            except ConfigError as error:
                return error.status, error.payload
    else:
        _, client, shared = request.getfixturevalue('app')
        assert client.login()[0] == 200
        service = shared['_config_service']
        service.config_path = str(path)
        prefix = '/api/v1' if request.param == 'v1-http' else ''

        def call(command, data):
            method, suffix = {
                'config': ('POST', '/config'),
                'decoder_create': ('POST', '/decoders/custom'),
                'decoder_upsert': ('PUT', '/decoders/custom'),
                'decoder_delete': ('DELETE', '/decoders/custom'),
            }[command]
            return client.call(method, prefix + suffix, data)

    store = ConfigStore(service.shared_config, service.config_lock,
                        registry_snapshot=decoder_registry.snapshot_registry)
    return SimpleNamespace(service=service, store=store, call=call, path=path)


@contextmanager
def compilation_spies():
    with patch.object(decoder_crud, '_validate_steps', wraps=decoder_crud._validate_steps) as validate, \
            patch.object(txt_decoder, 'create_custom_decoder', wraps=txt_decoder.create_custom_decoder) as txt, \
            patch.object(a_decoder, 'create_custom_a_decoder', wraps=a_decoder.create_custom_a_decoder) as a:
        yield (validate, txt, a)


@contextmanager
def unchanged_on_refusal(writer):
    service = writer.service
    before_config = service.snapshot()
    before_catalog = service.catalog()
    before_runtime = writer.store.snapshot()
    before_disk = writer.path.read_bytes()
    before_registry = decoder_registry.snapshot_registry()
    with ExitStack() as stack:
        spies = list(stack.enter_context(compilation_spies()))
        for owner, name in ((config_manager, 'write_config'), (decoder_registry, 'publish'),
                            (writer.store.condition, 'notify_all')):
            spies.append(stack.enter_context(patch.object(owner, name, wraps=getattr(owner, name))))
        for owner, names in ((service.state_repository, ('validate_config', 'configure')),
                             (service.read_model, ('invalidate',))):
            if owner is not None:
                for name in names:
                    spies.append(stack.enter_context(patch.object(owner, name, wraps=getattr(owner, name))))
        yield
        for spy in spies:
            spy.assert_not_called()
    assert service.snapshot() == before_config
    assert service.catalog() == before_catalog
    assert writer.store.snapshot() == before_runtime
    assert writer.path.read_bytes() == before_disk
    after_registry = decoder_registry.snapshot_registry()
    assert dict(after_registry.txt) == dict(before_registry.txt)
    assert dict(after_registry.a) == dict(before_registry.a)
    assert list(writer.path.parent.glob('.tracedns-*')) == []


@pytest.mark.parametrize('kind,key', COLLECTIONS)
def test_prepare_rejects_limit_plus_one_before_either_collection_compiles(kind, key):
    candidate = {collection: definitions(k, LIMIT) for k, collection in COLLECTIONS}
    candidate[key].append(definition(kind, LIMIT))
    with compilation_spies() as spies:
        with pytest.raises(ConfigError, match=f'{key} must contain at most {LIMIT} entries') as caught:
            prepare_decoders(candidate)
        assert caught.value.status == 400
        for spy in spies:
            spy.assert_not_called()
    assert decoder_registry.MAX_CUSTOM_DECODERS == LIMIT


@pytest.mark.parametrize('kind,key', COLLECTIONS)
def test_bulk_limit_is_per_type_and_excess_has_no_commit_effects(writer, kind, key):
    catalogs = {collection: definitions(k, LIMIT) for k, collection in COLLECTIONS}
    code, saved = writer.call('config', {'revision': 0, **catalogs})
    assert code == 200 and saved['revision'] == 1
    assert len(saved['catalog']['custom']) == len(saved['catalog']['custom_a']) == LIMIT
    assert writer.service.snapshot()['config_revision'] == 1
    assert config_manager.read_config(str(writer.path)) == writer.service.snapshot()
    with unchanged_on_refusal(writer):
        code, refused = writer.call('config', {
            'revision': 1, key: definitions(kind, LIMIT + 1), 'interval': 17,
        })
        assert code == 400, refused
        assert refused['error'] == f'{key} must contain at most {LIMIT} entries'


@pytest.mark.parametrize('kind,key', COLLECTIONS)
def test_accumulating_crud_refuses_growth_but_allows_replace_remove_and_refill(writer, kind, key):
    code, saved = writer.call('config', {'revision': 0, key: definitions(kind, LIMIT - 2)})
    assert code == 200 and saved['revision'] == 1
    revision = 1
    # POST and PUT both admit new names below the cap, then refuse the 257th.
    for command, index in (('decoder_create', LIMIT - 2), ('decoder_upsert', LIMIT - 1)):
        code, saved = writer.call(command, {'revision': revision, **definition(kind, index)})
        revision += 1
        assert code == 200 and saved['revision'] == revision
    assert len(writer.service.snapshot()[key]) == LIMIT
    for command in ('decoder_create', 'decoder_upsert'):
        for expected, status in ((revision - 1, 409), (revision, 400)):
            with unchanged_on_refusal(writer):
                code, refused = writer.call(command, {'revision': expected, **definition(kind, LIMIT)})
                assert code == status, refused
                if status == 400:
                    assert refused['error'] == f'{key} must contain at most {LIMIT} entries'
                else:
                    assert refused['revision'] == revision

    target = definition(kind, 0)
    decode = txt_decoder.decode_txt_hidden_ips if kind == 'TXT' else a_decoder.decode_a_hidden_ips
    for count in (LIMIT, LIMIT - 1):
        code, saved = writer.call('decoder_upsert', {
            'revision': revision, **target, 'steps': [{'op': 'base64'}, {'op': 'ascii'}],
        })
        revision += 1
        assert code == 200 and saved['revision'] == revision
        assert len(writer.service.snapshot()[key]) == count
        assert decode(['MS4yLjMuNA=='], target['name']) == ['1.2.3.4']
        if count == LIMIT:
            code, saved = writer.call('decoder_delete', {
                'revision': revision, 'decoder_type': kind, 'name': definition(kind, 1)['name'],
            })
            revision += 1
            assert code == 200 and saved['revision'] == revision
            assert len(writer.service.snapshot()[key]) == LIMIT - 1
    code, saved = writer.call('decoder_create', {'revision': revision, **definition(kind, 1)})
    assert code == 200 and saved['revision'] == revision + 1
    assert len(writer.service.snapshot()[key]) == LIMIT
    assert config_manager.read_config(str(writer.path)) == writer.service.snapshot()


@pytest.mark.parametrize('kind,key', COLLECTIONS)
def test_initialize_refuses_oversize_without_publishing(tmp_path, kind, key):
    shared = {'domains': [], key: definitions(kind, LIMIT + 1)}
    service = ConfigService(shared, threading.RLock(), str(tmp_path / 'unwritten.json'))
    before = decoder_registry.snapshot_registry()
    with compilation_spies() as spies, patch.object(decoder_registry, 'publish', wraps=decoder_registry.publish) as publish:
        with pytest.raises(ConfigError, match=f'{key} must contain at most {LIMIT} entries'):
            service.initialize_decoders()
        publish.assert_not_called()
        for spy in spies:
            spy.assert_not_called()
    assert decoder_registry.snapshot_registry() == before
    assert 'config_revision' not in shared and '_config_revision' not in shared
    assert not Path(service.config_path).exists()
