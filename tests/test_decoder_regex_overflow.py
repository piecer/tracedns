"""IR-1: native compiler overflow is admission failure, not service failure."""
from copy import deepcopy
import json
from pathlib import Path
from unittest.mock import patch

import pytest

import config_manager
import decoder_registry
from decoder_validation import validate_legacy_steps, validate_steps
from http_api.config_post import handle_config_post
from http_api.decoder_crud import (
    handle_decoders_custom_post, handle_decoders_custom_preview, handle_decoders_custom_put,
)
from monitor.config_service import ConfigError, get_config_service
from tests.test_config_revision import request
from tests.test_decoder_option_admission import persisted_context, restore_registry  # noqa: F401
from tests.test_http_auth_integration import app as http_app

app = http_app
OVERFLOW = '(a){4294967296}'
HANDLERS = {
    'create': handle_decoders_custom_post,
    'upsert': handle_decoders_custom_put,
    'bulk': handle_config_post,
    'preview': handle_decoders_custom_preview,
}


def outcome(handler_fn, ctx, body):
    handler = request(body)
    try:
        handler_fn(ctx, handler)
    except Exception as error:
        return {'escaped': type(error).__name__, 'message': str(error)}
    return {'status': handler.status, 'payload': json.loads(handler.wfile.getvalue())}


def definition(kind, pattern=OVERFLOW):
    return {'name': 'repeat_limit', 'decoder_type': kind,
            'steps': [{'op': 'regex', 'pattern': pattern, 'group': 1}]}


@pytest.mark.parametrize('kind', ['TXT', 'A'])
@pytest.mark.parametrize('route', ['create', 'upsert', 'bulk', 'preview'])
def test_oversized_regex_repeat_is_controlled_400(tmp_path, kind, route):
    ctx = persisted_context(tmp_path)
    service = get_config_service(ctx)
    service.initialize_decoders()
    data = definition(kind)
    body = {'revision': 0, **data, 'sample': ''}
    if route == 'bulk':
        key = 'custom_decoders' if kind == 'TXT' else 'custom_a_decoders'
        body = {'revision': 0, key: [data]}
    original = deepcopy(body)
    state = service.snapshot()
    image = Path(ctx.config_path).read_bytes()
    registry = decoder_registry.snapshot_registry()
    with patch.object(config_manager, 'write_config', wraps=config_manager.write_config) as write, \
         patch.object(decoder_registry, 'publish', wraps=decoder_registry.publish) as publish:
        got = outcome(HANDLERS[route], ctx, body)
    write.assert_not_called()
    publish.assert_not_called()
    assert service.snapshot() == state
    assert Path(ctx.config_path).read_bytes() == image
    assert decoder_registry.snapshot_registry() == registry
    assert body == original
    assert got.get('status') == 400, got


@pytest.mark.parametrize('prefix', ['', '/api/v1'])
@pytest.mark.parametrize('kind', ['TXT', 'A'])
def test_actual_http_bad_repeat_returns_400_and_keeps_service_usable(app, tmp_path, prefix, kind):
    _, client, shared = app
    assert client.login()[0] == 200
    service = shared['_config_service']
    service.config_path = str(tmp_path / 'http-config.json')
    assert client.call('POST', prefix + '/config', {'revision': 0, 'interval': 23})[0] == 200
    image = Path(service.config_path).read_bytes()
    before = service.snapshot()
    registry = decoder_registry.snapshot_registry()
    with patch.object(config_manager, 'write_config', wraps=config_manager.write_config) as write, \
         patch.object(decoder_registry, 'publish', wraps=decoder_registry.publish) as publish:
        code, payload = client.call('POST', prefix + '/decoders/custom', {'revision': 1, **definition(kind)})
    write.assert_not_called()
    publish.assert_not_called()
    assert service.snapshot() == before
    assert Path(service.config_path).read_bytes() == image
    assert decoder_registry.snapshot_registry() == registry
    assert client.call('GET', prefix + '/config')[0] == 200
    # A valid write still works at the unconsumed revision after the refusal.
    valid_code, valid = client.call('POST', prefix + '/decoders/custom', {
        'revision': 1, **definition(kind, r'(192\.0\.2\.1)')})
    assert valid_code == 200 and valid['revision'] == 2
    view = decoder_registry.snapshot_registry()
    assert (view.txt if kind == 'TXT' else view.a)['repeat_limit'](['192.0.2.1']) == ['192.0.2.1']
    assert code == 400, payload


@pytest.mark.parametrize('kind', ['TXT', 'A'])
def test_saved_bad_repeat_keeps_controlled_startup_refusal(tmp_path, kind):
    ctx = persisted_context(tmp_path)
    service = get_config_service(ctx)
    service.initialize_decoders()
    key = 'custom_decoders' if kind == 'TXT' else 'custom_a_decoders'
    saved = service.snapshot()
    saved[key] = [definition(kind)]
    config_manager.write_config(ctx.config_path, saved)
    # Exercise the saved-file path, not a frozen review checkout or an exception stub.
    ctx.shared_config.update(config_manager.read_config(ctx.config_path))
    before = service.snapshot()
    image = Path(ctx.config_path).read_bytes()
    registry = decoder_registry.snapshot_registry()
    caught = None
    with patch.object(config_manager, 'write_config', wraps=config_manager.write_config) as write, \
         patch.object(decoder_registry, 'publish', wraps=decoder_registry.publish) as publish:
        try:
            service.initialize_decoders()
        except Exception as error:
            caught = error
    write.assert_not_called()
    publish.assert_not_called()
    assert service.snapshot() == before
    assert Path(ctx.config_path).read_bytes() == image
    assert decoder_registry.snapshot_registry() == registry
    assert isinstance(caught, ConfigError), repr(caught)
    assert caught.status == 400
    # Unchanged saved definitions on a full-form mutation use the same bounded path.
    got = outcome(handle_config_post, ctx, {'revision': 0, key: deepcopy(saved[key]), 'interval': 17})
    assert got['status'] == 400
    assert service.snapshot() == before
    assert Path(ctx.config_path).read_bytes() == image
    assert decoder_registry.snapshot_registry() == registry


@pytest.mark.parametrize('kind', ['TXT', 'A'])
@pytest.mark.parametrize('validator', [validate_steps, validate_legacy_steps], ids=['fresh', 'saved'])
@pytest.mark.parametrize('pattern', [OVERFLOW, '(a+)+$', '[', '(a)' * 101],
                         ids=['overflow', 'unsafe', 'syntax', 'length'])
def test_invalid_regex_keeps_both_admission_paths_closed(kind, validator, pattern):
    assert validator(definition(kind, pattern)['steps'], kind)[0] is False


@pytest.mark.parametrize('kind', ['TXT', 'A'])
@pytest.mark.parametrize('validator', [validate_steps, validate_legacy_steps], ids=['fresh', 'saved'])
def test_safe_bounded_repeat_is_still_admitted(kind, validator):
    assert validator(definition(kind, '(a){2}')['steps'], kind) == (True, '')
