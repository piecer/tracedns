"""R43 mutation admission: real handlers, CAS, disk and registry boundaries."""
from copy import deepcopy
import json
from pathlib import Path
from unittest.mock import patch

import pytest

import a_decoder  # noqa: F401 -- initialize both builtin registry maps
import decoder_registry
import txt_decoder  # noqa: F401
from http_api.config_post import handle_config_post
from http_api.decoder_crud import handle_decoders_custom_post
from monitor.config_service import get_config_service
from tests.test_config_revision import context, request


@pytest.fixture(autouse=True)
def restore_registry():
    before = decoder_registry.snapshot_registry()
    yield
    decoder_registry.publish(before)


def persisted_context(tmp_path, **config):
    ctx = context(domains=[], custom_decoders=[], custom_a_decoders=[], **config)
    ctx.config_path = str(tmp_path / 'config.json')
    Path(ctx.config_path).write_text(json.dumps(ctx.shared_config), encoding='utf-8')
    get_config_service(ctx)
    return ctx


def assert_rejected(ctx, handler_fn, payload):
    service = get_config_service(ctx)
    before = service.snapshot()
    image = Path(ctx.config_path).read_bytes()
    registry = decoder_registry.snapshot_registry()
    original = deepcopy(payload)
    handler = request(payload)
    with patch('config_manager.write_config', wraps=__import__('config_manager').write_config) as write:
        handler_fn(ctx, handler)
    assert handler.status == 400, handler.wfile.getvalue()
    write.assert_not_called()
    assert service.snapshot() == before
    assert Path(ctx.config_path).read_bytes() == image
    assert decoder_registry.snapshot_registry() == registry
    assert payload == original
    return json.loads(handler.wfile.getvalue())


@pytest.mark.parametrize('kind,method,options', [
    ('ENS', 'ipv6_5to8_xor', {'xor_btye': '0x00'}),
    ('SNS', 'ROL3210_decode', {'key_32': '0x00'}),
])
def test_unknown_builtin_option_rejected_before_cas_persistence(tmp_path, kind, method, options):
    ctx = persisted_context(tmp_path)
    prefix = kind.lower()
    assert_rejected(ctx, handle_config_post, {'revision': 0, 'domains': [{
        'name': 'example.eth' if kind == 'ENS' else 'example.sol', 'type': kind,
        f'{prefix}_decode': method, f'{prefix}_options': options,
    }]})


@pytest.mark.parametrize('kind', ['TXT', 'A'])
def test_unknown_custom_step_field_rejected_before_publication(tmp_path, kind):
    ctx = persisted_context(tmp_path)
    assert_rejected(ctx, handle_decoders_custom_post, {
        'revision': 0, 'name': 'closed_probe', 'decoder_type': kind,
        'steps': [{'op': 'ascii', 'unexpected': True}],
    })
