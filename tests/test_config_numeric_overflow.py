"""R30: real JSON numeric overflow uses the existing bounded defaults."""
from contextlib import ExitStack
import math
import threading
from unittest.mock import patch

import pytest

import config_manager
import dns_monitor
from monitor.config_service import ConfigService
from monitor.stores import ConfigStore, bounded_int


class StartupCaptured(Exception):
    """Stop the real main path before registry/runtime/service initialization."""


def startup_snapshot(path, cli=()):
    captured = []

    def capture(service):
        assert service.config_path == str(path)
        captured.append(ConfigStore(service.shared_config, service.config_lock).snapshot())
        raise StartupCaptured()

    with ExitStack() as stack:
        stack.enter_context(patch('sys.argv', ['dns_monitor.py', '--config', str(path), *cli]))
        stack.enter_context(patch.object(dns_monitor, '_setup_logging'))
        # No user accounts/configuration, history, server or monitor is opened.
        security = stack.enter_context(patch('security.startup.open_security', return_value=object()))
        stack.enter_context(patch.object(ConfigService, 'initialize_decoders', capture))
        forbidden = [stack.enter_context(patch.object(dns_monitor, name, side_effect=AssertionError(name)))
                     for name in ('make_handler', 'ThreadingHTTPServer', 'alerts_init', 'ensure_history_dir', 'run_full_cycle')]
        with pytest.raises(StartupCaptured):
            dns_monitor.main()
        security.assert_called_once()
        for spy in forbidden:
            spy.assert_not_called()
    assert len(captured) == 1
    return captured[0]


@pytest.mark.parametrize('entrypoint', ['snapshot', 'startup'])
@pytest.mark.parametrize('interval_token,workers_token,expected', [
    ('1e400', '11', (60, 11)),
    ('-1e400', '11', (60, 11)),
    ('37', '1e400', (37, 8)),
    ('37', '-1e400', (37, 8)),
    ('1e400', '-1e400', (60, 8)),
    ('null', '"invalid"', (60, 8)),
    ('"invalid"', 'null', (60, 8)),
    ('"120"', '"12"', (120, 12)),
    ('31.9', '7.9', (31, 7)),
    ('0', '-2', (1, 1)),
    ('1e300', '1e300', (86400, 64)),
    ('-1e300', '-1e300', (1, 1)),
    ('1', '1', (1, 1)),
    ('86400', '64', (86400, 64)),
    ('86401', '65', (86400, 64)),
])
def test_owned_json_settings_are_safe_at_snapshot_and_startup(
        tmp_path, entrypoint, interval_token, workers_token, expected):
    path = tmp_path / 'numeric.json'
    raw = ('{"domains": [], "servers": [], "interval": %s, "max_workers": %s}'
           % (interval_token, workers_token)).encode()
    path.write_bytes(raw)
    loaded = config_manager.read_config(str(path))
    for field, token in (('interval', interval_token), ('max_workers', workers_token)):
        if token in ('1e400', '-1e400'):
            assert math.isinf(loaded[field])
            assert (loaded[field] < 0) == token.startswith('-')
    if entrypoint == 'snapshot':
        store = ConfigStore(loaded, threading.RLock())
        snapshot = store.snapshot()
        assert store.snapshot() == snapshot
    else:
        snapshot = startup_snapshot(path)
    assert (snapshot.interval, snapshot.max_workers) == expected
    assert type(snapshot.interval) is int and type(snapshot.max_workers) is int
    assert path.read_bytes() == raw


@pytest.mark.parametrize('entrypoint', ['snapshot', 'startup'])
def test_absent_settings_still_use_existing_defaults(tmp_path, entrypoint):
    path = tmp_path / 'empty.json'
    path.write_text('{}')
    if entrypoint == 'snapshot':
        snapshot = ConfigStore(config_manager.read_config(str(path)), threading.RLock()).snapshot()
    else:
        snapshot = startup_snapshot(path)
    assert (snapshot.interval, snapshot.max_workers) == (60, 8)
    assert path.read_text() == '{}'


def test_explicit_startup_cli_still_overrides_overflow_in_file(tmp_path):
    path = tmp_path / 'overridden.json'
    raw = '{"interval": 1e400, "max_workers": -1e400}'
    path.write_text(raw)
    snapshot = startup_snapshot(path, ('--interval', '19', '--max-workers', '5'))
    assert (snapshot.interval, snapshot.max_workers) == (19, 5)
    assert path.read_text() == raw


@pytest.mark.parametrize('value', [float('inf'), float('-inf'), float('nan'), None, 'invalid'])
@pytest.mark.parametrize('default,expected', [(-5, 1), (8, 8), (100, 64)])
def test_fallback_itself_keeps_existing_clamping(value, default, expected):
    assert bounded_int(value, default, 1, 64) == expected
