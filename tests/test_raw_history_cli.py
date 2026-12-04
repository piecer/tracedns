"""CLI target/provider selection cannot authorize recovery of a file-backed observation."""
import json
import sys

import pytest

import decoder_registry
import dns_monitor
from test_raw_history_retry import entries, fail_write
from test_stage3_core_runtime import app_factory


@pytest.fixture
def config(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    path = tmp_path / 'config.json'
    path.write_text(json.dumps({'domains': ['file.example'], 'servers': ['192.0.2.1'],
                                'interval': 71, 'max_workers': 3, 'alerts': {}}))
    return path


@pytest.fixture
def start(config, monkeypatch):
    """Run main through real startup recovery, stopping before any lookup, HTTP bind or send."""
    class BeforeLookup(Exception):
        pass

    monkeypatch.setattr('security.startup.open_security', lambda args: None)
    previous = decoder_registry.snapshot_registry()

    def run(*options):
        selected = {}

        def stop(repository, *, scheduler):
            cfg = scheduler.store.raw
            for key in ('domains', 'servers', 'interval', 'max_workers', '_raw_history_session_only'):
                selected[key] = cfg[key]
            raise BeforeLookup

        monkeypatch.setattr('monitor.lookup_runtime.LookupRuntime', stop)
        monkeypatch.setattr(sys, 'argv', ['dns_monitor.py', '-c', str(config), *options])
        with pytest.raises(BeforeLookup):
            dns_monitor.main()
        return selected

    yield run
    decoder_registry.publish(previous)


@pytest.mark.parametrize('options, recover', [
    ((), True),
    (('-i60', '--max-w=8'), True),
    (('-dfile.example',), False),
    (('-s192.0.2.1',), False),
    (('--dom=file.example',), False),
    (('--serv', '192.0.2.1'), False),
], ids=['file-only', 'cadence-only', 'attached-domain', 'attached-server', 'shortened-domains', 'shortened-servers'])
def test_recovery_requires_file_authority_even_when_cli_matches_file(config, start, monkeypatch, options, recover):
    directory = config.with_name(config.name + '.history')
    path = directory / 'file.example.json'
    app = app_factory(directory, config=json.loads(config.read_text()))
    try:
        wanted = fail_write(app, monkeypatch, ['192.0.2.42'])
    finally:
        app.delivery.stop()
    record, = entries(directory)
    saved = record.read_bytes()
    assert not path.exists()

    start(*options)
    if recover:
        assert path.read_bytes() == wanted
        assert not record.exists()
    else:
        assert not path.exists(), 'a session-only override replayed the file-backed receipt'
        assert record.read_bytes() == saved


@pytest.mark.parametrize('options', [
    ('-dother.example', '-s192.0.2.53', '-i60', '--max-w=8'),
    ('--dom', 'other.example', '--serv=192.0.2.53', '--int=60', '--max', '8'),
    ('-d=other.example', '--servers', '192.0.2.53', '-i', '60', '--max-workers=8'),
], ids=['attached', 'shortened-long', 'explicit-aliases'])
def test_supplied_values_override_the_file_even_at_parser_defaults(start, options):
    assert start(*options) == {'domains': ['other.example'], 'servers': ['192.0.2.53'],
                               'interval': 60, 'max_workers': 8, '_raw_history_session_only': True}


def test_explicit_empty_domain_is_not_omission(start):
    assert start('--dom=') == {'domains': [], 'servers': ['192.0.2.1'],
                               'interval': 71, 'max_workers': 3, '_raw_history_session_only': True}


def test_public_parser_keeps_config_option_defaults():
    args = dns_monitor.build_arg_parser().parse_args([])
    assert (args.domains, args.servers, args.interval, args.max_workers) == ('', '8.8.8.8,1.1.1.1', 60, 8)
