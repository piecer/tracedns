"""Main startup/cleanup uses real core/store; only services/transports are fake."""
from unittest.mock import Mock
import threading

import pytest

import dns_monitor
from monitor import delivery_runtime
from test_delivery_adapters_steps import Response, Transport


@pytest.mark.parametrize('failure', [None, 'local', 'handler', 'bind', 'signal'])
def test_main_owns_delivery_startup_health_and_cleanup(tmp_path, monkeypatch, failure):
    captured = {}
    monkeypatch.setattr('sys.argv', ['dns_monitor.py', '--config', str(tmp_path / 'cfg')])
    monkeypatch.setattr('security.startup.open_security', lambda args: Mock())
    monkeypatch.setattr('security.startup.start_housekeeping', lambda store: threading.Event())
    monkeypatch.setattr(dns_monitor, 'read_config', lambda path: {
        'domains': [], 'servers': [], 'alerts': {}, 'config_revision': 4})
    monkeypatch.setattr(dns_monitor, 'alerts_init', lambda *a, **k: pytest.fail('legacy INI fallback'))
    monkeypatch.setattr(dns_monitor, 'alerts_init_from_dict', lambda *a, **k: pytest.fail('legacy client bootstrap'))
    real_runtime = delivery_runtime.DeliveryRuntime
    def runtime(*args, **kwargs):
        value = real_runtime(*args, **kwargs, transport=Transport(Response()))
        captured['runtime'] = value
        if failure == 'local':
            value.apply_local_settings = lambda *a: (_ for _ in ()).throw(RuntimeError('fixture local'))
        return value
    monkeypatch.setattr(delivery_runtime, 'DeliveryRuntime', runtime)
    def handler(*args, **kwargs):
        captured.update(kwargs)
        if failure == 'handler':
            raise RuntimeError('fixture handler')
        return Mock()
    monkeypatch.setattr(dns_monitor, 'make_handler', handler)
    server = Mock()
    def http(*args):
        if failure == 'bind':
            raise RuntimeError('fixture bind')
        return server
    monkeypatch.setattr(dns_monitor, 'ThreadingHTTPServer', http)
    real_start = dns_monitor.SignalStopBridge.start
    def signal_start(self, signals):
        if failure == 'signal':
            raise RuntimeError('fixture signal')
        return real_start(self, signals)
    monkeypatch.setattr(dns_monitor.SignalStopBridge, 'start', signal_start)
    real_run = dns_monitor.run_full_cycle
    def run(**kwargs):
        result = real_run(**kwargs)
        captured['runtime'].config.raw['_monitor_stopped'] = True
        return result
    monkeypatch.setattr(dns_monitor, 'run_full_cycle', run)
    if failure:
        with pytest.raises(RuntimeError, match='fixture'):
            dns_monitor.main()
    else:
        dns_monitor.main()
    assert 'runtime' in captured, 'actual startup must create per-app delivery owner'
    owner = captured['runtime']
    if failure != 'local':
        assert captured['delivery_health'].__self__ is owner
        composed = captured['delivery_health'](include_progress=True)
        worker_progress = owner.worker.progress_snapshot()
        assert {k: v for k, v in composed['progress'].items() if k != 'channels'} == {
            k: v for k, v in worker_progress.items() if k != 'channels'}
        for channel in ('teams', 'misp'):
            assert composed['progress']['channels'][channel] == {
                **worker_progress['channels'][channel], 'state': 'disabled'}
        assert composed['lookup'] == owner._lookup_health
        assert composed['acked_total'] == owner.store.health_snapshot()['acked_total']
        assert captured['config_service'].delivery_runtime is owner
    assert owner.stopping
    assert owner.store._closed
    assert owner.worker._thread is None or not owner.worker._thread.is_alive()


@pytest.mark.parametrize('queued', [False, True])
def test_shutdown_can_retire_after_transient_config_reader(tmp_path, monkeypatch, queued):
    """Before the first audit thread exists, only the shutdown owner can drain."""
    from monitor.scheduler import MonitorScheduler
    from test_lookup_force import enqueue
    from test_lookup_liveness import owned_app

    app = owned_app(tmp_path)
    scheduler = MonitorScheduler(app.cfg)
    app.lookup.scheduler = scheduler
    job = enqueue(app, ['test.example']) if queued else None
    drain = threading.Event()
    held = threading.Event()
    acquire = app.cfg.condition.acquire

    def reader():
        with app.cfg.lock:
            held.set()
            drain.wait(5)

    def during_drain(*args, **kwargs):
        # Release before a timed wait, after an immediate miss. Neither path
        # supplies a rescue notification or calls stop on the caller's behalf.
        if kwargs.get('blocking') is False:
            result = acquire(*args, **kwargs)
            drain.set()
            return result
        drain.set()
        return acquire(*args, **kwargs)

    thread = threading.Thread(target=reader)
    thread.start()
    try:
        assert held.wait(1)
        assert scheduler.stop() is False
        assert app.lookup.stopping and app.lookup.audit.thread is None
        assert not app.lookup.stop(join_seconds=0)['stopped']
        assert not app.delivery.store._closed
        if job is not None:
            assert app.cfg.raw['_force_resolve_queue'] == [job]
            job['_security_store'].audit.assert_not_called()
        monkeypatch.setattr(app.cfg.condition, 'acquire', during_drain)
        status = app.lookup.stop(join_seconds=2)
        assert drain.is_set()
        assert status['stopped'], status
        assert app.delivery.stop(producers_stopped=status['stopped'])['closed']
        if job is not None:
            assert job['_terminal_outcome'] == 'failure'
            job['_security_store'].audit.assert_called_once()
    finally:
        drain.set()
        thread.join(2)
        if not app.delivery.store._closed:
            scheduler.stop()
            app.lookup.stop()
            app.delivery.stop()
