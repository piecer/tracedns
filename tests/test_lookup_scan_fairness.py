"""Capacity-aware scan admission with real owners and controlled providers."""
import queue
import threading

import pytest

from config_manager import domain_storage_name
from models import QueryResult, Snapshot
from monitor import engine
from monitor.collect import Collected
from monitor.lookup_runtime import LookupRuntime
from monitor.scheduler import MonitorScheduler
from test_lookup_force import enqueue
from test_lookup_liveness import MonotonicClock, background_scan, wait_for
from test_stage3_core_runtime import app_factory


@pytest.mark.parametrize('latencies,scans,force', [
    ((10,), 3, False),
    ((.01,), 1, False),
    ((19, .01), 1, False),
    ((10,), 3, True),
], ids=['slow-healthy', 'fast-control', 'mixed', 'force-under-load'])
def test_healthy_tail_is_visited_on_every_scan(tmp_path, monkeypatch, latencies, scans, force):
    clock = MonotonicClock()
    domains = [{'name': f'healthy-{i:02}.sol', 'type': 'SNS'} for i in range(16)]
    names = {domain['name'] for domain in domains}
    storage_names = {domain_storage_name(domain) for domain in domains}
    app = app_factory(tmp_path, config={
        'domains': domains, 'servers': [], 'max_workers': 1,
        'DEFAULT_SNS_PROXY_HOSTS': ['fixture.invalid'], 'alerts': {}})
    app.lookup = LookupRuntime(app.repo, clock=clock)
    job = None
    if force:
        app.lookup.scheduler = MonitorScheduler(app.cfg)
        job = enqueue(app, [domain_storage_name(domains[-1])], servers=['fixture.invalid'])
    pending = queue.Queue()
    releases = []

    def collect(domain, server):
        release = threading.Event()
        releases.append(release)
        pending.put((domain.name, release))
        assert release.wait(10), 'fixture rescue deadline'
        return Collected(
            QueryResult(server=server, domain=domain.name, rtype='SNS',
                        status='ok', values=['fixture']),
            Snapshot(type='SNS', values=['fixture'], decoded_ips=['192.0.2.3'], ts=100000))

    monkeypatch.setattr(engine, 'collect_snapshot', collect)
    thread = None
    try:
        for scan_index in range(scans):
            thread, results, errors = background_scan(app)
            calls = []

            for _ in range(64):
                try:
                    name, release = pending.get(timeout=.2)
                except queue.Empty:
                    if not thread.is_alive():
                        break
                    # Advance idle queue expiry, not a completed provider still
                    # publishing through the real store/history paths.
                    with app.lookup.condition:
                        if not app.lookup.active_providers:
                            clock.now += 10
                            app.lookup.condition.notify_all()
                    continue
                calls.append(name)
                status = app.lookup.status()
                assert status['active'] <= 1 and status['controllers'] <= 4
                assert status['target_queued'] <= 16 and status['provider_queued'] <= 16
                # Every callback stays strictly below SNS's 20-second budget.
                index = int(name.removeprefix('healthy-').removesuffix('.sol'))
                clock.now += latencies[index % len(latencies)]
                release.set()
            thread.join(2)
            assert not thread.is_alive() and not errors
            assert wait_for(lambda: app.lookup.status()['active'] == 0
                            and app.lookup.status()['controllers'] == 0)
            assert set(calls) == names, f'healthy targets never dispatched: {names - set(calls)}'
            assert len(calls) == len(names) + int(force and scan_index == 0)
            assert results[0].complete
            assert all(app.current[name] for name in storage_names)
            assert set(results[0].target_complete) == storage_names
            if job is not None:
                assert job['_terminal_outcome'] == 'completed'
                assert wait_for(lambda: job.get('_terminal_audit_done'))
                job['_security_store'].audit.assert_called_once()
                assert app.lookup.scheduler.last_full_completion is None
    finally:
        for release in releases:
            release.set()
        app.lookup.fence()
        if thread is not None:
            thread.join(3)
        assert app.lookup.stop()['stopped']
        assert app.delivery.stop()['closed']


def test_wedged_worker_does_not_hold_lazy_scan_open(tmp_path, monkeypatch):
    clock = MonotonicClock()
    domains = [{'name': f'blocked-{i:02}.sol', 'type': 'SNS'} for i in range(16)]
    app = app_factory(tmp_path, config={
        'domains': domains, 'servers': [], 'max_workers': 1,
        'DEFAULT_SNS_PROXY_HOSTS': ['fixture.invalid'], 'alerts': {}})
    app.lookup = LookupRuntime(app.repo, clock=clock)
    entered, release = threading.Event(), threading.Event()
    calls = []

    def collect(domain, server):
        calls.append(domain.name)
        entered.set()
        assert release.wait(10), 'fixture rescue deadline'
        return Collected(
            QueryResult(server=server, domain=domain.name, rtype='SNS',
                        status='ok', values=['fixture']),
            Snapshot(type='SNS', values=['fixture'], decoded_ips=['192.0.2.3'], ts=100000))

    monkeypatch.setattr(engine, 'collect_snapshot', collect)
    thread = None
    try:
        for _ in range(2):
            thread, results, errors = background_scan(app)
            assert entered.wait(2)
            workers = tuple(app.lookup.providers)
            for _ in range(20):
                with app.lookup.condition:
                    clock.now += 75
                    app.lookup.condition.notify_all()
                thread.join(.1)
                status = app.lookup.status()
                assert status['active'] == 1 and status['controllers'] <= 4
                assert status['target_queued'] <= 16 and status['provider_queued'] <= 16
                assert tuple(app.lookup.providers) == workers
                if not thread.is_alive():
                    break
            assert not thread.is_alive() and not errors
            assert not results[0].complete
            assert set(results[0].target_complete) == {domain_storage_name(d) for d in domains}
            assert not any(results[0].target_complete.values())
            assert len(calls) == 1 and not release.is_set()
            assert app.lookup.status()['overdue'] == 1
        assert not app.lookup.stop(join_seconds=0)['stopped']
    finally:
        release.set()
        app.lookup.fence()
        if thread is not None:
            thread.join(3)
        assert app.lookup.stop()['stopped']
        assert not any(app.current.values()), 'late return must remain fenced'
        assert app.delivery.stop()['closed']
