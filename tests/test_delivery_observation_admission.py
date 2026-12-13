"""Observation admission, publication order and failed-source scheduling."""
import json

import pytest

from monitor import engine
from test_stage3_core_runtime import app_factory, rows, scan


def test_empty_configured_target_first_observation_admits_before_publication(tmp_path, monkeypatch):
    from monitor import delivery_runtime
    assert hasattr(delivery_runtime, 'DeliveryRuntime')
    app = app_factory(tmp_path)
    try:
        assert len(rows(app, 'cursor')) == 1
        assert json.loads(rows(app, 'cursor')[0]['ips']) == []
        record = app.delivery.store.record_domain
        def admission(*args):
            assert app.current['test.example'] == {}
            assert app.history['test.example']['current'] == {}
            assert not (tmp_path / 'test.example.json').exists()
            return record(*args)
        monkeypatch.setattr(app.delivery.store, 'record_domain', admission)
        monkeypatch.setattr(engine, 'alert_new_ips', lambda *a, **k: pytest.fail('legacy provider path'))
        accepted, result = scan(app, monkeypatch, ['1.2.3.4'])
        assert accepted and set(result) == {'1.2.3.4'}
        assert len(rows(app, 'receipt')) == 1
        assert len(rows(app, 'batch')) == 1
        assert app.current['test.example']['fake']['values'] == ['1.2.3.4']
        assert json.loads((tmp_path / 'test.example.json').read_text())['current']['fake']['values'] == ['1.2.3.4']
    finally:
        app.delivery.stop()


def test_source_errors_do_not_advance_absence_or_busy_loop(tmp_path, monkeypatch):
    app = app_factory(tmp_path, current={'test.example': {'fake': {'values': ['1.2.3.4']}}})
    try:
        baseline = rows(app, 'baseline')
        from monitor.scheduler import MonitorScheduler
        scheduler = MonitorScheduler(app.cfg, clock=app.clock)
        for _ in range(3):
            snap = scheduler.next_scan(block=False)
            if snap is None:
                snap = app.cfg.snapshot()
            accepted, result = scan(app, monkeypatch, [], status='error')
            assert isinstance(result, engine.CycleResult) and not result.complete
            scheduler.completed(snap, accepted=accepted)
            assert accepted, 'completed error cycle must retain ordinary cadence'
            assert rows(app, 'baseline') == baseline
            assert rows(app, 'grace') == []
        assert app.current['test.example'] == {}
        assert scheduler.next_scan(block=False) is None
    finally:
        app.delivery.stop()
