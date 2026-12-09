"""Test-owned history fault schedules; native privacy policy stays authoritative."""
import threading
import time
from types import SimpleNamespace

import pytest

import local_ai_app_fixture as fixture
from http_api.read_model import BackgroundReadModel
from local_ai import sources
from local_ai.contracts import AIError
from local_ai_privacy_diagnostics import PrivacyDiagnostics
from security import derived_redaction as native


def test_history_gate_refuses_only_armed_preparation_at_real_model_fence(monkeypatch):
    gate_type = getattr(fixture, 'HistoryPrivacyGate', None)
    assert gate_type is not None, 'history refusal needs a separately scoped native model-condition gate'
    model = BackgroundReadModel(lambda previous: None, lambda value: {})
    other = BackgroundReadModel(lambda previous: None, lambda value: {})
    lock = threading.RLock()
    ctx = SimpleNamespace(shared_config={}, config_lock=lock, read_model=model)
    gate = gate_type(model)
    original = native.Builder.fence
    deadline = time.monotonic() + 5
    owners = []

    def observe(owner):
        owners.append(owner)
        return original(owner)

    monkeypatch.setattr(native.Builder, 'fence', observe)
    with monkeypatch.context() as hooks:
        gate.install(hooks)
        try:
            gate.arm()
            # A status/read callback and a different owner cannot consume the
            # one-shot fault intended for this engine's preparation thread.
            assert sources.secret_free(ctx, {'safe': True}, deadline) == b'{"safe":true}'
            with gate.preparing():
                foreign = SimpleNamespace(shared_config={}, config_lock=lock, read_model=other)
                assert sources.secret_free(foreign, {'safe': True}, deadline) == b'{"safe":true}'
            assert gate.snapshot()['fired'] == 0
            owners.clear()
            with PrivacyDiagnostics() as diagnostics:
                with gate.preparing(), pytest.raises(AIError, match='^privacy_unavailable$'):
                    sources.secret_free(ctx, {'safe': True}, deadline)
            assert len(owners) == 1, 'native refusal is terminal; no second fence or replacement owner'
            owner = owners[0]
            assert owner.status == 'lock_busy' and not owner._fence_deferred
            assert owner.budget.deadline == deadline and owner.budget._closed
            assert owner.budget._worker == owner.budget._metadata == 0
            assert owner.config is owner.model is owner.lock is None
            records = [row for row in diagnostics.snapshot()['records'] if row['event'] == 'reject']
            assert len(records) == 1
            assert records[0]['code'] == 'lock_busy'
            assert records[0]['function'] == 'Builder.fence'
            assert records[0]['remaining_s'] > 0
            receipt = gate.snapshot()
            assert receipt['fired'] == receipt['native_fence_calls'] == 1
            assert receipt['holder_acquired'] and receipt['holder_released']
            assert receipt['same_model'] and receipt['preparing_thread']
            assert receipt['phase'] == 'captured' and receipt['native_code'] == 'lock_busy'
            assert receipt['deadline_unchanged'] and receipt['remaining_s'] > 0
            assert receipt['failures'] == [] and not receipt['armed']
        finally:
            gate.close()
    assert native.Builder.fence is observe, 'restore the exact preceding native binding'
    acquired = []

    def peer():
        for target in (lock, model._condition):
            ok = target.acquire(False)
            acquired.append(ok)
            if ok:
                target.release()

    thread = threading.Thread(target=peer)
    thread.start()
    thread.join(2)
    assert not thread.is_alive() and acquired == [True, True]


def test_history_readiness_parks_only_background_callbacks_with_live_owners(tmp_path, monkeypatch):
    schedule_type = getattr(fixture, 'HistoryReadiness', None)
    assert schedule_type is not None, 'history acceptance needs explicit live-owner readiness, not runtime shutdown'
    from local_ai.service import LocalAIService
    from security.store import SecurityStore

    model = BackgroundReadModel(lambda previous: (1, {}) if previous is None else None, lambda value: {})
    store = SecurityStore(tmp_path / 'auth.db', create=True)
    service = LocalAIService({'enabled': True, 'origin': 'http://127.0.0.1:1',
                              'model': fixture.MODEL, 'model_digest': fixture.DIGEST}, store, None)
    capture = model._capture
    prune = service._prune
    schedule = schedule_type(model, service)
    with monkeypatch.context() as hooks:
        schedule.install(hooks)
        try:
            model.start()
            service.start()
            schedule.wait_ready()
            state = schedule.snapshot()
            assert state['model_parked'] and state['maintenance_parked']
            assert state['model_ready'] and state['model_live'] and state['service_live']
            assert state['authority_unchanged'] and state['bindings_unchanged']
            assert state['failures'] == []
            # These are the original native locks, available to a different
            # thread: neither gate owns a publication or service critical section.
            acquired = []

            def probe():
                for target in (model._condition, service._condition):
                    ok = target.acquire(False)
                    acquired.append(ok)
                    if ok:
                        target.release()

            thread = threading.Thread(target=probe)
            thread.start()
            thread.join(2)
            assert not thread.is_alive() and acquired == [True, True]
            # Foreground reads/pruning remain native and are not parked.
            assert model.read()[1]['status'] == 'ready'
            assert service._prune() is None
            before = model.publication_authority()
            model.invalidate(hard=True)
            assert model.publication_authority() != before
            assert not schedule.snapshot()['authority_unchanged'], 'quiescence cannot mask real revocation'
            schedule.release()
            schedule.wait_resumed()
            assert model._thread is not None and service._maintenance_worker is not None
            assert model._thread.is_alive() and service._maintenance_worker.is_alive()
            assert not model._stopped and not service._stopped
            assert schedule.snapshot()['failures'] == []
        finally:
            schedule.release()
            assert service.close()['complete']
            assert model.close()['remaining'] == 0
    assert model._capture is capture
    assert service._prune == prune and '_prune' not in vars(service)
