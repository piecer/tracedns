"""Only an unchanged, proven-empty destination may skip claim persistence."""
from contextlib import closing
import json
import sqlite3

import pytest

from test_delivery_store_atomic import AUTH, BINDINGS, obs, store_at
from test_delivery_store_claims import result
from test_stage3_core_runtime import app_factory


def durable(store):
    with closing(sqlite3.connect(store.path.as_uri() + '?mode=ro', uri=True)) as db:
        control = json.loads(db.execute('SELECT data FROM control WHERE id=1').fetchone()[0])
        return control, db.execute('SELECT channel,state,due,error FROM receipt ORDER BY id').fetchall()


def test_warmed_empty_runtime_passes_are_read_only_and_keep_health_fresh(tmp_path):
    app = app_factory(tmp_path, config={'domains': ['one.test'], 'servers': ['fixture'], 'alerts': {}})
    st = app.delivery.store
    try:
        assert app.delivery.claim_admission(100) is None
        saved = durable(st)
        assert not saved[1] and all('adapter_' + c in saved[0] for c in ('teams', 'misp'))
        actions = []
        before = st._db.total_changes
        app.clock.now += 10
        st._db.set_trace_callback(lambda sql: actions.append(sql.split()[0].upper()))
        try:
            for _ in range(10):
                assert app.delivery.claim_admission(110) is None
        finally:
            st._db.set_trace_callback(None)
        assert durable(st) == saved and not st._db.in_transaction
        assert st._db.total_changes == before and set(actions) == {'SELECT'}
        assert st.diagnostics_snapshot()['observed_at'] == app.clock.now
    finally:
        app.delivery.stop()


def test_descriptor_change_dirty_control_and_reopen_are_not_inferred_from_zero_rows(tmp_path):
    b = BINDINGS[0]
    off = dict(b, enabled=False, ready=False, error='configuration_unavailable')
    st = store_at(tmp_path)
    try:
        assert st.bootstrap({}, {}, AUTH)['ready']
        previous = durable(st)[0]['last_transaction']
        for descriptor in [b, off, b]:
            assert st.claim_next(descriptor, 100) is None
            saved, _ = durable(st)
            assert saved['last_transaction'] != previous
            assert json.loads(saved['adapter_misp']) == descriptor
            previous = saved['last_transaction']
        st.enter_gap('delivery_storage', {})
        assert st.claim_next(b, 100) is None
        saved, _ = durable(st)
        assert not saved['accounting_complete'] and saved['last_transaction'] != previous
    finally:
        st.close(clean=False)
    st = store_at(tmp_path)
    try:
        assert st.bootstrap({}, {}, AUTH)['ready']
        saved = durable(st)
        assert st.claim_next(b, 100) is None
        assert durable(st) == saved
    finally:
        st.close(clean=True)


def test_unsaved_control_alone_prevents_an_idle_claim(tmp_path):
    st = store_at(tmp_path)
    try:
        assert st.bootstrap({}, {}, AUTH)['ready']
        assert st.claim_next(BINDINGS[0], 100) is None
        prior = durable(st)
        assert prior[0]['accounting_complete'] and not prior[1]
        st.enter_gap('delivery_storage', {}, invalidate_additions=False)
        assert st._pending_addition_epoch is None and durable(st) == prior
        assert st.claim_next(BINDINGS[0], 100) is None
        saved, rows = durable(st)
        assert not rows and not saved['accounting_complete']
        assert saved['last_transaction'] != prior[0]['last_transaction']
    finally:
        st.close(clean=False)


def test_nonempty_channel_keeps_retry_deadline_and_binding_fence(tmp_path):
    b = BINDINGS[0]
    st = store_at(tmp_path)
    try:
        assert st.bootstrap({}, {}, AUTH)['ready']
        assert st.claim_next(b, 100) is None
        assert st.record_domain(obs(['192.0.2.1']), AUTH, BINDINGS)['admitted_receipts'] == 1
        claim = st.claim_next(b, 100)
        assert st.finish_step(claim, result('retry'), 100)['applied']
        assert st.claim_next(b, 129) is None
        assert durable(st)[1] == [('misp', 'retry_wait', 130, None)]
        assert st.claim_next(dict(b, binding_id='b' * 64), 129) is None
        assert durable(st)[1] == [('misp', 'blocked_config', 130, 'old_binding_blocked')]
        assert st.claim_next(b, 130)['attempt'] == 2
    finally:
        st.close(clean=False)


@pytest.mark.parametrize('uncertain', [False, True])
def test_commit_reply_loss_still_uses_authoritative_readback(tmp_path, monkeypatch, uncertain):
    st = store_at(tmp_path)
    try:
        assert st.bootstrap({}, {}, AUTH)['ready']
        assert st.claim_next(BINDINGS[0], 100) is None
        prior = durable(st)[0]['last_transaction']
        faults = []

        def lost(where):
            if where == 'after_commit' and not faults:
                faults.append(where)
                raise sqlite3.OperationalError('injected commit reply loss')

        def unavailable():
            raise sqlite3.OperationalError('injected unavailable readback')

        st._fault = lost
        if uncertain:
            monkeypatch.setattr(st, '_read_control', unavailable)
        changed = dict(BINDINGS[0], enabled=False, ready=False)
        assert st.claim_next(changed, 100) is None
        saved = durable(st)
        assert faults == ['after_commit'] and saved[0]['last_transaction'] != prior
        assert not saved[0]['enabled_misp']
        assert st.dispatch_available() is not uncertain
        assert st.claim_next(changed, 100) is None
        assert durable(st) == saved and not st._db.in_transaction
    finally:
        st.close(clean=False)
