"""Producer-backed Teams batching must preserve cross-cycle per-IP FIFO."""
import json
import sqlite3

import pytest

from models import QueryResult, Snapshot
from monitor import engine
from monitor.collect import Collected
from test_delivery_adapters_steps import Response, Transport
from test_delivery_store_atomic import AUTH, BINDINGS, obs, store_at
from test_delivery_store_claims import result
from test_stage3_core_runtime import app_factory, rows


OBSERVATIONS = (
    ('full-first.example', 'full', '192.0.2.1'),
    ('force-first.example', 'force', '192.0.2.2'),
    ('full-second.example', 'full', '192.0.2.2'),
    ('force-second.example', 'force', '192.0.2.1'),
)


def configured_app(path, *, current=None):
    return app_factory(path, current=current,
        transport=Transport(*[Response(raw=b'1') for _ in range(16)]),
        config={'domains': [name for name, _, _ in OBSERVATIONS], 'servers': ['fixture'],
                'alerts': {'teams_webhook': 'https://teams.invalid/hook'}})


def admit(app, observations=OBSERVATIONS):
    for name, cycle, ip in observations:
        lease = app.repo.capture()[name]
        collected = Collected(QueryResult(server='fixture', domain=name, rtype='A',
                                          status='ok', values=[ip]),
                              Snapshot(type='A', values=[ip], ts=100000))
        quality = []
        engine.run_domain_cycle(state_repository=app.repo, target_lease=lease, cycle_id=cycle,
            domain=lease.target.definition, servers=['fixture'], active_servers=['fixture'],
            current_results=app.current, history=app.history, history_dir=app.repo.history_dir,
            query_fail_counts={}, collected_results=[('fixture', collected, None)],
            retain_last_good=True, summarize=False, target_complete=False, cycle_quality=quality)
        assert quality == [True]
    assert len(rows(app, 'receipt')) == len(observations)


def drain(app):
    sent = []
    original = app.delivery.worker._claim_admission

    def observe(now):
        admitted = original(now)
        if admitted:
            sent.append(admitted[0]['payload']['entries'])
        return admitted

    app.delivery.worker._claim_admission = observe
    try:
        for _ in range(4):
            app.delivery.worker.run_pass()
    finally:
        app.delivery.worker._claim_admission = original
    return sent


def assert_delivered(app, sent, observations=OBSERVATIONS):
    assert rows(app, 'receipt') == [], 'cross-cycle batches must not deadlock per-IP FIFO'
    assert app.delivery.store.health_snapshot()['acked_total'] == 4
    for ip in ('192.0.2.1', '192.0.2.2'):
        expected = [name for name, _, value in observations if value == ip]
        assert [entry[1] for batch in sent for entry in batch if entry[0] == ip] == expected


def test_interleaved_producer_cycles_deliver_without_fifo_deadlock(tmp_path):
    app = configured_app(tmp_path)
    try:
        admit(app)
        assert app.delivery.store.seal_cycle(None)['ledger_committed']
        assert_delivered(app, drain(app))
    finally:
        assert app.delivery.stop()['closed']


def install_legacy_batches(app):
    """Build the previous sealer's durable grouping from real producer receipts."""
    receipts = rows(app, 'receipt')
    assert all(row['attempt'] == row['provider_calls'] == 0 for row in receipts)
    with sqlite3.connect(app.delivery.store.path) as db:
        db.execute('DELETE FROM batch')
        for cycle in ('full', 'force'):
            members = [row for row in receipts if row['cycle'] == cycle]
            first = members[0]
            entries = [entry for row in members for entry in json.loads(row['payload'])['entries']]
            body = app.delivery.store._render(entries, first['action'], first['created'])
            db.execute('INSERT INTO batch VALUES(?,?,?)',
                       (first['id'], json.dumps({'entries': entries, 'body': body}), first['created']))
            db.executemany("UPDATE receipt SET state='pending',batch_id=? WHERE id=?",
                           [(first['id'], row['id']) for row in members])


def test_reopen_recovers_persisted_never_attempted_cyclic_batches(tmp_path):
    app = configured_app(tmp_path)
    try:
        admit(app)
    finally:
        assert app.delivery.stop()['closed']
    install_legacy_batches(app)
    reopened = configured_app(tmp_path, current=app.current)
    try:
        assert [row['batch_id'] for row in rows(reopened, 'receipt')] == [1, 2, 1, 2]
        assert_delivered(reopened, drain(reopened))
    finally:
        assert reopened.delivery.stop()['closed']


def test_serial_cycles_keep_their_two_batches_and_do_not_replay_acks(tmp_path):
    app = configured_app(tmp_path)
    try:
        serial = [OBSERVATIONS[i] for i in (0, 2, 1, 3)]
        admit(app, serial)
        assert app.delivery.store.seal_cycle(None)['ledger_committed']
        assert len(rows(app, 'batch')) == 2
        sent = drain(app)
        assert [len(batch) for batch in sent] == [2, 2]
        assert_delivered(app, sent, serial)
        assert drain(app) == []
    finally:
        assert app.delivery.stop()['closed']
    reopened = configured_app(tmp_path, current=app.current)
    try:
        assert drain(reopened) == []
        assert rows(reopened, 'receipt') == []
    finally:
        assert reopened.delivery.stop()['closed']


@pytest.mark.parametrize('reservation', [
    {'attempt': 1}, {'provider_calls': 1}, {'token': 'reserved'},
    {'state': 'in_flight', 'attempt': 1, 'provider_calls': 1, 'token': 'uncertain'},
    {'state': 'retry_wait', 'attempt': 1, 'provider_calls': 1, 'due': 200000},
    {'state': 'blocked_config', 'attempt': 1, 'provider_calls': 1},
    {'state': 'acked'}, {'resume': 1}, {'hook': 1}, {'progress': '{"phase":"sent"}'},
])
def test_recovery_never_rebatches_a_reserved_or_uncertain_member(tmp_path, reservation):
    app = configured_app(tmp_path)
    try:
        admit(app)
        install_legacy_batches(app)
        # Check every member, not just the otherwise pristine batch leader.
        with sqlite3.connect(app.delivery.store.path) as db:
            db.execute('UPDATE receipt SET ' + ','.join(key + '=?' for key in reservation) + ' WHERE id=3',
                       tuple(reservation.values()))
        before = {table: rows(app, table) for table in ('receipt', 'batch', 'terminal')}
        assert app.delivery.claim_admission(app.clock()) is None
        assert {table: rows(app, table) for table in before} == before
    finally:
        assert app.delivery.stop()['closed']


def test_recovery_commit_failure_rolls_back_members_and_payloads(tmp_path, monkeypatch):
    app = configured_app(tmp_path)
    try:
        admit(app)
        install_legacy_batches(app)
        before = {table: rows(app, table) for table in ('receipt', 'batch', 'terminal')}
        called = []

        def fail(phase):
            if phase == 'before_commit':
                called.append(phase)
                raise sqlite3.OperationalError('synthetic commit failure')

        with monkeypatch.context() as patch:
            patch.setattr(app.delivery.store, '_fault', fail)
            assert app.delivery.claim_admission(app.clock()) is None
        assert called == ['before_commit']
        assert not app.delivery.store._db.in_transaction
        assert {table: rows(app, table) for table in before} == before
        assert app.delivery.store.recover_delivery(app.clock())['state'] == 'ready'
        assert_delivered(app, drain(app))
    finally:
        assert app.delivery.stop()['closed']


@pytest.mark.parametrize('gate', ['shutdown', 'unresolved'])
def test_recovery_does_not_bypass_ownership_fences(tmp_path, gate):
    app = configured_app(tmp_path)
    try:
        admit(app)
        install_legacy_batches(app)
        before = {table: rows(app, table) for table in ('receipt', 'batch', 'terminal')}
        if gate == 'shutdown':
            app.delivery.store.fence_claims()
        else:
            # Transaction entry owns this fence; recovery must stay behind it.
            app.delivery.store._unresolved = {'kind': 'claim'}
        assert app.delivery.claim_admission(app.clock()) is None
        assert {table: rows(app, table) for table in before} == before
    finally:
        if gate == 'unresolved':
            app.delivery.store._unresolved = None
        assert app.delivery.stop()['closed']


@pytest.mark.parametrize('other_scope', ['ip', 'channel', 'binding'])
def test_disjoint_work_keeps_noncontiguous_batching(tmp_path, other_scope):
    store = store_at(tmp_path)
    teams = {**BINDINGS[0], 'channel': 'teams'}
    other = {**teams, **({'channel': 'misp'} if other_scope == 'channel' else
                        {'binding_id': 'b' * 64} if other_scope == 'binding' else {})}
    try:
        assert store.bootstrap({}, {}, AUTH)['ready']
        for index, (_, cycle, ip) in enumerate(OBSERVATIONS):
            binding = teams if cycle == 'full' else other
            if other_scope == 'ip' and cycle == 'force':
                ip = '198.51.100.' + str(index + 1)
            assert store.record_domain(obs([ip], target='target' + str(index), cycle=cycle),
                                       AUTH, [binding])['admitted_receipts'] == 1
        assert store.seal_cycle(None)['ledger_committed']
        claim = store.claim_next(teams, 100)
        assert [entry[1] for entry in claim['payload']['entries']] == ['target0', 'target2']
        assert store.finish_step(claim, result(), 100)['applied']
    finally:
        store.close(clean=True)


@pytest.mark.parametrize('gate', ['disabled', 'unready', 'other_binding'])
def test_recovery_requires_the_ready_enabled_original_binding(tmp_path, gate):
    app = configured_app(tmp_path)
    try:
        admit(app)
        install_legacy_batches(app)
        before = rows(app, 'batch')
        binding = rows(app, 'receipt')[0]['binding']
        descriptor = {**BINDINGS[0], 'channel': 'teams', 'binding_id': binding}
        if gate == 'disabled':
            descriptor['enabled'] = False
        elif gate == 'unready':
            descriptor['ready'] = False
            descriptor['error'] = 'configuration_unavailable'
        else:
            descriptor['binding_id'] = 'b' * 64
        assert app.delivery.store.claim_next(descriptor, app.clock()) is None
        assert rows(app, 'batch') == before
        assert [row['batch_id'] for row in rows(app, 'receipt')] == [1, 2, 1, 2]
        assert_delivered(app, drain(app))
    finally:
        assert app.delivery.stop()['closed']


def test_recovery_preserves_receipt_identity_capacity_and_unrelated_batch(tmp_path):
    app = configured_app(tmp_path)
    try:
        admit(app)
        install_legacy_batches(app)
        before = rows(app, 'receipt')
        untouched_batch = rows(app, 'batch')[1]
        capacity = app.delivery.store.health_snapshot()['capacity']
        claim, _adapter = app.delivery.claim_admission(app.clock())
        assert claim['claim_id'] == 'b:1'
        assert [row['batch_id'] for row in rows(app, 'receipt')] == [1, 2, 3, 2]
        assert untouched_batch in rows(app, 'batch')
        assert app.delivery.store.health_snapshot()['capacity'] == capacity
        for prior, after in zip(before, rows(app, 'receipt'), strict=True):
            changed = {'batch_id'}
            if prior['id'] == 1:
                changed |= {'state', 'token', 'attempt', 'provider_calls', 'error', 'claim_revision'}
                assert after['attempt'] == after['provider_calls'] == 1
            assert {key: value for key, value in prior.items() if key not in changed} == {
                key: value for key, value in after.items() if key not in changed}
        assert app.delivery.store.finish_step(claim, result(), app.clock())['applied']
        sent = [claim['payload']['entries'], *drain(app)]
        assert_delivered(app, sent)
    finally:
        assert app.delivery.stop()['closed']


def test_recovery_render_failure_keeps_original_batches_and_rolls_back(tmp_path, monkeypatch):
    app = configured_app(tmp_path)
    try:
        admit(app)
        install_legacy_batches(app)
        before = {table: rows(app, table) for table in ('receipt', 'batch', 'terminal')}
        render = app.delivery.store._render
        called = []

        def fail(entries, action, created):
            called.append(entries)
            if len(called) == 2:
                raise RuntimeError('synthetic renderer failure')
            return render(entries, action, created)

        monkeypatch.setattr(app.delivery.store, '_render', fail)
        assert app.delivery.claim_admission(app.clock()) is None
        assert len(called) == 2
        assert not app.delivery.store._db.in_transaction
        assert {table: rows(app, table) for table in before} == before
        monkeypatch.setattr(app.delivery.store, '_render', render)
        assert app.delivery.store.recover_delivery(app.clock())['state'] == 'ready'
        assert_delivered(app, drain(app))
    finally:
        assert app.delivery.stop()['closed']
