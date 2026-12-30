"""Operation-count gates at real observation and SQLite publication boundaries."""
from unittest.mock import patch

from tests.test_delivery_store_atomic import AUTH, BINDINGS, obs, store_at
from tests.test_stage3_core_runtime import app_factory, rows


def test_single_admission_only_signs_its_active_target(tmp_path):
    config = {'domains': [f'd{i}.test' for i in range(64)], 'servers': ['fixture'],
              'alerts': {}, 'config_revision': 0}
    app = app_factory(tmp_path, config=config)
    try:
        with app.cfg.lock:
            lease = app.repo.capture()['d7.test']
        expected = app.delivery.signature(lease)
        version, current, history, failures = app.repo.observation_candidate(lease)
        observation = obs(['192.0.2.7'], target=lease.name, target_complete=True,
                          fresh_positive_ips=['192.0.2.7'])
        with (patch.object(app.delivery, 'signature', wraps=app.delivery.signature) as sign,
              patch.object(app.repo, 'capture', wraps=app.repo.capture) as capture):
            assert app.repo.accept_observation(lease, version, current, history, failures, observation)
            assert not app.repo.accept_observation(lease, version, current, history, failures, observation)
        cursors = {row['target']: row for row in rows(app, 'cursor')}
        assert len(cursors) == 64
        assert cursors[lease.name]['operation'] == observation['source_operation_id']
        assert cursors[lease.name]['signature'] == observation['projection_signature'] == expected
        sign.assert_called_once_with(lease)
        capture.assert_not_called()
    finally:
        app.delivery.stop()


def test_lookup_counts_follow_transitions_and_replacements_without_rescans(tmp_path):
    class Registry(dict):
        traversals = 0

        def values(self):
            self.traversals += 1
            return super().values()

    app = app_factory(tmp_path, config={'domains': ['a.test', 'b.test'], 'servers': ['fixture'],
                                        'alerts': {}, 'config_revision': 0})
    repo = app.repo

    def check(failed, uncertain, running):
        info = app.delivery.health_snapshot(include_progress=True)['lookup']
        assert (info['failed_targets'], info['uncertain_targets'], info['in_flight']) == (failed, uncertain, running)

    try:
        with app.cfg.lock:
            a, b = repo.capture().values()
            repo._targets = registry = Registry(repo._targets)
        check(0, 2, 0)
        for _ in range(2):
            repo.lookup_target_progress(a, complete=True, accepted=True, successful=True)
            repo.lookup_target_progress(b, complete=False, accepted=False, successful=False)
            check(1, 1, 0)
        repo.lookup_provider_progress(a, starting=True)
        repo.lookup_provider_progress(a, starting=True)
        check(1, 2, 2)
        repo.lookup_target_progress(a, complete=True, accepted=False, successful=False)
        repo.lookup_provider_progress(a, starting=False)
        check(1, 2, 1)
        scans = registry.traversals
        with app.cfg.lock:
            repo.configure({**app.cfg.raw, 'domains': ['b.test', 'c.test']})
        repo.lookup_provider_progress(a, starting=False)
        repo.lookup_target_progress(a, complete=True, accepted=True, successful=True)
        check(1, 2, 0)
        repo.lookup_target_progress(b, complete=True, accepted=True, successful=True)
        check(0, 1, 0)
        with app.cfg.lock:
            repo.configure({**app.cfg.raw, 'servers': ['replacement']})
        check(0, 2, 0)
        assert scans == 0
    finally:
        app.delivery.stop()


def test_refresh_aggregates_mixed_receipts_without_recounting_each_state(tmp_path):
    store = store_at(tmp_path, clock=lambda: 100)
    try:
        assert store.bootstrap({}, {}, AUTH)['ready']
        states = [('teams', 'unsealed', None), ('teams', 'in_flight', None),
                  ('teams', 'blocked_config', None), ('teams', 'retry_wait', None),
                  ('misp', 'pending', None), ('misp', 'retry_wait', None), ('misp', 'retry_wait', None),
                  ('misp', 'blocked_config', 'old_binding_blocked'),
                  ('misp', 'blocked_config', 'configuration_unavailable')]
        ips = [f'192.0.2.{i+1}' for i in range(len(states))]
        assert store.record_domain(obs(ips), AUTH, BINDINGS)['admitted_receipts'] == len(states)
        with store._lock:
            for i, values in enumerate(states, 1):
                store._execute('UPDATE receipt SET channel=?,state=?,error=? WHERE id=?', (*values, i))
            store._control['error_teams'] = 'configuration_unavailable'
            counts = []
            before = store._db.total_changes
            store._db.set_trace_callback(lambda sql: counts.append(sql.lstrip().upper().startswith('SELECT')))
            try:
                store._refresh()
            finally:
                store._db.set_trace_callback(None)
            assert store._db.total_changes == before
        health, _, retries, _, _ = store.progress_health_snapshot()
        assert retries == {'misp': 2, 'teams': 1}
        assert (health['pending'], health['blocked'], health['retry_wait']) == (3, 3, 3)
        assert health['capacity']['used_receipts'] == len(states)
        for channel, expected in [('teams', (2, 1, 'configuration_unavailable')),
                                  ('misp', (1, 2, 'old_binding_blocked'))]:
            data = health['channels'][channel]
            assert (data['pending'], data['blocked'], data['last_error']) == expected
            reasons = store.diagnostics_snapshot()['channels'][channel]['blocked_by_reason']
            assert sum(item['count'] for item in reasons) == data['blocked']
        # Six snapshots including diagnostics, plus at most one first error per blocked channel.
        assert sum(counts) <= 8
        with store._lock:
            store._execute("UPDATE receipt SET state='pending' WHERE state='blocked_config'")
            counts.clear()
            store._db.set_trace_callback(lambda sql: counts.append(sql.lstrip().upper().startswith('SELECT')))
            try:
                store._refresh()
            finally:
                store._db.set_trace_callback(None)
        health = store.health_snapshot()
        assert health['blocked'] == 0 and health['channels']['teams']['last_error'] == 'configuration_unavailable'
        assert all(not data['blocked_by_reason'] for data in store.diagnostics_snapshot()['channels'].values())
        assert sum(counts) <= 6
    finally:
        store.close(clean=True)
