"""Admission must not copy old events or weaken persistence and retry ownership."""
import json
from unittest.mock import patch

import pytest

from history_manager import MAX_HISTORY_EVENTS, history_file_path
from monitor import engine
from test_lookup_liveness import owned_app, owned_scan, success


def close(app):
    app.lookup.stop()
    app.delivery.stop()


def test_owned_cycle_keeps_old_events_out_of_writable_candidates(tmp_path, monkeypatch):
    class Counted(dict):
        copies = 0

        def __deepcopy__(self, memo):
            Counted.copies += 1
            return dict(self)

    app = owned_app(tmp_path, servers=['one', 'two'])
    name = 'test.example'
    lease = app.repo.capture()[name]
    retained = [Counted(ts=i, values=['192.0.2.10']) for i in range(MAX_HISTORY_EVENTS)]
    lease.history['events'] = retained
    monkeypatch.setattr(engine, 'collect_snapshot', success)
    try:
        assert owned_scan(app).complete
        assert Counted.copies == 0
        assert lease.history['events'] == retained
        before = list(retained)
        monkeypatch.setattr(engine, 'collect_snapshot', lambda d, s: success(d, s, '192.0.2.3'))
        assert owned_scan(app).complete
        assert Counted.copies == 0 and retained == before
        assert lease.history['events'][:-2] == before[2:]
        assert lease.history['meta']['events_discarded'] == 2
        assert json.loads((tmp_path / (name + '.json')).read_text()) == lease.history
    finally:
        close(app)


def test_append_draft_is_detached_and_rejection_does_not_trim(tmp_path):
    app = owned_app(tmp_path, servers=['one'])
    try:
        lease = app.repo.capture()['test.example']
        lease.history.update(meta={'item': []}, events=[{'values': ['original']}], current={'one': {'values': []}})
        version, current, draft, failures = app.repo.observation_candidate(lease, append_only=True)
        assert draft['events'] == []
        draft['events'].append({'values': ['change']})
        draft['meta']['item'].append(42)
        draft['current']['one']['values'].append('change')
        assert not app.repo.accept_observation(lease, version, current, draft, failures, None,
                                               append_only=True, eligible=lambda: False)
        assert lease.history == {'meta': {'item': []}, 'events': [{'values': ['original']}],
                                 'current': {'one': {'values': []}}}
        _, _, full, _ = app.repo.observation_candidate(lease)
        full['events'][0]['values'].clear()
        assert lease.history['events'][0]['values'] == ['original']
    finally:
        close(app)


@pytest.mark.parametrize('providers', [['one'], ['one', 'two']])
@pytest.mark.parametrize('count', [0, MAX_HISTORY_EVENTS])
def test_identical_owned_documents_skip_replace_not_lifecycle_or_source(tmp_path, monkeypatch, providers, count):
    app = owned_app(tmp_path, servers=providers)
    lease = app.repo.capture()['test.example']
    lease.history['events'] = [{'ts': i, 'values': ['192.0.2.1']} for i in range(count)]
    monkeypatch.setattr(engine, 'collect_snapshot', success)
    now = [100001]
    from types import SimpleNamespace
    monkeypatch.setattr(engine, 'time', SimpleNamespace(time=lambda: now[0]))
    path = tmp_path / 'test.example.json'
    try:
        with patch.object(app.repo, 'commit_history', wraps=app.repo.commit_history) as replace:
            assert owned_scan(app).complete
            first = path.read_bytes()
            assert replace.call_count == len(providers) + 1
            replace.reset_mock()
            version = lease.target.version
            assert owned_scan(app).complete
            assert lease.target.version == version + len(providers) + 1
            assert path.read_bytes() == first and app.delivery.history_persistence == 'saved'
            assert replace.call_count == 0
            now[0] += 1
            assert owned_scan(app).complete
            assert replace.call_count == 1
            assert json.loads(path.read_bytes())['meta']['dns_last_success_ts'] == now[0]
    finally:
        close(app)


def test_confirmed_proof_does_not_cross_cancellation_replacement_or_restart(tmp_path):
    name = 'test.example'
    path = tmp_path / (name + '.json')

    def save(app, lease, eligible=None):
        version, current, history, failures = app.repo.observation_candidate(lease)
        assert app.repo.accept_observation(lease, version, current, history, failures, None)
        engine._persist_admitted(app.repo, lease, history, str(tmp_path), version=version + 1,
                                 operation=None, eligible=eligible)

    app = owned_app(tmp_path, servers=['one'])
    try:
        lease = app.repo.capture()[name]
        save(app, lease)
        data = path.read_bytes()
        confirmed = lease.target.saved_history
        assert confirmed is not None
        save(app, lease, eligible=lambda: False)
        assert lease.target.saved_history == confirmed and path.read_bytes() == data
        assert app.delivery.history_persistence == 'failed'
        with patch.object(app.repo, 'commit_history', wraps=app.repo.commit_history) as replace:
            save(app, lease)
            assert replace.call_count == 1 and path.read_bytes() == data
            app.service.commit('config', {'domains': []}, expected_revision=0)
            assert not path.exists()
            app.service.commit('config', {'domains': [name]}, expected_revision=1)
            new = app.repo.capture()[name]
            assert new.target is not lease.target and new.target.saved_history is None
            assert app.repo.observation_candidate(lease) is None
            save(app, new)
            assert replace.call_count == 2 and path.read_bytes() == data
    finally:
        close(app)
    restarted = owned_app(tmp_path, servers=['one'])
    try:
        lease = restarted.repo.capture()[name]
        assert lease.target.saved_history is None
        with patch.object(restarted.repo, 'commit_history', wraps=restarted.repo.commit_history) as replace:
            save(restarted, lease)
            save(restarted, lease)
            assert replace.call_count == 1 and path.read_bytes() == data
    finally:
        close(restarted)


def test_uncertain_failed_or_external_history_cannot_suppress_next_write(tmp_path, monkeypatch):
    import history_manager
    app = owned_app(tmp_path, servers=['one'])
    lease = app.repo.capture()['test.example']
    path = history_file_path(tmp_path, lease.name)

    def save():
        version, current, history, failures = app.repo.observation_candidate(lease)
        assert app.repo.accept_observation(lease, version, current, history, failures, None)
        engine._persist_admitted(app.repo, lease, history, str(tmp_path), version=version + 1, operation=None)
        return app.delivery.history_persistence

    try:
        with patch.object(app.repo, 'commit_history', wraps=app.repo.commit_history) as replace:
            assert save() == save() == 'saved' and replace.call_count == 1
            lease.history['meta']['first_seen'] = 9
            with patch.object(history_manager, '_sync_directory', side_effect=OSError('after replace')):
                assert save() == 'uncertain'
            assert save() == 'saved' and replace.call_count == 3
            from pathlib import Path
            old = Path(path).read_bytes()
            Path(path).write_bytes(old.replace(b'9', b'8'))
            assert save() == 'saved' and replace.call_count == 4 and Path(path).read_bytes() == old
            Path(path).unlink()
            with patch.object(app.repo, 'commit_history', return_value=False):
                assert save() == 'failed'
            assert save() == 'saved' and replace.call_count == 5 and Path(path).read_bytes() == old
            with patch.object(history_manager.os, 'pread', return_value=b'') as short:
                assert save() == 'saved' and replace.call_count == 6
                short.assert_called_once()
            assert Path(path).read_bytes() == old
            lease.history['events'] = [{'ts': 1, 'values': ['changed']}]
            assert save() == 'saved' and replace.call_count == 7
            assert json.loads(Path(path).read_bytes())['events'] == lease.history['events']
    finally:
        close(app)
