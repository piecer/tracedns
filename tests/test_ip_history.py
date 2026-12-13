"""Positive observations, not current-state snapshots or notification retries."""
from contextlib import closing
import sqlite3
from types import SimpleNamespace

import pytest

from history_manager import MAX_HISTORY_EVENTS, load_history_files
from monitor import engine, ip_history
from test_lookup_liveness import owned_app, owned_scan, success


def read_rows(root, filename='ip_history.sqlite'):
    path = root / filename
    assert path.is_file() and path.stat().st_mode & 0o077 == 0
    with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)) as db:
        return db.execute('SELECT target,ip,first_seen,last_seen,observations '
                          'FROM ip_history ORDER BY target,ip').fetchall()


def test_accepted_provider_answers_survive_rotation_and_restart(tmp_path, monkeypatch):
    target = 'test.example'
    ip = '192.0.2.2'
    app = owned_app(tmp_path)
    at = 20

    def collect(domain, server):
        result = success(domain, server, ip)
        assert result.snapshot is not None
        result.snapshot.values.append(ip)
        result.snapshot.ts = at
        return result

    monkeypatch.setattr(engine, 'collect_snapshot', collect)
    try:
        assert owned_scan(app).complete
        assert read_rows(tmp_path) == [(target, ip, 20, 20, 2)]
        at = 30
        assert owned_scan(app).complete  # repeated, unchanged response
        at = 10
        assert owned_scan(app).complete  # wall clock moved backwards
        expected = [(target, ip, 10, 30, 6)]
        assert read_rows(tmp_path) == expected
        app.history[target]['events'] = [{'ts': i} for i in range(MAX_HISTORY_EVENTS)]
        ip, at = '192.0.2.3', 40
        assert owned_scan(app).complete
        expected.append((target, ip, 40, 40, 2))
        assert read_rows(tmp_path) == expected
        saved = load_history_files(tmp_path)[target]
        assert len(saved['events']) == MAX_HISTORY_EVENTS
        assert saved['meta']['events_discarded'] == 2
    finally:
        app.lookup.stop()
        app.delivery.stop()

    other = owned_app(tmp_path, current={target: saved['current']})
    try:
        assert read_rows(tmp_path) == expected
        def fail(*args):
            raise TimeoutError()
        monkeypatch.setattr(engine, 'collect_snapshot', fail)
        assert not owned_scan(other).complete
        assert read_rows(tmp_path) == expected
    finally:
        other.lookup.stop()
        other.delivery.stop()


def test_aaaa_answers_are_archived_without_expanding_delivery_scope(tmp_path, monkeypatch):
    from monitor import collect
    from monitor.state_utils import collect_domain_managed_ips

    target = 'v6.example'
    app = owned_app(tmp_path, domains=[{'name': target, 'type': 'AAAA'}], servers=['dns'])
    values = ['2001:db8::1', '2001:0db8::1', '2001:db8::2', '192.0.2.1', 'invalid']
    now = 100

    def query(server, domain, *, rtype, with_meta, **kwargs):
        assert (server, domain, rtype, with_meta) == ('dns', target, 'AAAA', True)
        return {'status': 'ok', 'values': values}

    monkeypatch.setattr(collect, 'query_dns', query)
    monkeypatch.setattr(collect, 'time', SimpleNamespace(time=lambda: now))
    try:
        assert owned_scan(app).complete
        assert app.current[target]['dns']['values'] == values
        now = 160
        assert owned_scan(app).complete
        assert read_rows(tmp_path) == [
            (target, '2001:db8::1', 100, 160, 2),
            (target, '2001:db8::2', 100, 160, 2),
        ]
        assert collect_domain_managed_ips(app.current, target) == set()
    finally:
        app.lookup.stop()
        app.delivery.stop()


@pytest.mark.parametrize('restart', [False, True])
def test_busy_archive_preserves_the_middle_observation_once(tmp_path, monkeypatch, restart):
    app = owned_app(tmp_path, servers=['healthy'])
    at = 10

    def collect(domain, server):
        answer = success(domain, server)
        assert answer.snapshot is not None
        answer.snapshot.ts = at
        return answer

    monkeypatch.setattr(engine, 'collect_snapshot', collect)
    try:
        assert owned_scan(app).complete
        with closing(sqlite3.connect(tmp_path / 'ip_history.sqlite')) as writer:
            writer.execute('BEGIN IMMEDIATE')
            at = 20
            assert owned_scan(app).complete
            assert read_rows(tmp_path) == [('test.example', '192.0.2.2', 10, 10, 1)]
            writer.rollback()
        if restart:
            assert app.lookup.stop()['stopped']
            assert app.delivery.stop()['closed']
            app = owned_app(tmp_path, servers=['healthy'])
            assert read_rows(tmp_path) == [('test.example', '192.0.2.2', 10, 20, 2)]
        at = 30
        assert owned_scan(app).complete
        expected = [('test.example', '192.0.2.2', 10, 30, 3)]
        assert read_rows(tmp_path) == expected
        app.delivery.raw_history.recover()
        assert read_rows(tmp_path) == expected
    finally:
        app.lookup.stop()
        app.delivery.stop()


def test_reader_blocked_commit_recovers_without_new_observations(tmp_path, monkeypatch):
    app = owned_app(tmp_path, servers=['healthy'])
    monkeypatch.setattr(engine, 'collect_snapshot', success)
    try:
        assert owned_scan(app).complete
        path = tmp_path / 'ip_history.sqlite'
        with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)) as reader:
            reader.execute('BEGIN')
            assert reader.execute('SELECT observations FROM ip_history').fetchone() == (1,)
            assert owned_scan(app).complete
            assert app.delivery.store.health_snapshot()['last_error'] == 'history_persistence'
            assert reader.execute('SELECT observations FROM ip_history').fetchone() == (1,)
        for _ in range(2):
            app.delivery.maintain_delivery(app.clock())
            assert read_rows(tmp_path) == [('test.example', '192.0.2.2', 100000, 100000, 2)]
    finally:
        app.lookup.stop()
        app.delivery.stop()


def test_pending_merge_and_removal_roll_back_together(tmp_path, monkeypatch):
    first = {'type': 'A', 'values': ['192.0.2.1', '192.0.2.2', '192.0.2.1'], 'ts': 40}
    second = {'type': 'A', 'values': ['192.0.2.1'], 'ts': 10}
    pending = 'ip_history_pending.sqlite'
    assert ip_history.record_sightings(tmp_path, 'a.test', {'two': second}, 10)
    before = read_rows(tmp_path)
    with closing(sqlite3.connect(tmp_path / 'ip_history.sqlite')) as writer:
        writer.execute('BEGIN IMMEDIATE')
        assert not ip_history.record_sightings(tmp_path, 'a.test', {'one': first, 'two': second}, 20)
        assert not ip_history.record_sightings(tmp_path, 'a.test', {'one': first}, 30)
        assert not ip_history.recover_sightings(tmp_path)
    queued = [('a.test', '192.0.2.1', 10, 40, 3), ('a.test', '192.0.2.2', 40, 40, 2)]
    assert read_rows(tmp_path, pending) == queued
    with closing(sqlite3.connect(tmp_path / pending)) as db:
        db.execute("CREATE TRIGGER keep BEFORE DELETE ON ip_history BEGIN SELECT RAISE(IGNORE); END")
        assert not ip_history.recover_sightings(tmp_path)
        assert read_rows(tmp_path) == before and read_rows(tmp_path, pending) == queued
        db.execute('DROP TRIGGER keep')
    monkeypatch.setattr(ip_history, '_DRAIN_LIMIT', 1)
    assert not ip_history.recover_sightings(tmp_path)
    assert read_rows(tmp_path, pending) == queued[1:]
    for _ in range(2):
        assert ip_history.recover_sightings(tmp_path)
        assert read_rows(tmp_path) == [('a.test', '192.0.2.1', 10, 40, 4), queued[1]]
        assert read_rows(tmp_path, pending) == []


def test_busy_error_after_real_commit_is_not_replayed(tmp_path, monkeypatch):
    commits = []

    class LostReply(sqlite3.Connection):
        def commit(self):
            super().commit()
            commits.append(self.in_transaction)
            raise sqlite3.OperationalError('database is locked')

    data = {'one': {'type': 'A', 'values': ['192.0.2.1']}}
    with monkeypatch.context() as patch:
        def connect(root, *args, **kwargs):
            return sqlite3.connect(ip_history._private_uri(root, 'ip_history.sqlite'), uri=True, factory=LostReply)
        patch.setattr(ip_history, '_open', connect)
        assert not ip_history.record_sightings(tmp_path, 'a.test', data, 10)
    assert commits == [False]
    assert ip_history.recover_sightings(tmp_path)
    assert not (tmp_path / 'ip_history_pending.sqlite').exists()
    assert ip_history.record_sightings(tmp_path, 'a.test', data, 20)
    assert read_rows(tmp_path) == [('a.test', '192.0.2.1', 10, 20, 2)]


def test_full_spool_does_not_overwrite_prior_counts(tmp_path, monkeypatch, caplog):
    data = {'one': {'type': 'A', 'values': ['192.0.2.1']}}
    assert ip_history.record_sightings(tmp_path, 'a.test', data, 10)
    monkeypatch.setattr(ip_history, '_PENDING_PAGES', 2)
    with closing(sqlite3.connect(tmp_path / 'ip_history.sqlite')) as writer:
        writer.execute('BEGIN IMMEDIATE')
        assert not ip_history.record_sightings(tmp_path, 'a.test', data, 20)
        batch = {'one': {'type': 'A', 'values': [f'192.0.2.{i}' for i in range(250)]}}
        assert not ip_history.record_sightings(tmp_path, 'a.test', batch, 30)
        assert 'IP history write failed' in caplog.text
    assert ip_history.recover_sightings(tmp_path)
    assert read_rows(tmp_path) == [('a.test', '192.0.2.1', 10, 20, 2)]


def test_unsafe_pending_db_never_blocks_direct_writes(tmp_path):
    foreign = tmp_path / 'foreign'
    foreign.touch(mode=0o600)
    (tmp_path / 'ip_history_pending.sqlite').symlink_to(foreign)
    data = {'one': {'type': 'A', 'values': ['192.0.2.1']}}
    assert not ip_history.record_sightings(tmp_path, 'a.test', data, 10)
    assert read_rows(tmp_path) == [('a.test', '192.0.2.1', 10, 10, 1)]
    assert not ip_history.recover_sightings(tmp_path)
    assert not foreign.read_bytes()


def test_pending_file_must_respect_storage_budget(tmp_path, caplog):
    data = {'one': {'type': 'A', 'values': ['192.0.2.1']}}
    assert ip_history.record_sightings(tmp_path, 'a.test', data, 10)
    pending = tmp_path / 'ip_history_pending.sqlite'
    pending.touch(mode=0o600)
    with closing(sqlite3.connect(pending)) as db:
        db.execute('PRAGMA page_size=8192')
        db.execute('VACUUM')
        assert db.execute('PRAGMA page_size').fetchone() == (8192,)
    with closing(sqlite3.connect(tmp_path / 'ip_history.sqlite')) as writer:
        writer.execute('BEGIN IMMEDIATE')
        assert not ip_history.record_sightings(tmp_path, 'a.test', data, 20)
    assert 'IP history write failed' in caplog.text
    assert 'write deferred' not in caplog.text


def test_non_atomic_journal_keeps_first_pending_answer_until_safe_to_merge(tmp_path):
    main = tmp_path / 'ip_history.sqlite'
    main.touch(mode=0o600)
    pending = 'ip_history_pending.sqlite'
    data = {'one': {'type': 'AAAA', 'values': ['2001:db8::1']}}
    with closing(sqlite3.connect(main)) as writer:
        writer.execute('BEGIN IMMEDIATE')
        assert not ip_history.record_sightings(tmp_path, 'v6.test', data, 10)
        writer.rollback()
        assert writer.execute('PRAGMA journal_mode=WAL').fetchone() == ('wal',)
    expected = [('v6.test', '2001:db8::1', 10, 10, 1)]
    assert not ip_history.recover_sightings(tmp_path)
    assert read_rows(tmp_path, pending) == expected
    with closing(sqlite3.connect(main)) as db:
        assert db.execute('PRAGMA journal_mode=DELETE').fetchone() == ('delete',)
    assert ip_history.recover_sightings(tmp_path)
    assert read_rows(tmp_path) == expected and read_rows(tmp_path, pending) == []


def test_archive_failure_does_not_erase_last_good_or_block_monitoring(tmp_path, monkeypatch, caplog):
    app = owned_app(tmp_path, servers=['healthy'])
    monkeypatch.setattr(engine, 'collect_snapshot', success)
    try:
        assert owned_scan(app).complete
        before = read_rows(tmp_path)
        with closing(sqlite3.connect(tmp_path / 'ip_history.sqlite')) as db:
            db.execute("CREATE TRIGGER deny BEFORE UPDATE ON ip_history "
                       "BEGIN SELECT RAISE(ABORT, 'private error'); END")
        assert owned_scan(app).complete
        assert read_rows(tmp_path) == before
        assert app.delivery.store.health_snapshot()['last_error'] == 'history_persistence'
        assert 'IP history write failed' in caplog.text and 'private error' not in caplog.text
        assert load_history_files(tmp_path)['test.example']['current']['healthy']['values'] == ['192.0.2.2']
    finally:
        app.lookup.stop()
        app.delivery.stop()


def test_distinct_decoded_addresses_only_and_atomic_rollback(tmp_path):
    from monitor.ip_history import record_sightings

    rows = {'first': {'type': 'TXT', 'values': ['192.0.2.5'],
                      'decoded_ips': ['2001:db8::1', '2001:0db8::1', 'invalid']}}
    assert record_sightings(tmp_path, 'a.test', rows, 13)
    before = [('a.test', '2001:db8::1', 13, 13, 1)]
    assert read_rows(tmp_path) == before
    with closing(sqlite3.connect(tmp_path / 'ip_history.sqlite')) as db:
        db.execute("CREATE TRIGGER deny BEFORE INSERT ON ip_history WHEN NEW.ip='192.0.2.1' "
                   "BEGIN SELECT RAISE(ABORT, 'denied'); END")
    rows['second'] = {'type': 'A', 'values': ['192.0.2.1']}
    assert not record_sightings(tmp_path, 'a.test', rows, 14)
    assert read_rows(tmp_path) == before
    assert record_sightings(tmp_path, 'b.test', {'one': rows['first']}, 15)
    assert read_rows(tmp_path) == before + [('b.test', '2001:db8::1', 15, 15, 1)]


def test_cannot_replace_or_follow_an_unsafe_archive(tmp_path):
    from monitor.ip_history import record_sightings

    foreign = tmp_path / 'foreign'
    foreign.touch(mode=0o600)
    path = tmp_path / 'ip_history.sqlite'
    path.symlink_to(foreign)
    snapshots = {'dns': {'type': 'A', 'values': ['192.0.2.1']}}
    assert not record_sightings(tmp_path, 'a.test', snapshots, 10)
    assert path.is_symlink() and foreign.read_bytes() == b''


def test_bad_optional_snapshot_does_not_leave_a_partial_count(tmp_path):
    from monitor.ip_history import record_sightings

    batch = {'one': {'type': 'A', 'values': ['192.0.2.1']}, 'two': {'ts': [], 'values': 1}}
    assert not record_sightings(tmp_path, 'a.test', batch, 10)
    assert not (tmp_path / 'ip_history.sqlite').exists()


@pytest.mark.parametrize('deferred', [False, True])
def test_counts_never_silently_turn_into_rounded_totals(tmp_path, deferred):
    data = {'dns': {'type': 'A', 'values': ['192.0.2.1']}}
    assert ip_history.record_sightings(tmp_path, 'a.test', data, 10)
    archive = tmp_path / 'ip_history.sqlite'
    maximum = 2**63 - 1
    with closing(sqlite3.connect(archive)) as db, db:
        db.execute('UPDATE ip_history SET observations=?', (maximum - 1,))
    assert ip_history.record_sightings(tmp_path, 'a.test', data, 20)
    before = [('a.test', '192.0.2.1', 10, 20, maximum)]
    assert read_rows(tmp_path) == before
    # An earlier increment in the same batch must roll back too.
    batch = {'other': {'type': 'A', 'values': ['192.0.2.0']}, **data}
    if deferred:
        with closing(sqlite3.connect(archive)) as writer:
            writer.execute('BEGIN IMMEDIATE')
            assert not ip_history.record_sightings(tmp_path, 'a.test', batch, 30)
        pending = 'ip_history_pending.sqlite'
        queued = read_rows(tmp_path, pending)
        assert len(queued) == 2
        assert not ip_history.recover_sightings(tmp_path)
        assert read_rows(tmp_path, pending) == queued
    else:
        assert not ip_history.record_sightings(tmp_path, 'a.test', batch, 30)
        assert not (tmp_path / 'ip_history_pending.sqlite').exists()
    assert read_rows(tmp_path) == before


def test_pending_accumulation_overflow_preserves_the_entire_previous_batch(tmp_path):
    pending = 'ip_history_pending.sqlite'
    data = {'dns': {'type': 'A', 'values': ['192.0.2.1']}}
    assert ip_history.record_sightings(tmp_path, 'old.test', data, 10)
    before = read_rows(tmp_path)
    with closing(sqlite3.connect(tmp_path / 'ip_history.sqlite')) as writer:
        writer.execute('BEGIN IMMEDIATE')
        assert not ip_history.record_sightings(tmp_path, 'new.test', data, 20)
        with closing(sqlite3.connect(tmp_path / pending)) as db, db:
            db.execute('UPDATE ip_history SET observations=?', (2**63 - 1,))
        queued = [('new.test', '192.0.2.1', 20, 20, 2**63 - 1)]
        assert read_rows(tmp_path, pending) == queued
        batch = {'other': {'type': 'A', 'values': ['192.0.2.0']}, **data}
        assert not ip_history.record_sightings(tmp_path, 'new.test', batch, 30)
        assert read_rows(tmp_path, pending) == queued
    assert read_rows(tmp_path) == before
    assert ip_history.recover_sightings(tmp_path)
    assert read_rows(tmp_path) == queued + before
    assert read_rows(tmp_path, pending) == []


def test_inexact_legacy_pending_count_stays_pending(tmp_path):
    data = {'dns': {'type': 'A', 'values': ['192.0.2.1']}}
    assert ip_history.record_sightings(tmp_path, 'old.test', data, 10)
    before = read_rows(tmp_path)
    with closing(sqlite3.connect(tmp_path / 'ip_history.sqlite')) as writer:
        writer.execute('BEGIN IMMEDIATE')
        assert not ip_history.record_sightings(tmp_path, 'new.test', data, 20)
    pending = 'ip_history_pending.sqlite'
    with closing(sqlite3.connect(tmp_path / pending)) as db, db:
        db.execute('UPDATE ip_history SET observations=2.5')
    assert not ip_history.recover_sightings(tmp_path)
    assert read_rows(tmp_path) == before
    assert read_rows(tmp_path, pending) == [('new.test', '192.0.2.1', 20, 20, 2.5)]
