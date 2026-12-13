"""Sampling applies to unauthenticated noise only, never protected work."""
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest

from security.store import SecurityError, SecurityStore


@pytest.fixture
def accounts(tmp_path):
    now = [1000.0]
    store = SecurityStore(tmp_path / 'private' / 'auth.db', create=True, clock=lambda: now[0])
    admin = store.bootstrap('admin', 'denial test password')
    return store, admin, now


def deny(store, i, source_ip='192.0.2.1', actor=None):
    return store.audit(actor, 'access.denied', f'/path/{i}', 'denied', f'request-{i}', source_ip, status=403)


def test_anonymous_denials_have_source_and_global_budgets_before_sqlite(accounts, monkeypatch):
    store, admin, now = accounts
    first = [deny(store, i) for i in range(6)]
    assert len(set(filter(None, first))) == 3
    with monkeypatch.context() as patch:
        patch.setattr(store, '_db', lambda: pytest.fail('suppression acquired writer'))
        assert deny(store, 7) is None
    with ThreadPoolExecutor(max_workers=6) as pool:
        admitted = list(pool.map(lambda i: deny(store, i, source_ip=f'192.0.2.{i}'), range(10, 30)))
    assert len(set(filter(None, admitted))) == 5
    events = store.audit_list(action='access.denied')
    assert events['total'] == 8
    assert {event['id'] for event in events['events']} == set(filter(None, first + admitted))
    assert len({deny(store, i, actor=admin) for i in range(10)}) == 10
    assert store.audit_list(action='access.denied', user_id=admin['id'])['total'] == 10
    now[0] += 60
    assert deny(store, 31)


def test_failed_anonymous_audit_does_not_mask_storage_faults(accounts):
    store, _, _ = accounts
    with closing(sqlite3.connect(store.path)) as db, db:
        db.execute('CREATE TRIGGER refuse BEFORE INSERT ON audit_events '
                   "BEGIN SELECT RAISE(ABORT,'unavailable'); END")
    for i in range(5):
        with pytest.raises(sqlite3.DatabaseError, match='unavailable'):
            deny(store, i)
    assert store.audit_list(action='access.denied')['total'] == 0


def test_login_failure_budgets_are_independent_of_public_and_protected_audits(accounts):
    store, admin, _ = accounts
    for i in range(12):
        with pytest.raises(SecurityError) as exc:
            store.login('admin', None, '192.0.2.1', f'request-{i}')
        assert exc.value.status == (401 if i < 5 else 429)
        if exc.value.status == 401:
            deny(store, i)
    for i in range(10, 18):
        with pytest.raises(SecurityError) as exc:
            store.login(f'missing-{i}', None, f'192.0.2.{i}')
        assert exc.value.status == 401

    assert store.audit_list(action='access.denied')['total'] == 3
    assert store.audit_list(action='auth.login_limited', outcome='failure')['total'] == 3
    assert store.audit_list(action='auth.login', outcome='failure', user_id=admin['id'])['total'] == 3
    assert store.audit_list(action='auth.login', outcome='failure')['total'] == 8

    assert store.login('admin', 'denial test password', '192.0.2.100')[1] == admin
    assert store.audit_list(action='auth.login', outcome='success')['total'] == 1
    store.revoke_sessions(admin['id'], actor=admin)
    assert store.audit_list(action='session.revoke')['total'] == 1
    assert store.begin_llm_provider('fixture', admin)
    assert store.settle_llm_provider('fixture', actor=admin)
    assert store.audit_list(action='llm.provider')['total'] == 2
    for outcome in ('started', 'completed'):
        assert store.audit_llm_lifecycle('1' * 32, admin, kind='delivery', outcome=outcome)
    assert store.audit_list(action='llm.lifecycle')['total'] == 2


def test_only_public_denial_metadata_is_length_bounded(accounts):
    store, admin, _ = accounts
    long_path = '/unknown/' + 'a' * 4096
    metadata = dict(target=long_path, outcome='denied', source_ip='b' * 512, request_id='c' * 512, status=403)
    store.audit(None, 'access.denied', **metadata)
    store.audit(admin, 'access.denied', **metadata)
    protected, public = store.audit_list(action='access.denied')['events']
    assert public['target'] == long_path[:256]
    assert len(public['source_ip']) <= 64 and len(public['request_id']) <= 128
    assert all(protected[key] == value for key, value in metadata.items())
