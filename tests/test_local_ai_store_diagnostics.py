"""Instance-only storage evidence, native faults and unchanged SQL budgets."""
import importlib.util
import json
import sqlite3
from contextlib import closing, contextmanager, nullcontext

import pytest

from security.store import SecurityStore


def test_native_readonly_survives_store_boundary_without_exception_text():
    assert importlib.util.find_spec('local_ai_store_diagnostics') is not None
    from local_ai_store_diagnostics import StoreDiagnostics

    store = object.__new__(SecurityStore)
    attempts = []
    native = []

    @contextmanager
    def readonly():
        attempts.append(True)
        with closing(sqlite3.connect(':memory:')) as db:
            db.execute('CREATE TABLE audit_events (action)')
            db.execute('PRAGMA query_only=ON')
            try:
                yield db
            except sqlite3.OperationalError as error:
                native.append(error)
                raise

    store._llm_db = readonly
    before = dict(vars(store))
    with StoreDiagnostics(store) as evidence:
        with pytest.raises(sqlite3.OperationalError) as caught:
            store.ensure_llm_interlock()
        snapshot = evidence.snapshot()
        assert snapshot['count'] == len(attempts) == 1
        assert snapshot['truncated'] is snapshot['capture_failed'] is snapshot['contended'] is False
        row, = snapshot['records']
        assert row['operation'] == 'ensure_llm_interlock'
        assert row['type'] == 'OperationalError'
        assert row['sqlite_errorcode'] == sqlite3.SQLITE_READONLY
        assert row['sqlite_errorname'] == 'SQLITE_READONLY'
        assert row['sqlite_errorcode_valid'] is row['sqlite_errorname_valid'] is True
        assert any(frame['file'] == 'store.py' and frame['function'] == 'ensure_llm_interlock'
                   for frame in row['frames'])
        assert caught.value is native[0]
        assert str(caught.value) not in json.dumps(snapshot)
    assert vars(store) == before


OPERATIONS = ('authorize_session', 'authenticate', 'llm_provider_state',
              'begin_llm_provider', 'settle_llm_provider', 'reject_llm_provider',
              'audit_llm_lifecycle', 'ensure_llm_interlock')


@pytest.mark.parametrize('operation', OPERATIONS)
def test_each_selected_boundary_records_synthetic_error_once_and_restores_owned_binding(operation, monkeypatch):
    from local_ai_store_diagnostics import StoreDiagnostics

    # Deliberately injected attributes test propagation, NOT native provenance.
    error = sqlite3.OperationalError('PRIVATE_SENTINEL')
    error.sqlite_errorcode = sqlite3.SQLITE_READONLY
    error.sqlite_errorname = 'SQLITE_READONLY'
    store, other = object.__new__(SecurityStore), object.__new__(SecurityStore)
    calls = []
    sentinel = object()
    monkeypatch.setenv('STORE_DIAGNOSTIC_SECRET', 'PRIVATE_SENTINEL')

    def fail(*args, **kwargs):
        calls.append((args, kwargs))
        raise error

    setattr(store, operation, fail)
    before = dict(vars(store))
    class_methods = {name: getattr(SecurityStore, name) for name in OPERATIONS}
    with StoreDiagnostics(store) as evidence:
        with pytest.raises(sqlite3.OperationalError) as caught:
            getattr(store, operation)(sentinel, secret='PRIVATE_SENTINEL')
        assert caught.value is error
        assert calls == [((sentinel,), {'secret': 'PRIVATE_SENTINEL'})]
        assert vars(other) == {}
        assert all(getattr(SecurityStore, name) is value for name, value in class_methods.items())
        snapshot = evidence.snapshot()
        assert snapshot['count'] == len(snapshot['records']) == 1
        row, = snapshot['records']
        assert set(row) == {'operation', 'type', 'sqlite_errorcode', 'sqlite_errorname',
                           'sqlite_errorcode_valid', 'sqlite_errorname_valid', 'capture_failed',
                           'frames_truncated', 'frames'}
        assert row['operation'] == operation
        assert row['sqlite_errorcode'] == sqlite3.SQLITE_READONLY
        assert row['sqlite_errorname'] == 'SQLITE_READONLY'
        assert all(set(frame) == {'file', 'function', 'line'} for frame in row['frames'])
        assert 'PRIVATE_SENTINEL' not in json.dumps(snapshot)
    assert vars(store) == before
    assert getattr(store, operation) is fail


@pytest.mark.parametrize('operation', OPERATIONS)
@pytest.mark.parametrize('value', [False, None, object()])
def test_success_or_refusal_returns_identical_value_without_retry_or_record(operation, value):
    from local_ai_store_diagnostics import StoreDiagnostics

    store = object.__new__(SecurityStore)
    calls = []

    def original(*args, **kwargs):
        calls.append((args, kwargs))
        return value

    setattr(store, operation, original)
    with StoreDiagnostics(store) as evidence:
        assert getattr(store, operation)('PRIVATE_SENTINEL', touch=False) is value
        assert calls == [(('PRIVATE_SENTINEL',), {'touch': False})]
        assert evidence.snapshot() == {'records': [], 'count': 0, 'truncated': False,
                                       'capture_failed': False, 'contended': False}
    assert getattr(store, operation) is original


def test_same_observer_reentry_refuses_without_losing_outer_bindings():
    from local_ai_store_diagnostics import StoreDiagnostics

    store = object.__new__(SecurityStore)
    evidence = StoreDiagnostics(store)
    with evidence:
        installed = dict(vars(store))
        with pytest.raises(RuntimeError):
            evidence.__enter__()
        assert vars(store) == installed
    assert vars(store) == {}
    with evidence:
        assert set(vars(store)) == set(OPERATIONS)
    assert vars(store) == {}


@pytest.mark.parametrize('failure_at', range(1, 9))
def test_registration_fault_rolls_back_before_mutation(failure_at, monkeypatch):
    from local_ai_store_diagnostics import StoreDiagnostics

    store = object.__new__(SecurityStore)
    for name in OPERATIONS[::2]:
        setattr(store, name, getattr(store, name))
    before = dict(vars(store))
    evidence = StoreDiagnostics(store)
    callback = evidence._stack.callback
    failure = MemoryError('PRIVATE_SENTINEL')
    calls = []

    def register(*args, **kwargs):
        calls.append(True)
        if len(calls) == failure_at:
            raise failure
        return callback(*args, **kwargs)

    monkeypatch.setattr(evidence._stack, 'callback', register)
    with pytest.raises(MemoryError) as caught:
        evidence.__enter__()
    assert caught.value is failure
    assert len(calls) == failure_at
    assert vars(store) == before
    assert all(vars(store)[key] is value for key, value in before.items())


@pytest.mark.parametrize('operation', OPERATIONS)
@pytest.mark.parametrize('after_mutation', [False, True])
def test_assignment_fault_rolls_back_owned_and_inherited_bindings(operation, after_mutation):
    from local_ai_store_diagnostics import StoreDiagnostics

    failure = KeyboardInterrupt('PRIVATE_SENTINEL')

    class FragileStore(SecurityStore):
        def __setattr__(self, name, value):
            if self.__dict__.get('_armed') and name == operation:
                self.__dict__['_armed'] = False
                if after_mutation:
                    super().__setattr__(name, value)
                raise failure
            super().__setattr__(name, value)

    store = object.__new__(FragileStore)
    for name in OPERATIONS[::2]:
        setattr(store, name, getattr(store, name))
    store._armed = False
    before = dict(vars(store))
    store._armed = True
    evidence = StoreDiagnostics(store)
    with pytest.raises(KeyboardInterrupt) as caught:
        evidence.__enter__()
    assert caught.value is failure
    assert vars(store) == before
    assert all(vars(store)[key] is value for key, value in before.items())


@pytest.mark.parametrize('fault', ['error_record', 'append'])
def test_recording_failure_cannot_mask_original_baseexception(fault, monkeypatch):
    import local_ai_store_diagnostics as diagnostics

    class Unprintable(KeyboardInterrupt):
        def __str__(self):
            pytest.fail('exception prose must not be read')

    original = Unprintable('PRIVATE_SENTINEL')
    store = object.__new__(SecurityStore)

    def fail():
        raise original

    def unavailable(*args, **kwargs):
        raise MemoryError('PRIVATE_SENTINEL')

    store.llm_provider_state = fail
    with diagnostics.StoreDiagnostics(store) as evidence:
        if fault == 'error_record':
            monkeypatch.setattr(diagnostics, 'error_record', unavailable)
        else:
            monkeypatch.setattr(evidence._records, '_append', unavailable)
        with pytest.raises(Unprintable) as caught:
            store.llm_provider_state()
        assert caught.value is original
        assert evidence.snapshot()['capture_failed'] is True
        assert evidence.snapshot()['records'] == []
    assert store.llm_provider_state is fail


def test_records_frames_and_counts_are_bounded_copied_and_nonblocking():
    from local_ai_store_diagnostics import StoreDiagnostics

    store = object.__new__(SecurityStore)

    def deep(depth):
        if depth:
            return deep(depth - 1)
        raise ValueError('PRIVATE_SENTINEL')

    store.llm_provider_state = lambda: deep(30)
    with StoreDiagnostics(store) as evidence:
        for _ in range(20):
            with pytest.raises(ValueError):
                store.llm_provider_state()
        snapshot = evidence.snapshot()
        assert set(snapshot) == {'records', 'count', 'truncated', 'capture_failed', 'contended'}
        assert snapshot['count'] == 20 and len(snapshot['records']) == 16
        assert snapshot['truncated'] is True and snapshot['contended'] is False
        assert all(len(row['frames']) == 16 and row['frames_truncated'] for row in snapshot['records'])
        assert 'PRIVATE_SENTINEL' not in json.dumps(snapshot)
        snapshot['records'][0]['frames'].clear()
        assert len(evidence.snapshot()['records'][0]['frames']) == 16
        with evidence._records._lock:
            with pytest.raises(ValueError):
                store.llm_provider_state()
        assert evidence.snapshot()['contended'] is True
        assert evidence.snapshot()['count'] == 20
        evidence._records._count = 999999999
        for _ in range(2):
            with pytest.raises(ValueError):
                store.llm_provider_state()
        assert evidence.snapshot()['count'] == 1000000000


def test_distinct_nested_observers_restore_the_enclosing_wrapper():
    from local_ai_store_diagnostics import StoreDiagnostics

    store = object.__new__(SecurityStore)
    failure = RuntimeError('PRIVATE_SENTINEL')

    def original():
        raise failure

    store.llm_provider_state = original
    with StoreDiagnostics(store) as outer:
        installed = dict(vars(store))
        with StoreDiagnostics(store) as inner:
            with pytest.raises(RuntimeError) as caught:
                store.llm_provider_state()
            assert caught.value is failure
        assert vars(store) == installed
        assert inner.snapshot()['count'] == outer.snapshot()['count'] == 1
    assert store.llm_provider_state is original
    assert set(vars(store)) == {'llm_provider_state'}


@pytest.fixture
def real_store(tmp_path):
    store = SecurityStore(tmp_path / 'security' / 'auth.db', create=True)
    now = store.clock()
    with store._db() as db:
        db.execute('INSERT INTO users VALUES(?,?,?,?,?,?)', ('a' * 32, 'fixture', 'unused', 'admin', 1, 0))
        db.execute('INSERT INTO sessions VALUES(?,?,?,?,?,?)',
                   ('b' * 32, store._digest('PRIVATE_SENTINEL'), 'a' * 32, now, now, now + 3600))
    return store


@pytest.mark.parametrize('operation', (*OPERATIONS, 'authenticate_touch'))
def test_real_store_sql_attempts_permissions_and_budgets_match_unobserved_control(real_store, monkeypatch, operation):
    import security.store as storage
    from local_ai_store_diagnostics import StoreDiagnostics

    original_connect = sqlite3.connect
    connections, statements, progress = [], [], []

    class Connection(sqlite3.Connection):
        def execute(self, statement, *args, **kwargs):
            statements.append(statement)
            return super().execute(statement, *args, **kwargs)

        def set_progress_handler(self, callback, n):
            progress.append((callback is not None, n))
            return super().set_progress_handler(callback, n)

    def connect(*args, **kwargs):
        connections.append((args, dict(kwargs)))
        return original_connect(*args, factory=Connection, **kwargs)

    calls = {
        'authorize_session': (('b' * 32, 'a' * 32, ('admin',)), {}),
        'authenticate': (('PRIVATE_SENTINEL',), {'touch': False}),
        'authenticate_touch': (('PRIVATE_SENTINEL',), {}),
        'llm_provider_state': ((), {}),
        'begin_llm_provider': (('c' * 32, None), {}),
        'settle_llm_provider': (('c' * 32,), {}),
        'reject_llm_provider': (('c' * 32,), {'http_status': 429}),
        'audit_llm_lifecycle': (('c' * 32, None), {'kind': 'delivery', 'outcome': 'started'}),
        'ensure_llm_interlock': ((), {}),
    }
    modes = (real_store.path.stat().st_mode, real_store.path.parent.stat().st_mode)
    method = 'authenticate' if operation == 'authenticate_touch' else operation
    args, kwargs = calls[operation]
    cohorts = []
    for observed in (False, True):
        # Restore fixture state outside the measured call, not via the observer.
        with real_store._db() as db:
            db.execute('DELETE FROM audit_events')
        if operation in ('settle_llm_provider', 'reject_llm_provider'):
            assert real_store.begin_llm_provider('c' * 32, None)
        connections.clear()
        statements.clear()
        progress.clear()
        evidence = StoreDiagnostics(real_store)
        with monkeypatch.context() as patcher:
            patcher.setattr(storage.sqlite3, 'connect', connect)
            with evidence if observed else nullcontext():
                result = getattr(real_store, method)(*args, **kwargs)
            snapshot = evidence.snapshot()
        assert snapshot['records'] == [] and snapshot['count'] == 0
        assert len(connections) == 1
        assert connections[0][1] == {'uri': True, 'timeout': storage._AI_BUSY_SECONDS}
        assert progress == [(True, 1000)]
        mode = 'ro' if method in ('authorize_session', 'authenticate', 'llm_provider_state') else 'rw'
        assert connections[0][0] == (real_store.path.as_uri() + '?mode=' + mode,)
        if operation == 'authenticate_touch':
            # The fixture's session is fresh. Even a requested touch must not
            # acquire a writer until the renewal interval has elapsed.
            assert result is not None and statements and all(sql.startswith('SELECT') for sql in statements)
        cohorts.append((result, list(connections), list(statements), list(progress)))
    assert cohorts[0] == cohorts[1]
    assert storage._AI_BUSY_SECONDS == 0.25 and storage._AI_SQL_SECONDS == 1.0
    assert (real_store.path.stat().st_mode, real_store.path.parent.stat().st_mode) == modes


def test_native_busy_is_not_retried_or_translated_by_observer(real_store, monkeypatch):
    from local_ai_store_diagnostics import StoreDiagnostics

    original_connect = sqlite3.connect
    attempts = []

    def connect(*args, **kwargs):
        attempts.append((args, kwargs))
        return original_connect(*args, **kwargs)

    with closing(original_connect(real_store.path)) as blocker:
        blocker.execute('BEGIN IMMEDIATE')
        with monkeypatch.context() as patcher:
            patcher.setattr(sqlite3, 'connect', connect)
            # Both attempts face the same real writer lock; no retry in either.
            for observed in (False, True):
                attempts.clear()
                evidence = StoreDiagnostics(real_store)
                with evidence if observed else nullcontext():
                    with pytest.raises(sqlite3.OperationalError) as caught:
                        real_store.begin_llm_provider('c' * 32, None)
                assert caught.value.sqlite_errorcode == sqlite3.SQLITE_BUSY
                assert caught.value.sqlite_errorname == 'SQLITE_BUSY'
                assert len(attempts) == 1 and attempts[0][1] == {'uri': True, 'timeout': 0.25}
                if observed:
                    row, = evidence.snapshot()['records']
                    assert row['operation'] == 'begin_llm_provider'
                    assert row['sqlite_errorcode'] == sqlite3.SQLITE_BUSY
                    assert row['sqlite_errorname'] == 'SQLITE_BUSY'
        blocker.rollback()
    assert real_store.llm_provider_state() == {'blocked': False, 'job_id': None, 'outcome': 'absent'}


def test_native_interrupt_metadata_precedes_actual_service_authorize_sanitation(real_store, monkeypatch):
    from local_ai.contracts import AIError
    from local_ai.service import LocalAIService
    from local_ai_store_diagnostics import StoreDiagnostics

    original_connect = sqlite3.connect
    native, attempts, budgets = [], [], []

    class Interrupted(sqlite3.Connection):
        def set_progress_handler(self, callback, n):
            budgets.append(n)
            # Explicit fault injection into SQLite's VM, not fabricated attrs.
            return super().set_progress_handler(lambda: 1, 1)

        def execute(self, *args, **kwargs):
            try:
                return super().execute(*args, **kwargs)
            except sqlite3.OperationalError as error:
                native.append(error)
                raise

    def connect(*args, **kwargs):
        attempts.append(kwargs)
        return original_connect(*args, factory=Interrupted, **kwargs)

    service = object.__new__(LocalAIService)
    service._store = real_store
    actor = {'id': 'a' * 32, 'session_id': 'b' * 32}
    monkeypatch.setattr(sqlite3, 'connect', connect)
    with StoreDiagnostics(real_store) as evidence:
        with pytest.raises(AIError) as caught:
            service._authorize(actor)
        assert caught.value.code == 'audit_unavailable'
        assert caught.value.__context__ is native[0] and caught.value.__suppress_context__ is True
        assert len(native) == len(attempts) == 1 and budgets == [1000]
        assert attempts == [{'uri': True, 'timeout': 0.25}]
        row, = evidence.snapshot()['records']
        assert row['operation'] == 'authorize_session'
        assert row['type'] == 'OperationalError'
        assert row['sqlite_errorcode'] == native[0].sqlite_errorcode == sqlite3.SQLITE_INTERRUPT
        assert row['sqlite_errorname'] == native[0].sqlite_errorname == 'SQLITE_INTERRUPT'
        assert any(frame['function'] == 'authorize_session' and frame['file'] == 'store.py'
                   for frame in row['frames'])
        assert 'PRIVATE_SENTINEL' not in json.dumps(evidence.snapshot())


def test_application_fixture_captures_store_error_before_translation_and_retires_hooks(tmp_path, monkeypatch):
    import http_server
    import local_ai_app_fixture as fixture
    from local_ai.contracts import AIError
    from local_ai_store_diagnostics import StoreDiagnostics

    observers, handlers, installed_before_start, retired_before_exit = [], [], [], []
    bindings = []
    original_make_handler = http_server.make_handler
    original_read = SecurityStore._read_db
    armed, native = [], []

    class Observed(StoreDiagnostics):
        def __enter__(self):
            bindings.append(dict(vars(self._store)))
            value = super().__enter__()
            observers.append(self)
            return value

        def __exit__(self, *exc):
            retired_before_exit.append(all(thread is None or not thread.is_alive()
                for handler in handlers
                for thread in (handler.local_ai._worker, handler.local_ai._maintenance_worker)))
            return super().__exit__(*exc)

    def make_handler(*args, **kwargs):
        installed_before_start.append(bool(observers))
        handler = original_make_handler(*args, **kwargs)
        handlers.append(handler)
        return handler

    @contextmanager
    def interrupt(store):
        with original_read(store) as db:
            if armed:
                # Deliberate native VM interruption, not a claim about hosted CI.
                db.set_progress_handler(lambda: 1, 1)
            try:
                yield db
            except sqlite3.OperationalError as error:
                native.append(error)
                raise

    monkeypatch.setattr(fixture, 'StoreDiagnostics', Observed, raising=False)
    monkeypatch.setattr(http_server, 'make_handler', make_handler)
    monkeypatch.setattr(SecurityStore, '_read_db', interrupt)
    with fixture.application(tmp_path / 'app', monkeypatch) as app:
        assert 'store_diagnostics' in app.snapshot(), 'worker artifacts must retain store-boundary evidence'
        assert installed_before_start == [True] and len(observers) == 1
        armed.append(True)
        try:
            with pytest.raises(AIError) as caught:
                handlers[0].local_ai._authorize({'id': 'a' * 32, 'session_id': 'b' * 32})
        finally:
            armed.clear()
        assert caught.value.code == 'audit_unavailable'
        assert caught.value.__context__ is native[0]
        snapshot = app.snapshot()['store_diagnostics']
        row, = snapshot['records']
        assert snapshot['count'] == len(native) == 1
        assert row['operation'] == 'authorize_session'
        assert row['sqlite_errorcode'] == sqlite3.SQLITE_INTERRUPT
        assert row['sqlite_errorname'] == 'SQLITE_INTERRUPT'
        assert 'PRIVATE_SENTINEL' not in json.dumps(snapshot)
    assert retired_before_exit == [True]
    assert vars(observers[0]._store) == bindings[0]
    assert all(vars(observers[0]._store)[name] is value for name, value in bindings[0].items())


def test_browser_manifest_binds_executed_store_observer():
    import hashlib
    import test_local_ai_app_browser as browser

    name = 'tests/local_ai_store_diagnostics.py'
    manifest = browser.source_manifest()
    assert name in manifest, 'the store observer must be part of the executed source manifest'
    assert manifest[name]['sha256'] == hashlib.sha256((browser.ROOT / name).read_bytes()).hexdigest()
