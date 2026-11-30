"""Consumer-owned parallel generators retire before retained failures escape."""
import asyncio
import inspect
import threading
from types import SimpleNamespace

import pytest

from models import DomainSpec, Snapshot
from monitor import engine
from monitor.runtime_state import get_state_version, state_lock
from test_stage4_legacy_publication_failures import changed, cycle, owner, watch_bumps


def observe_owned(monkeypatch):
    """Retain the real generator and delegate every real executor shutdown."""
    observed = SimpleNamespace(generators=[], shutdowns=[], owner=threading.current_thread())
    real_parallel = engine._parallel_results
    real_shutdown = engine.ThreadPoolExecutor.shutdown

    def parallel(*args, **kwargs):
        result = real_parallel(*args, **kwargs)
        observed.generators.append(result)
        return result

    def shutdown(executor, wait=True, *, cancel_futures=False):
        event = {
            'thread': threading.current_thread(),
            'state_lock_owned': state_lock()._is_owned(),
            'wait': wait,
            'cancel_futures': cancel_futures,
            'workers': tuple(executor._threads),
        }
        observed.shutdowns.append(event)
        try:
            return real_shutdown(executor, wait=wait, cancel_futures=cancel_futures)
        finally:
            event['alive_after'] = tuple(worker.is_alive() for worker in event['workers'])

    monkeypatch.setattr(engine, '_parallel_results', parallel)
    monkeypatch.setattr(engine.ThreadPoolExecutor, 'shutdown', shutdown)
    return observed


def assert_retired(observed):
    assert len(observed.generators) == 1
    result = observed.generators[0]
    assert inspect.getgeneratorstate(result) == inspect.GEN_CLOSED
    assert result.gi_frame is None
    assert len(observed.shutdowns) == 1
    event = observed.shutdowns[0]
    assert event['thread'] is observed.owner
    assert not event['state_lock_owned']
    assert event['wait'] is True and event['cancel_futures'] is False
    assert len(event['workers']) == 1 and event['alive_after'] == (False,)


def close_retained(observed):
    # Even the expected RED must not strand an executor in pytest's traceback cycle.
    for result in observed.generators:
        result.close()


def test_natural_history_failure_closes_owned_results_before_exception_release(monkeypatch):
    o, repo, lease = owner({'a.test': {}},
        {'a.test': {'meta': {}, 'events': [], 'current': None}})
    observed = observe_owned(monkeypatch)
    bumps = watch_bumps(monkeypatch)
    monkeypatch.setattr(engine, 'collect_snapshot', lambda *_: changed())
    before = get_state_version()
    try:
        with pytest.raises(TypeError) as caught:
            cycle(o, repo, lease)
        assert str(caught.value) == "'NoneType' object does not support item assignment"
        assert lease.current == {'r': changed().snapshot.to_dict()}
        assert lease.history == {'meta': {}, 'events': [], 'current': None}
        assert lease.current is o.current['a.test'] and lease.history is o.history['a.test']
        assert repo.valid(lease)
        assert get_state_version() == before + 1 and bumps == [before + 1]
        # Keep ExceptionInfo and the exact generator alive: no gc.collect or clearing.
        assert caught.traceback is not None
        assert_retired(observed)
        assert str(caught.value) == "'NoneType' object does not support item assignment"
    finally:
        close_retained(observed)


def run_cycle(o, repo, lease, **kwargs):
    # Same legacy owner/cycle inputs, with explicit borrowed-input controls.
    return engine.run_domain_cycle(
        domain=DomainSpec('a.test'), servers=['r'], current_results=o.current,
        history=o.history, history_dir=repo.history_dir, query_fail_counts={},
        state_repository=repo, target_lease=lease, max_workers=1, **kwargs)


def revoke(o, repo):
    # A real provider reconfiguration retires the lease without deleting history.
    with o.lock:
        repo.configure(dict(o.config, servers=['replacement']))


def test_normal_exhaustion_retires_owned_executor(monkeypatch):
    o, repo, lease = owner({'a.test': {}},
        {'a.test': {'meta': {}, 'events': [], 'current': {}}})
    observed = observe_owned(monkeypatch)
    monkeypatch.setattr(engine, 'collect_snapshot', lambda *_: changed())
    bumps = watch_bumps(monkeypatch)
    before = get_state_version()
    try:
        assert run_cycle(o, repo, lease, persist_candidate=False, summarize=False) == [
            ('192.0.2.2', 'a.test', 'A')]
        assert lease.current == lease.history['current'] == {'r': changed().snapshot.to_dict()}
        assert repo.valid(lease)
        assert get_state_version() == before + 1 and bumps == [before + 1]
        assert_retired(observed)
    finally:
        close_retained(observed)


def test_post_yield_revocation_retires_owned_executor_without_publication(monkeypatch):
    hist = {'meta': {}, 'events': [], 'current': {}}
    o, repo, lease = owner({'a.test': {}}, {'a.test': hist})
    observed = observe_owned(monkeypatch)
    monkeypatch.setattr(engine, 'collect_snapshot', lambda *_: changed())
    real_label = engine.provider_label
    revoked = []

    def label(*args):
        if observed.generators and not revoked:
            result = observed.generators[0]
            assert inspect.getgeneratorstate(result) == inspect.GEN_SUSPENDED
            assert not state_lock()._is_owned()
            revoke(o, repo)
            revoked.append(True)
        return real_label(*args)

    monkeypatch.setattr(engine, 'provider_label', label)
    before = get_state_version()
    try:
        assert cycle(o, repo, lease) == []
        assert revoked == [True] and not repo.valid(lease)
        assert lease.current == {} and lease.history is hist
        assert hist == {'meta': {}, 'events': [], 'current': {}}
        # Only real reconfiguration advanced the version; the stale result did not.
        assert get_state_version() == before + 1
        assert_retired(observed)
    finally:
        close_retained(observed)


@pytest.mark.parametrize('exception_type', [KeyboardInterrupt, asyncio.CancelledError])
def test_consumer_base_exception_keeps_identity_fence_and_owned_cleanup(exception_type, monkeypatch):
    snap = Snapshot(type='A', values=['192.0.2.1'], ts=1).to_dict()
    hist = {'meta': {'first_seen': 1}, 'events': [{'ts': 1}], 'current': {'r': dict(snap)}}
    o, repo, lease = owner({'a.test': {'r': snap}}, {'a.test': hist})
    observed = observe_owned(monkeypatch)
    monkeypatch.setattr(engine, 'collect_snapshot', lambda *_: changed())
    failure = exception_type('publication interrupted')
    interrupted = []

    def interrupt(events):
        assert state_lock()._is_owned()
        assert events is hist['events'] and len(events) == 2
        interrupted.append(True)
        raise failure

    monkeypatch.setattr(engine, 'trim_history_events', interrupt)
    bumps = watch_bumps(monkeypatch)
    before = get_state_version()
    try:
        with pytest.raises(exception_type) as caught:
            cycle(o, repo, lease)
        assert caught.value is failure and str(caught.value) == 'publication interrupted'
        assert interrupted == [True]
        assert lease.current == hist['current'] == {'r': snap}
        assert hist['meta'] == {'first_seen': 1} and len(hist['events']) == 2
        assert repo.valid(lease)
        assert get_state_version() == before + 1 and bumps == [before + 1]
        assert_retired(observed)
        assert caught.value is failure
    finally:
        close_retained(observed)


class BorrowedResults:
    def __init__(self, items, on_first=None):
        self.items = iter(items)
        self.on_first = on_first
        self.next_calls = 0
        self.close_calls = 0

    def __iter__(self):
        return self

    def __next__(self):
        self.next_calls += 1
        if self.next_calls == 1 and self.on_first is not None:
            self.on_first()
        return next(self.items)

    def close(self):
        self.close_calls += 1


@pytest.mark.parametrize('exit_kind', ['normal', 'history_failure', 'revoked', 'cancelled', 'invalid_before_start'])
def test_borrowed_results_are_never_closed_or_drained(exit_kind, monkeypatch):
    hist = {'meta': {}, 'events': [], 'current': None if exit_kind == 'history_failure' else {}}
    o, repo, lease = owner({'a.test': {}}, {'a.test': hist})
    failure = asyncio.CancelledError('borrowed publication interrupted')
    interrupted = []

    def no_parallel(*args, **kwargs):
        pytest.fail('borrowed results must not acquire an executor')

    def interrupt(snapshot):
        interrupted.append(True)
        raise failure

    monkeypatch.setattr(engine, '_parallel_results', no_parallel)
    monkeypatch.setattr(engine, 'collect_snapshot', no_parallel)
    if exit_kind == 'cancelled':
        monkeypatch.setattr(engine, '_snapshot_dict', interrupt)
    if exit_kind == 'invalid_before_start':
        revoke(o, repo)
    borrowed = BorrowedResults(
        [('r', changed(), None), ('r', changed(), None)],
        on_first=(lambda: revoke(o, repo)) if exit_kind == 'revoked' else None)
    before = get_state_version()
    args = dict(collected_results=borrowed, persist_candidate=False, summarize=False)
    if exit_kind == 'history_failure':
        with pytest.raises(TypeError) as caught:
            run_cycle(o, repo, lease, **args)
        assert str(caught.value) == "'NoneType' object does not support item assignment"
        assert lease.current == {'r': changed().snapshot.to_dict()} and hist['current'] is None
    elif exit_kind == 'cancelled':
        with pytest.raises(asyncio.CancelledError) as caught:
            run_cycle(o, repo, lease, **args)
        assert caught.value is failure and interrupted == [True]
        assert lease.current == {} and hist == {'meta': {}, 'events': [], 'current': {}}
    else:
        result = run_cycle(o, repo, lease, **args)
        assert result == ([('192.0.2.2', 'a.test', 'A')] if exit_kind == 'normal' else [])
        if exit_kind == 'normal':
            assert lease.current == hist['current'] == {'r': changed().snapshot.to_dict()}
        else:
            assert not repo.valid(lease) and lease.current == {}
            assert hist == {'meta': {}, 'events': [], 'current': {}}
    expected_next = 3 if exit_kind == 'normal' else 0 if exit_kind == 'invalid_before_start' else 1
    assert borrowed.next_calls == expected_next and borrowed.close_calls == 0
    assert get_state_version() == before + (exit_kind in ('normal', 'history_failure', 'revoked'))
    if exit_kind != 'normal':
        # The unconsumed suffix remains the caller's to use, not cleanup work.
        assert next(borrowed)[0] == 'r'
        assert borrowed.close_calls == 0
