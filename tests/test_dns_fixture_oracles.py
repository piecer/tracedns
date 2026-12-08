"""Exercise DNS fault oracles after real, owned admission collisions."""
import contextlib
import errno
import socket
import threading

import pytest

import test_dns_fixture_lifecycle as lifecycle


# Captured before the per-test tracker is installed; blockers have another owner.
_NATIVE_SOCKET = socket.socket
socket_tracker = lifecycle.socket_tracker
FAULT_PHASES = ('listen', 'timeout', 'thread-0', 'thread-1', 'body-assertion', 'body-address-in-use')


@contextlib.contextmanager
def prior_tcp_collision(monkeypatch, socket_tracker, repeat_blocked_port):
    socket_class, _ = socket_tracker
    original_bind = socket_class.bind
    state = {'blocker': None, 'collisions': 0, 'repeated': False}
    with contextlib.ExitStack() as cleanup:
        def bind(sock, address):
            blocker = state['blocker']
            if sock.type == socket.SOCK_DGRAM and repeat_blocked_port and blocker and not state['repeated']:
                result = original_bind(sock, blocker.getsockname())
                state['repeated'] = True
                return result
            if sock.type == socket.SOCK_STREAM and blocker is None:
                blocker = cleanup.enter_context(_NATIVE_SOCKET(socket.AF_INET, socket.SOCK_STREAM))
                try:
                    blocker.bind(address)
                except OSError as exc:
                    blocker.close()
                    if exc.errno != errno.EADDRINUSE:
                        raise
                    # Another owner may already occupy this candidate. Let the
                    # real fixture reject it; do not assume the next one is free.
                else:
                    blocker.listen(1)
                    state['blocker'] = blocker
            try:
                return original_bind(sock, address)
            except OSError as exc:
                blocker = state['blocker']
                if (sock.type == socket.SOCK_STREAM and exc.errno == errno.EADDRINUSE
                        and blocker is not None and address == blocker.getsockname()):
                    state['collisions'] += 1
                raise

        monkeypatch.setattr(socket_class, 'bind', bind)
        yield state


def invoke_fault_oracle(monkeypatch, socket_tracker, phase):
    if phase in ('listen', 'timeout'):
        lifecycle.test_dns_fixture_does_not_retry_other_setup_errors(monkeypatch, socket_tracker, phase)
    elif phase.startswith('thread-'):
        lifecycle.test_dns_fixture_cleans_up_partial_thread_start(monkeypatch, socket_tracker, int(phase[-1]))
    else:
        error = (AssertionError('body failed') if phase == 'body-assertion'
                 else OSError(errno.EADDRINUSE, 'body failed'))
        lifecycle.test_dns_fixture_never_retries_test_body(monkeypatch, socket_tracker, error)


@pytest.mark.parametrize('phase', FAULT_PHASES)
@pytest.mark.parametrize('repeat_blocked_port', [False, True], ids=['one-collision', 'repeated-collision'])
def test_fault_oracle_accepts_prior_admission_collisions(monkeypatch, socket_tracker, phase, repeat_blocked_port):
    _, created = socket_tracker
    with prior_tcp_collision(monkeypatch, socket_tracker, repeat_blocked_port) as state:
        invoke_fault_oracle(monkeypatch, socket_tracker, phase)
        assert state['collisions'] >= (2 if repeat_blocked_port else 1)
        assert state['repeated'] is repeat_blocked_port
        assert state['blocker'] is not None and state['blocker'].fileno() >= 0
        assert (6 if repeat_blocked_port else 4) <= len(created) <= 32
        assert all(sock.fileno() == -1 for sock in created)


@pytest.mark.parametrize('phase', FAULT_PHASES)
def test_fault_oracle_rejects_post_boundary_allocation(monkeypatch, socket_tracker, phase):
    original = lifecycle.dns_wire._dns_fixture
    mutated = []

    @contextlib.contextmanager
    def allocate_after_fault(patch, mode):
        try:
            with original(patch, mode) as seen:
                yield seen
        except (OSError, RuntimeError, AssertionError):
            # Deliberately wrong: the hook is not repeated, the same error is
            # re-raised and every socket closes, but new allocation still occurs.
            with lifecycle.dns_wire._dns_sockets():
                mutated.append(True)
            raise

    monkeypatch.setattr(lifecycle.dns_wire, '_dns_fixture', allocate_after_fault)
    with pytest.raises(AssertionError, match='socket allocations changed after boundary'):
        invoke_fault_oracle(monkeypatch, socket_tracker, phase)
    assert mutated == [True]
    assert all(sock.fileno() == -1 for sock in socket_tracker[1])


def test_boundary_oracle_requires_observed_snapshot():
    with pytest.raises(AssertionError, match='boundary was not observed'):
        lifecycle._assert_allocations_unchanged([], None)


def test_boundary_oracle_accepts_the_same_objects():
    first, second = object(), object()
    lifecycle._assert_allocations_unchanged([first, second], (first, second))
    lifecycle._assert_allocations_unchanged([], ())


@pytest.mark.parametrize('change', ['append', 'remove', 'replace', 'reorder'])
def test_boundary_oracle_rejects_count_or_identity_changes(change):
    class EqualValue:
        def __eq__(self, other):
            return isinstance(other, EqualValue)

    first, second = EqualValue(), EqualValue()
    snapshot = (first, second)
    changes = {'append': [first, second, EqualValue()], 'remove': [first],
               'replace': [first, EqualValue()], 'reorder': [second, first]}
    with pytest.raises(AssertionError, match='socket (allocations|identities) changed after boundary'):
        lifecycle._assert_allocations_unchanged(changes[change], snapshot)


@pytest.mark.parametrize('phase', ['listen', 'timeout', 'thread-0', 'thread-1'])
def test_post_admission_address_in_use_is_not_retried(monkeypatch, socket_tracker, phase):
    socket_class, created = socket_tracker
    error = OSError(errno.EADDRINUSE, 'failure after socket admission')
    calls, threads = [], []
    snapshot = None
    original_start = threading.Thread.start

    def fail():
        nonlocal snapshot
        snapshot = tuple(created)
        calls.append(phase)
        raise error

    def start(thread):
        threads.append(thread)
        if len(threads) == int(phase[-1]) + 1:
            fail()
        original_start(thread)

    with prior_tcp_collision(monkeypatch, socket_tracker, True) as state:
        if phase == 'listen':
            monkeypatch.setattr(socket_class, 'listen', lambda *args: fail())
        elif phase == 'timeout':
            monkeypatch.setattr(socket_class, 'settimeout', lambda *args: fail())
        else:
            monkeypatch.setattr(threading.Thread, 'start', start)
        with pytest.raises(OSError) as caught:
            with lifecycle.dns_wire._dns_fixture(monkeypatch, 'a'):
                pytest.fail('post-admission failure must not be accepted')
        assert caught.value is error
        assert calls == [phase], 'post-admission EADDRINUSE was retried'
        lifecycle._assert_allocations_unchanged(created, snapshot)
        assert all(not thread.is_alive() for thread in threads)
        assert all(sock.fileno() == -1 for sock in created)
        assert state['collisions'] >= 2 and state['repeated'] is True
        assert state['blocker'].fileno() >= 0


@pytest.mark.parametrize('phase', ['listen', 'timeout', 'thread-0', 'thread-1'])
def test_post_admission_oracle_rejects_an_expanded_retry_region(monkeypatch, socket_tracker, phase):
    original = lifecycle.dns_wire._dns_fixture
    retried = []

    @contextlib.contextmanager
    def wrong_retry_region(patch, mode):
        for attempt in range(2):
            try:
                with original(patch, mode) as seen:
                    yield seen
                return
            except OSError as exc:
                if exc.errno != errno.EADDRINUSE or attempt:
                    raise
                retried.append(True)

    monkeypatch.setattr(lifecycle.dns_wire, '_dns_fixture', wrong_retry_region)
    # A one-shot thread failure can be wrongly accepted on the second attempt;
    # persistent listen/timeout failures instead expose a repeated error hook.
    with pytest.raises((AssertionError, pytest.fail.Exception),
                       match=r'^post-admission (EADDRINUSE was retried|failure must not be accepted)'):
        test_post_admission_address_in_use_is_not_retried(monkeypatch, socket_tracker, phase)
    assert retried == [True]
    assert all(sock.fileno() == -1 for sock in socket_tracker[1])
