"""Admission and isolated matching for user-supplied decoder DSL expressions.

Reject known dangerous structures early, including when they occur in a
branch or assertion. This scan cannot establish that a search is safe: only
the disposable worker below executes matches. No in-process fallback.
"""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from functools import lru_cache, partial
from importlib import import_module
import json
import re
import socket
import subprocess
import sys
import threading
import time
from types import MappingProxyType
from typing import Any

try:
    _rp = import_module('re._parser')
except ImportError:  # Python 3.10 and earlier
    _rp = import_module('sre_parse')


MAX_PATTERN_LENGTH = 5000
MAX_INPUT_LENGTH = 65536  # Allow a full DNS message, not just a preview sample.
_FRAME_LIMIT = 1024 * 1024  # Includes JSON escaping; also bounds findall output.
_TIMEOUT = 0.5
_SLOTS = threading.BoundedSemaphore(8)
_retiring: set[subprocess.Popen] = set()
_retire_lock = threading.Lock()
_QUANTIFIER_OPS = {_rp.MAX_REPEAT, _rp.MIN_REPEAT}


class ReDoSValidationError(ValueError):
    """Raised when a user-supplied pattern fails safety validation."""

    def __init__(self, pattern: str, antipatterns: list[str]):
        self.pattern = pattern
        self.antipatterns = list(antipatterns)
        detail = "; ".join(antipatterns) if antipatterns else "unsafe structure"
        super().__init__(f"unsafe regex: {detail}")


def _scan(nodes, findings, repeat_limit=None):
    if repeat_limit is not None and nodes and all(op in _QUANTIFIER_OPS for op, _ in nodes):
        # Preserve the original pure-quantifier rule. Also reject variable
        # repeats whose neighbours are all optional (e.g. a+ followed by b?).
        # A mandatory separator as in (\.\w+)+ does not have this shape.
        required = [arg for _, arg in nodes if arg[0]]
        variable = not required or (len(required) == 1 and required[0][0] < required[0][1])
        if len(nodes) == 1 or (repeat_limit > 1 and variable):
            findings.append("nested quantifier")

    for op, arg in nodes:
        if op in _QUANTIFIER_OPS or op == getattr(_rp, 'POSSESSIVE_REPEAT', None):
            _scan(arg[2], findings, arg[1])
        elif op == _rp.SUBPATTERN:
            _scan(arg[3], findings, repeat_limit)
        elif op == _rp.BRANCH:
            # CPython factors a common prefix: (a|a) becomes a(?:|).
            if repeat_limit and repeat_limit > 1 and sum(not arm for arm in arg[1]) > 1:
                findings.append("duplicate alternative in repeat")
            for arm in arg[1]:
                _scan(arm, findings, repeat_limit)
        elif op in (_rp.ASSERT, _rp.ASSERT_NOT):
            _scan(arg[1], findings)
        elif op == _rp.GROUPREF_EXISTS:
            _scan(arg[1], findings, repeat_limit)
            _scan(arg[2] or (), findings, repeat_limit)
        elif op == getattr(_rp, 'ATOMIC_GROUP', None):
            _scan(arg, findings)


def compile_safe_regex(pattern: str, name: str = "") -> SafeRegex:
    """Check syntax, capture metadata and known unsafe structures."""
    if not isinstance(pattern, str):
        raise ReDoSValidationError(str(pattern), ["pattern must be a string"])
    if not pattern:
        raise ReDoSValidationError(pattern, ["empty pattern"])
    if len(pattern) > MAX_PATTERN_LENGTH:
        raise ReDoSValidationError(pattern, [
            f"pattern length {len(pattern)} exceeds MAX_PATTERN_LENGTH={MAX_PATTERN_LENGTH}"
        ])
    return _validated(pattern)


@lru_cache(maxsize=128)
def _validated(pattern: str) -> SafeRegex:
    # Key by the actual text, not the mutable step, its index or the decoder.
    try:
        compiled = re.compile(pattern)
        findings: list[str] = []
        _scan(_rp.parse(pattern, flags=0), findings)
    except (re.error, ValueError, RecursionError, OverflowError) as exc:
        raise ReDoSValidationError(pattern, [f"invalid regex: {exc}"]) from exc
    if findings:
        raise ReDoSValidationError(pattern, list(dict.fromkeys(findings)))
    return SafeRegex(pattern, compiled.groups, MappingProxyType(dict(compiled.groupindex)))


def validate_pattern(pattern: str, name: str = "") -> list[str]:
    """Dry run the same policy used by the decoder factories."""
    if not isinstance(pattern, str) or not pattern:
        return ["empty or non-string pattern"]
    try:
        compile_safe_regex(pattern, name)
    except ReDoSValidationError as exc:
        return exc.antipatterns
    return []


class RegexExecutionError(RuntimeError):
    """Execution incomplete: not a negative match or a partial result."""


def _check_input(text):
    if not isinstance(text, str) or len(text) > MAX_INPUT_LENGTH:
        raise RegexExecutionError('invalid regex input')


@contextmanager
def decoder_search():
    """One lazy worker and one wall deadline for all tokens and steps of a call."""
    with ExitStack() as stack:
        run = None

        def search(pattern, text):
            nonlocal run
            _check_input(text)
            compiled = compile_safe_regex(pattern)
            if run is None:
                run = stack.enter_context(_worker())
            return run(compiled, 'search', text)

        yield search


@dataclass(frozen=True)
class SafeRegex:
    """Only expose bounded operations, never a native re.Pattern."""

    pattern: str
    groups: int
    groupindex: MappingProxyType

    def _execute(self, method, text) -> Any:
        _check_input(text)
        with _worker() as run:
            return run(self, method, text)

    def search(self, text: str) -> _Match | None:
        return self._execute('search', text)

    def match(self, text: str) -> _Match | None:
        return self._execute('match', text)

    def fullmatch(self, text: str) -> _Match | None:
        return self._execute('fullmatch', text)

    def findall(self, text):
        return self._execute('findall', text)


@dataclass(frozen=True)
class _Match:
    # Only spans cross the boundary; nested captures can overlap the entire input.
    re: SafeRegex
    string: str
    regs: tuple

    def span(self, group: str | int = 0):
        if isinstance(group, str):
            group = self.re.groupindex.get(group, -1)
        if not isinstance(group, int) or not 0 <= group < len(self.regs):
            raise IndexError('no such group')
        return self.regs[group]

    def group(self, group: str | int = 0):
        start, end = self.span(group)
        return self.string[start:end] if start >= 0 else None


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise RegexExecutionError('regex deadline exceeded')
    return remaining


@contextmanager
def _worker():
    deadline = time.monotonic() + _TIMEOUT
    # A failed kill/wait is not evidence of retirement. Keep the physical
    # slot charged and the Popen handle owned until a later poll reaps it.
    with _retire_lock:
        for pending in tuple(_retiring):
            if pending.poll() is not None:
                _retiring.remove(pending)
                _SLOTS.release()
    if not _SLOTS.acquire(timeout=_remaining(deadline)):
        raise RegexExecutionError('regex capacity exhausted')
    child = None
    try:
        _remaining(deadline)
        parent, peer = socket.socketpair(socket.AF_UNIX)
        with parent, peer:
            _remaining(deadline)
            child = subprocess.Popen(
                [sys.executable, '-I', '-S', '-B', __file__], stdin=peer.fileno(), stdout=peer.fileno(),
                stderr=subprocess.DEVNULL, env={}, close_fds=True,
            )
            try:
                peer.close()
                yield partial(_request, parent, deadline)
            finally:
                child.kill()
                child.wait(timeout=0.5)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RegexExecutionError('regex worker failed') from exc
    finally:
        if child is None or child.poll() is not None:
            _SLOTS.release()
        else:
            with _retire_lock:
                _retiring.add(child)


def _request(stream, deadline, compiled, method, text):
    frame = json.dumps([compiled.pattern, method, text]).encode('ascii') + b'\n'
    if len(frame) > _FRAME_LIMIT:
        raise RegexExecutionError('regex request too large')
    try:
        result = _exchange(stream, deadline, frame)
    except (OSError, ValueError) as exc:
        raise RegexExecutionError('regex worker failed') from exc
    _remaining(deadline)
    if method == 'findall':
        return [tuple(item) for item in result] if compiled.groups > 1 else result
    if result is not None:
        return _Match(compiled, text, tuple(map(tuple, result)))
    return None


def _exchange(stream, deadline, frame):
    stream.settimeout(_remaining(deadline))
    stream.sendall(frame)
    data = bytearray()
    while not data.endswith(b'\n'):
        stream.settimeout(_remaining(deadline))
        chunk = stream.recv(min(65536, _FRAME_LIMIT + 1 - len(data)))
        if not chunk or len(data) + len(chunk) > _FRAME_LIMIT:
            raise RegexExecutionError('incomplete regex response')
        data.extend(chunk)
    return json.loads(data)


def _serve():
    """Fresh POSIX child. Bound memory and CPU even if its owner goes away."""
    import resource
    import signal

    memory = 128 * 1024**2
    resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
    resource.setrlimit(resource.RLIMIT_CPU, (1, 1))
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGALRM})
    while frame := sys.stdin.buffer.readline(_FRAME_LIMIT + 1):
        if len(frame) > _FRAME_LIMIT:
            return
        signal.setitimer(signal.ITIMER_REAL, 0.1)
        pattern, method, text = json.loads(frame)
        compiled = re.compile(pattern)
        if method == 'findall':
            result = compiled.findall(text)
        else:
            match = {'search': compiled.search, 'match': compiled.match, 'fullmatch': compiled.fullmatch}[method](text)
            result = match.regs if match else None
        response = json.dumps(result).encode('ascii') + b'\n'
        if len(response) > _FRAME_LIMIT:
            return
        sys.stdout.buffer.write(response)
        sys.stdout.buffer.flush()
        signal.setitimer(signal.ITIMER_REAL, 0)


if __name__ == '__main__':
    _serve()
