"""VT deadline/cache regressions; all files and sockets are fixture-owned."""
import http.client
import importlib.util
import json
import math
import socket
from contextlib import contextmanager
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

import vt_lookup as vt


@pytest.fixture
def cache(tmp_path, monkeypatch):
    monkeypatch.setattr(vt, "CACHE_FILE", str(tmp_path / "vt_cache.json"))
    monkeypatch.setattr(vt, "_CACHE", {})
    monkeypatch.setattr(vt, "_CACHE_INFLIGHT", {})
    monkeypatch.setattr(vt, "_CACHE_DIRTY", False)
    monkeypatch.setattr(vt, "_CACHE_BATCH_DEPTH", 0)
    monkeypatch.setattr(vt, "_GLOBAL_API_KEY", "synthetic-private-key")
    return tmp_path


def test_real_held_flock_does_not_block_unrelated_cache_hit(cache, monkeypatch):
    if vt.fcntl is None:
        pytest.skip("native flock unavailable")
    report = {"malicious": 0}
    vt._CACHE["8.8.8.8"] = {"fetched_at": int(time.time()), "report": report}
    vt._CACHE_DIRTY = True
    attempted = threading.Event()
    native_flock = vt.fcntl.flock
    with open(vt.CACHE_FILE + ".lock", "a+b") as holder:
        native_flock(holder.fileno(), vt.fcntl.LOCK_EX)

        def observed_flock(fd, operation):
            if fd != holder.fileno() and operation == vt.fcntl.LOCK_EX:
                attempted.set()
            return native_flock(fd, operation)

        monkeypatch.setattr(vt.fcntl, "flock", observed_flock)
        with ThreadPoolExecutor(max_workers=2) as pool:
            writer = pool.submit(vt.flush_cache)
            try:
                assert attempted.wait(1), "writer never reached actual flock"
                reader = pool.submit(vt.get_ip_report, "8.8.8.8", cache_only=True)
                assert reader.result(timeout=.3) == report
                assert not writer.done(), "flock control unexpectedly released"
            finally:
                native_flock(holder.fileno(), vt.fcntl.LOCK_UN)
            assert writer.result(timeout=1)
    assert json.loads((cache / "vt_cache.json").read_text())["8.8.8.8"]["report"] == report


@contextmanager
def local_response(monkeypatch, send):
    """Real TCP/HTTP, no external request; provider bytes controlled by fixture."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(2)
    stopped = threading.Event()
    requested = []
    streams = []
    errors = []
    port = listener.getsockname()[1]

    def serve():
        try:
            with listener.accept()[0] as conn:
                conn.settimeout(2)
                request = b""
                while b"\r\n\r\n" not in request:
                    request += conn.recv(4096)
                requested.append(request)
                try:
                    send(conn, stopped)
                except (BrokenPipeError, ConnectionResetError):
                    pass
        except OSError as exc:
            if not stopped.is_set():
                errors.append(exc)

    # Patch only endpoint/connection creation, preserving actual socket reads.
    if importlib.util.find_spec("vt_transport") is not None:
        import vt_transport
        monkeypatch.setattr(vt_transport, "_connection", lambda deadline: http.client.HTTPConnection(
            "127.0.0.1", port, timeout=max(.001, deadline - time.monotonic())))
        native_makefile = vt_transport._ReadSocket.makefile

        def observed_makefile(self, mode):
            stream = native_makefile(self, mode)
            streams.append(stream)
            return stream

        monkeypatch.setattr(vt_transport._ReadSocket, "makefile", observed_makefile)
    thread = threading.Thread(target=serve)
    thread.start()
    try:
        yield requested
    finally:
        stopped.set()
        listener.close()
        thread.join(3)
        assert not thread.is_alive()
        assert not errors
        assert all(stream.closed for stream in streams), "response stream leaked"


def test_socket_body_dribble_uses_original_remaining_deadline(cache, monkeypatch):
    def send(conn, stopped):
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 10000\r\n\r\n")
        while not stopped.wait(.015):
            conn.sendall(b" ")

    diagnostics = {}
    with local_response(monkeypatch, send) as requested:
        start = time.monotonic()
        result = vt.get_ip_report("8.8.8.8", deadline=start + .18, diagnostics=diagnostics)
        elapsed = time.monotonic() - start
        assert result is None
        assert .12 <= elapsed < .6
        assert len(requested) == 1
    assert diagnostics["error_code"] == "timeout"
    assert not vt._CACHE and not vt._CACHE_INFLIGHT


def test_expired_deadline_refuses_warm_cache_without_network(cache, monkeypatch):
    vt._CACHE["8.8.8.8"] = {"fetched_at": int(time.time()), "report": {"malicious": 0}}
    monkeypatch.setattr(vt, "_fetch_from_vt", lambda *_: pytest.fail("unexpected request"))
    diagnostics = {}
    assert vt.get_ip_report("8.8.8.8", deadline=time.monotonic() - 1, diagnostics=diagnostics) is None
    assert diagnostics["error_code"] == "timeout"


def test_deadline_follower_expires_without_stealing_legacy_owner(cache, monkeypatch):
    entered, release = threading.Event(), threading.Event()
    calls = []
    report = {"malicious": 0}

    def fetch(ip, key):
        calls.append(ip)
        entered.set()
        assert release.wait(2)
        return report

    monkeypatch.setattr(vt, "_fetch_from_vt", fetch)
    with ThreadPoolExecutor(max_workers=1) as pool:
        owner = pool.submit(vt.get_ip_report, "8.8.8.8")
        try:
            assert entered.wait(1)
            original = vt._CACHE_INFLIGHT["8.8.8.8"]
            diagnostics = {}
            assert vt.get_ip_report("8.8.8.8", deadline=time.monotonic() + .08, diagnostics=diagnostics) is None
            assert diagnostics["error_code"] == "timeout"
            assert diagnostics["inflight_wait_ms"] >= 40
            assert vt._CACHE_INFLIGHT["8.8.8.8"] is original
            assert not original.is_set()
            assert len(calls) == 1
        finally:
            release.set()
        assert owner.result(1) == report
    assert not vt._CACHE_INFLIGHT


def body_sender(body, *, status=200, length=True, extra_headers=b""):
    def send(conn, stopped):
        headers = (b"Content-Length: " + str(len(body)).encode() + b"\r\n") if length else b""
        conn.sendall(b"HTTP/1.1 " + str(status).encode() + b" Test\r\nConnection: close\r\n"
                     + headers + extra_headers + b"\r\n" + body)
    return send


@pytest.mark.parametrize("extra,length", [(0, True), (1, True), (0, False), (1, False)])
def test_response_cap_exact_and_plus_one(cache, monkeypatch, extra, length):
    body = b'{"data":{"attributes":{"last_analysis_stats":{"malicious":0}}}}'
    body += b" " * ((1024 * 1024) + extra - len(body))
    diagnostics = {}
    with local_response(monkeypatch, body_sender(body, length=length)) as requested:
        result = vt.get_ip_report("8.8.8.8", deadline=time.monotonic() + 2, diagnostics=diagnostics)
        assert len(requested) == 1
    if extra:
        assert result is None
        assert diagnostics["error_code"] == "response_too_large"
        assert not vt._CACHE
    else:
        assert result["malicious"] == 0
        assert diagnostics["error_code"] is None
        assert vt._CACHE_DIRTY
        assert not (cache / "vt_cache.json").exists(), "deadline path must defer disk I/O"


@pytest.mark.parametrize("status,body,error", [
    (429, b"source-token-sentinel", "rate_limited"),
    (401, b"source-token-sentinel", "unauthorized"),
    (403, b"source-token-sentinel", "unauthorized"),
    (404, b"source-token-sentinel", "not_found"),
    (500, b"source-token-sentinel", "upstream_error"),
    (302, b"source-token-sentinel", "upstream_error"),
    (200, b"source-token-sentinel", "invalid_response"),
    (200, b'{"data": []}', "invalid_response"),
])
def test_none_failure_codes_no_retry_no_negative_cache(cache, monkeypatch, capsys, status, body, error):
    diagnostics = {}
    with local_response(monkeypatch, body_sender(body, status=status)) as requested:
        assert vt.get_ip_report("8.8.8.8", deadline=time.monotonic() + 1, diagnostics=diagnostics) is None
        assert len(requested) == 1
    assert diagnostics["error_code"] == error
    assert set(diagnostics) == {"error_code", "cache_wait_ms", "inflight_wait_ms", "lookup_ms", "flush_ms"}
    assert not vt._CACHE
    assert not vt._CACHE_INFLIGHT
    assert "sentinel" not in repr(diagnostics)
    assert "synthetic-private-key" not in repr(diagnostics)
    output = capsys.readouterr()
    assert not output.out and not output.err


@pytest.mark.parametrize("framing", ["header", "chunk_header", "chunk_body"])
def test_raw_socket_reads_rebind_remaining_budget(cache, monkeypatch, framing):
    def send(conn, stopped):
        if framing == "header":
            conn.sendall(b"HTTP/1.1 200 OK\r\nX-Dribble: ")
        else:
            conn.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            conn.sendall(b"10000\r\n" if framing == "chunk_body" else b"f;")
        while not stopped.wait(.015):
            conn.sendall(b" ")

    with local_response(monkeypatch, send):
        diagnostics = {}
        start = time.monotonic()
        assert vt.get_ip_report("8.8.8.8", deadline=start + .16, diagnostics=diagnostics) is None
        assert time.monotonic() - start < .6
    assert diagnostics["error_code"] == "timeout"


@pytest.mark.parametrize("extra", [0, 1])
def test_chunked_body_cap(cache, monkeypatch, extra):
    body = b'{"data":{"attributes":{"last_analysis_stats":{}}}}'
    body += b" " * (1024 * 1024 + extra - len(body))

    def send(conn, stopped):
        conn.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                     + format(len(body), "x").encode() + b"\r\n" + body + b"\r\n0\r\n\r\n")

    with local_response(monkeypatch, send):
        diagnostics = {}
        report = vt.get_ip_report("8.8.8.8", deadline=time.monotonic() + 2, diagnostics=diagnostics)
    assert (report is None) == bool(extra)
    assert diagnostics["error_code"] == ("response_too_large" if extra else None)


def test_deadline_cache_lock_wait_is_bounded(cache):
    diagnostics = {}
    vt._CACHE_LOCK.acquire()
    try:
        start = time.monotonic()
        assert vt.get_ip_report("8.8.8.8", deadline=start + .06, diagnostics=diagnostics) is None
        assert .04 <= time.monotonic() - start < .4
        assert diagnostics["error_code"] == "cache_busy"
        assert diagnostics["cache_wait_ms"] >= 40
    finally:
        vt._CACHE_LOCK.release()


def test_late_native_return_is_not_published_and_owner_retained(cache, monkeypatch):
    import vt_transport
    entered, release = threading.Event(), threading.Event()
    report = {"malicious": 0}

    def fetch(*args):
        entered.set()
        assert release.wait(2)
        return report, None

    monkeypatch.setattr(vt_transport, "fetch", fetch)
    diagnostics = {}
    with ThreadPoolExecutor(max_workers=1) as pool:
        owner = pool.submit(vt.get_ip_report, "8.8.8.8", deadline=time.monotonic() + .04, diagnostics=diagnostics)
        try:
            assert entered.wait(1)
            original = vt._CACHE_INFLIGHT["8.8.8.8"]
            follower = {}
            assert vt.get_ip_report("8.8.8.8", deadline=time.monotonic() + .08, diagnostics=follower) is None
            assert not owner.done()
            assert vt._CACHE_INFLIGHT["8.8.8.8"] is original
        finally:
            release.set()
        assert owner.result(1) is None
    assert diagnostics["error_code"] == "timeout"
    assert not vt._CACHE and not vt._CACHE_INFLIGHT


def test_real_fsync_overlap_preserves_new_entry_and_dirty_generation(cache, monkeypatch):
    old = {"fetched_at": 10, "report": {"asn": 1}}
    disk_newer = {"fetched_at": 20, "report": {"asn": 2}}
    vt._CACHE["8.8.8.8"] = old
    vt._CACHE_DIRTY = True
    vt._CACHE_BATCH_DEPTH = 1
    (cache / "vt_cache.json").write_text(json.dumps({"8.8.8.8": disk_newer, "1.1.1.1": old}))
    entered, release = threading.Event(), threading.Event()
    native_fsync = vt.os.fsync

    def held_fsync(fd):
        entered.set()
        assert release.wait(2)
        return native_fsync(fd)

    monkeypatch.setattr(vt.os, "fsync", held_fsync)
    monkeypatch.setattr(vt, "_fetch_from_vt", lambda *_: {"asn": 3})
    with ThreadPoolExecutor(max_workers=1) as pool:
        writer = pool.submit(vt.flush_cache)
        try:
            assert entered.wait(1)
            assert vt.get_ip_report("9.9.9.9") == {"asn": 3}
        finally:
            release.set()
        assert writer.result(1)
    assert vt._CACHE["8.8.8.8"] == disk_newer
    assert vt._CACHE["9.9.9.9"]["report"] == {"asn": 3}
    assert vt._CACHE_DIRTY
    first = json.loads((cache / "vt_cache.json").read_text())
    assert "9.9.9.9" not in first
    assert vt.flush_cache()
    assert set(json.loads((cache / "vt_cache.json").read_text())) == {"8.8.8.8", "1.1.1.1", "9.9.9.9"}
    assert not vt._CACHE_DIRTY


@pytest.mark.parametrize("operation", ["fsync", "replace"])
def test_actual_file_write_failure_retains_dirty_and_retries(cache, monkeypatch, operation):
    vt._CACHE["8.8.8.8"] = {"fetched_at": 20, "report": {"asn": 2}}
    vt._CACHE_DIRTY = True
    existing = {"1.1.1.1": {"fetched_at": 10, "report": {"asn": 1}}}
    (cache / "vt_cache.json").write_text(json.dumps(existing))
    sentinel = cache / ("vt_cache.json.tmp." + str(vt.os.getpid()) + "." + str(threading.get_ident()))
    sentinel.write_text("caller-owned-staging-sentinel")
    sentinel.chmod(0o640)
    before = sentinel.stat().st_mode
    calls = []

    def fail(*args):
        calls.append(args)
        raise OSError("synthetic I/O failure")

    with monkeypatch.context() as patch:
        patch.setattr(vt.os, operation, fail)
        assert not vt.flush_cache()
    assert len(calls) == 1
    assert vt._CACHE_DIRTY
    assert json.loads((cache / "vt_cache.json").read_text()) == existing
    assert sentinel.read_text() == "caller-owned-staging-sentinel"
    assert sentinel.stat().st_mode == before
    assert vt.flush_cache()
    assert not vt._CACHE_DIRTY
    assert len(json.loads((cache / "vt_cache.json").read_text())) == 2


@pytest.mark.parametrize("deadline", [None, "bounded"])
def test_disabled_diagnostics_fixed_keys(cache, monkeypatch, deadline):
    monkeypatch.setattr(vt, "_GLOBAL_API_KEY", None)
    monkeypatch.delenv(vt.API_KEY_ENV, raising=False)
    diagnostics = {}
    kwargs = {} if deadline is None else {"deadline": time.monotonic() + 1}
    assert vt.get_ip_report("8.8.8.8", diagnostics=diagnostics, **kwargs) is None
    assert diagnostics["error_code"] == "disabled"
    for key in ("cache_wait_ms", "inflight_wait_ms", "lookup_ms", "flush_ms"):
        assert math.isfinite(diagnostics[key]) and 0 <= diagnostics[key] <= 20000


@pytest.mark.parametrize("cache_only", [False, True])
def test_legacy_none_diagnostics_and_fetch_seam(cache, monkeypatch, cache_only):
    calls = []

    def fetch(ip, key):
        calls.append((ip, key))
        return None

    monkeypatch.setattr(vt, "_fetch_from_vt", fetch)
    diagnostics = {}
    assert vt.get_ip_report("8.8.8.8", cache_only=cache_only, diagnostics=diagnostics) is None
    assert diagnostics["error_code"] == "unavailable"
    assert calls == ([] if cache_only else [("8.8.8.8", "synthetic-private-key")])


@pytest.mark.parametrize("deadline", [None, "bounded"], ids=["legacy", "deadline"])
@pytest.mark.parametrize("outcome", ["failure", "success", "stale-fallback"])
def test_follower_diagnostics_match_return_without_replacing_owner(cache, monkeypatch, deadline, outcome):
    entered, waiting, release = threading.Event(), threading.Event(), threading.Event()
    calls = []
    report = {"malicious": 0} if outcome == "success" else None
    stale = {"malicious": 1} if outcome == "stale-fallback" else None
    if stale is not None:
        vt._CACHE["8.8.8.8"] = {"fetched_at": int(time.time()) - vt.CACHE_TTL - 1, "report": stale}

    def fetch(ip, key):
        calls.append((ip, key))
        entered.set()
        assert release.wait(2)
        return report

    monkeypatch.setattr(vt, "_fetch_from_vt", fetch)
    owner_diag, follower_diag = {}, {}
    with ThreadPoolExecutor(max_workers=2) as pool:
        owner = pool.submit(vt.get_ip_report, "8.8.8.8", diagnostics=owner_diag)
        try:
            assert entered.wait(1)
            flight = vt._CACHE_INFLIGHT["8.8.8.8"]
            native_wait = flight.wait

            def observed_wait(timeout=None):
                waiting.set()
                return native_wait(timeout)

            monkeypatch.setattr(flight, "wait", observed_wait)
            follower_deadline = None if deadline is None else time.monotonic() + 2
            follower = pool.submit(vt.get_ip_report, "8.8.8.8", deadline=follower_deadline,
                                   diagnostics=follower_diag)
            assert waiting.wait(1), "follower did not join the owner's flight"
            assert vt._CACHE_INFLIGHT["8.8.8.8"] is flight
            assert not flight.is_set() and not owner.done() and not follower.done()
            assert calls == [("8.8.8.8", "synthetic-private-key")]
        finally:
            release.set()
        assert owner.result(1) is report
        # Legacy followers read the cache, including a stale report after failure;
        # deadline followers instead return the completed flight's own result.
        expected = stale if deadline is None and stale is not None else report
        assert follower.result(1) is expected

    assert flight.is_set() and not vt._CACHE_INFLIGHT
    assert flight._vt_report is report
    assert flight._vt_error_code == owner_diag["error_code"] == (None if report is not None else "unavailable")
    assert follower_diag["error_code"] == (None if expected is not None else "unavailable")
    assert set(follower_diag) == {"error_code", "cache_wait_ms", "inflight_wait_ms", "lookup_ms", "flush_ms"}
    for key in ("cache_wait_ms", "inflight_wait_ms", "lookup_ms", "flush_ms"):
        assert math.isfinite(follower_diag[key]) and 0 <= follower_diag[key] <= 20000
    assert calls == [("8.8.8.8", "synthetic-private-key")]
    if report is not None:
        assert vt._CACHE["8.8.8.8"]["report"] is report
        assert json.loads((cache / "vt_cache.json").read_text())["8.8.8.8"]["report"] == report
    else:
        assert vt._CACHE.get("8.8.8.8", {}).get("report") is stale
        assert not (cache / "vt_cache.json").exists()
    assert not vt._CACHE_DIRTY


def test_completed_owner_cleanup_cannot_poison_legacy_retry(cache, monkeypatch):
    # Expired publication can settle while a peer briefly holds the memory lock.
    import vt_transport
    entered, release = threading.Event(), threading.Event()
    attempts = []

    def fetch(*args):
        entered.set()
        assert release.wait(2)
        return None, "rate_limited"

    monkeypatch.setattr(vt_transport, "fetch", fetch)
    with ThreadPoolExecutor(max_workers=1) as pool:
        owner = pool.submit(vt.get_ip_report, "8.8.8.8", deadline=time.monotonic() + 1)
        assert entered.wait(1)
        vt._CACHE_LOCK.acquire()
        try:
            release.set()
            assert owner.result(1) is None
        finally:
            vt._CACHE_LOCK.release()

    def legacy_fetch(*args):
        attempts.append(args)
        return {"malicious": 0}

    monkeypatch.setattr(vt, "_fetch_from_vt", legacy_fetch)
    assert vt.get_ip_report("8.8.8.8") == {"malicious": 0}
    assert len(attempts) == 1
    assert not vt._CACHE_INFLIGHT


def test_cache_stream_acquisition_failure_closes_owned_fd(cache, monkeypatch):
    vt._CACHE["8.8.8.8"] = {"fetched_at": 20, "report": {"asn": 2}}
    vt._CACHE_DIRTY = True
    acquired = []
    native_close = vt.os.close

    def fail_fdopen(fd, *args, **kwargs):
        acquired.append(fd)
        raise OSError("synthetic stream acquisition fault")

    with monkeypatch.context() as patch:
        patch.setattr(vt.os, "fdopen", fail_fdopen)
        assert not vt.flush_cache()
    assert len(acquired) == 1
    try:
        with pytest.raises(OSError):
            vt.os.fstat(acquired[0])
    finally:
        # Test-only backstop: do not leave a failing candidate's owned FD open.
        try:
            native_close(acquired[0])
        except OSError:
            pass
    assert vt._CACHE_DIRTY
    assert not list(cache.glob(".vt-cache-*"))
    assert vt.flush_cache()
