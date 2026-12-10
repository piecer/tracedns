"""Source-only tests for the server-owned Domain Verify VT lifecycle."""
import importlib
import importlib.util
import json
import re
import threading
import time
import weakref
from unittest import mock

import pytest


OWNER = {"id": "operator-a", "session_id": "session-a", "role": "operator"}
IP = "8.8.8.8"
CLEAN = {"malicious": 0, "suspicious": 0}
TERMINAL = {"completed", "partial", "cancelled"}


def module():
    assert importlib.util.find_spec("http_api.domain_vt_jobs") is not None, (
        "DomainVTJobs service module is missing"
    )
    return importlib.import_module("http_api.domain_vt_jobs")


def payload(ips=None, budget=5000, workers=4):
    return {"ips": [IP] if ips is None else ips, "budget": budget, "workers": workers}


def eventually(check, timeout=2):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        answer = check()
        if answer:
            return answer
        time.sleep(0.002)
    raise AssertionError("bounded worker transition did not finish")


def terminal(service, job):
    return eventually(lambda: (r := service.get(job["job_id"], OWNER))["status"] in TERMINAL and r)


def assert_partition(result):
    counts = result["counts"]
    assert counts["requested"] == counts["eligible"] + counts["skipped"]
    assert counts["eligible"] == counts["selected"] + counts["omitted"]
    assert counts["selected"] == counts["completed"] + counts["failed"] + counts["pending"]
    assert counts["completed"] == len(result["reports"])
    assert counts["completed"] + counts["failed"] <= counts["attempted"] <= counts["selected"]
    assert 0 <= counts["running"] <= counts["pending"]


def test_explicit_start_deduplicated_clean_success_and_detached_wire():
    entered, release = threading.Event(), threading.Event()
    calls = []

    def lookup(ip, *, deadline, diagnostics):
        calls.append((ip, deadline, threading.current_thread().daemon))
        entered.set()
        assert release.wait(2)
        return dict(CLEAN)

    mod = module()
    with mock.patch("threading.Thread.start") as start:
        service = mod.DomainVTJobs(lookup)
        assert not start.called
        with pytest.raises(mod.VTJobError) as exc:
            service.create(payload(), OWNER)
        assert (exc.value.code, exc.value.status) == ("unavailable", 503)
    service.start()
    service.start()
    try:
        before = time.monotonic()
        job = service.create(payload([IP, IP]), OWNER)
        assert time.monotonic() - before < 0.2
        assert re.fullmatch("[0-9a-f]{32}", job["job_id"])
        assert set(job) == {"job_id", "status", "reason", "remaining_ms", "counts", "reports",
                            "errors", "timings", "cancellation_requested", "cancellation_complete"}
        assert job["status"] in {"queued", "running"}
        assert job["counts"]["requested"] == job["counts"]["selected"] == 1
        assert job["counts"]["pending"] == 1
        assert_partition(job)
        assert entered.wait(1)
        assert before < calls[0][1] <= before + 20.2
        assert calls[0][2] is True
        assert len(calls) == 1
        release.set()
        done = terminal(service, job)
        assert done["status"] == "completed" and done["reason"] is None
        assert done["reports"] == {IP: CLEAN}
        assert done["counts"]["completed"] == done["counts"]["attempted"] == 1
        assert done["counts"]["pending"] == done["counts"]["running"] == 0
        assert not done["cancellation_requested"] and not done["cancellation_complete"]
        assert_partition(done)
        assert "operator-a" not in json.dumps(done) and "session-a" not in json.dumps(done)
        done["reports"][IP]["malicious"] = 99
        done["counts"]["completed"] = 99
        assert service.get(job["job_id"], OWNER)["reports"] == {IP: CLEAN}
    finally:
        release.set()
        assert service.close() == {"remaining": 0, "running": 0, "queued": 0}


@pytest.mark.parametrize("body", [None, [], {}, {**payload(), "extra": 1},
    {"ips": [IP], "budget": 1}, payload(ips=(IP,)), payload(ips=[1]),
    payload(ips=[True]), payload(ips=[None]), payload(ips=["invalid"]),
    payload(ips=[" 8.8.8.8"]), payload(ips=["8.8.8.8 "]), payload(ips=["::1"]),
    payload(ips=["2001:4860:4860::8888"]), payload(ips=["008.8.8.8"]),
    payload(ips=["x" * 100000]), payload(ips=[IP] * 5001),
    payload(budget=True), payload(budget=-1), payload(budget=5001), payload(budget=1.0),
    payload(workers=True), payload(workers=0), payload(workers=33), payload(workers="4")])
def test_invalid_payload_fails_before_allocation_or_provider(body):
    mod = module()
    lookup = mock.Mock(return_value=CLEAN)
    service = mod.DomainVTJobs(lookup)
    service.start()
    try:
        with mock.patch.object(mod.uuid, "uuid4") as allocate:
            with pytest.raises(mod.VTJobError) as exc:
                service.create(body, OWNER)
            assert (exc.value.code, exc.value.status) == ("invalid_request", 400)
            assert not allocate.called and not lookup.called
            assert service._jobs == {}
    finally:
        service.close()


@pytest.mark.parametrize("principal", [None, {}, {"id": "a"},
    {"id": "a", "session_id": ""}, {"id": " ", "session_id": "s"},
    {"id": 1, "session_id": "s"}, {"id": "a", "session_id": True},
    {"id": "x" * 257, "session_id": "s"}, {"id": "a", "session_id": "x" * 257}])
def test_owner_validation_precedes_allocation(principal):
    mod = module()
    service = mod.DomainVTJobs(lambda *args, **kwargs: CLEAN)
    service.start()
    try:
        with mock.patch.object(mod.uuid, "uuid4") as allocate:
            with pytest.raises(mod.VTJobError) as exc:
                service.create(payload(), principal)
            assert (exc.value.code, exc.value.status) == ("invalid_request", 400)
            assert not allocate.called and service._jobs == {}
    finally:
        service.close()


def test_exact_owner_pair_protects_reads_and_cancellation():
    mod = module()
    service = mod.DomainVTJobs(lambda *args, **kwargs: CLEAN)
    service.start()
    try:
        job = service.create(payload(), OWNER)
        before = terminal(service, job)
        for other in [None, {}, {**OWNER, "id": "operator-b"},
                      {**OWNER, "session_id": "session-b"}, {**OWNER, "id": " operator-a"}]:
            for action in [service.get, service.cancel]:
                with pytest.raises(mod.VTJobError) as exc:
                    action(job["job_id"], other)
                assert (exc.value.code, exc.value.status) == ("not_found", 404)
        for malformed in [None, [], True, "A" * 32, "f" * 31, "f" * 33, "f" * 32]:
            with pytest.raises(mod.VTJobError) as exc:
                service.get(malformed, OWNER)
            assert (exc.value.code, exc.value.status) == ("not_found", 404)
        assert service.cancel(job["job_id"], OWNER) == before
        assert service.get(job["job_id"], OWNER) == before
    finally:
        service.close()


def test_global_ipv4_only_budget_zero_and_unique_coverage():
    calls = []

    def lookup(ip, **kwargs):
        calls.append(ip)
        return CLEAN

    service = module().DomainVTJobs(lookup)
    service.start()
    try:
        nonpublic = ["127.0.0.1", "10.0.0.1", "169.254.1.1", "224.0.0.1",
                     "100.64.0.1", "192.0.2.1", "0.0.0.0", "255.255.255.255"]
        job = service.create(payload([IP, IP, "1.1.1.1", *nonpublic, nonpublic[0]], budget=1), OWNER)
        done = terminal(service, job)
        assert calls == [IP]
        assert done["status"] == "partial"
        assert done["counts"] == dict(requested=10, eligible=2, budget=1, selected=1,
                                      attempted=1, completed=1, pending=0, failed=0,
                                      omitted=1, skipped=8, running=0)
        assert_partition(done)
        zero = terminal(service, service.create(payload([IP] * 5000, budget=0), OWNER))
        assert zero["status"] == "partial" and zero["reason"] == "budget"
        assert zero["counts"]["requested"] == zero["counts"]["omitted"] == 1
        assert zero["counts"]["attempted"] == zero["counts"]["selected"] == 0
        assert calls == [IP]
        empty = terminal(service, service.create(payload([]), OWNER))
        assert empty["status"] == "completed" and empty["counts"]["requested"] == 0
    finally:
        service.close()


@pytest.mark.parametrize("name,value", [("workers", 5), ("workers", True), ("workers", 0),
    ("max_jobs", 9), ("max_jobs", 0), ("max_ips", 5001), ("max_ips", True),
    ("job_bytes", 1048577), ("total_bytes", 4194305), ("cooldown_entries", 2049),
    ("ttl", 121), ("ttl", -1), ("deadline_seconds", 20.1), ("deadline_seconds", 0),
    ("deadline_seconds", float("nan")), ("cooldown_seconds", 31),
    ("cooldown_seconds", float("inf")), ("ttl", True)])
def test_constructor_only_allows_downward_finite_limits(name, value):
    with pytest.raises(ValueError):
        module().DomainVTJobs(None, **{name: value})


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


def peer_can_acquire(condition):
    answers = []

    def probe():
        acquired = condition.acquire(blocking=False)
        answers.append(acquired)
        if acquired:
            condition.release()

    thread = threading.Thread(target=probe)
    thread.start()
    thread.join(1)
    assert not thread.is_alive() and len(answers) == 1
    return answers[0]


def test_deadline_is_terminal_but_physical_callback_custody_survives_ttl_and_capacity():
    mod = module()
    clock = Clock()
    entered, release = threading.Event(), threading.Event()
    calls = []

    def lookup(ip, *, deadline, diagnostics):
        calls.append(ip)
        entered.set()
        assert release.wait(3)
        diagnostics.update(lookup_ms=19, cache_wait_ms=3)
        return CLEAN

    service = mod.DomainVTJobs(lookup, workers=1, max_jobs=1, clock=clock)
    service.start()
    try:
        job = service.create(payload([IP, "1.1.1.1"]), OWNER)
        assert entered.wait(1)
        assert service.get(job["job_id"], OWNER)["counts"]["running"] == 1
        clock.now += 20
        expired = service.get(job["job_id"], OWNER)
        assert expired["status"] == "partial" and expired["reason"] == "timeout"
        assert expired["remaining_ms"] == 0
        assert expired["counts"]["attempted"] == expired["counts"]["running"] == 1
        assert expired["counts"]["pending"] == 2 and expired["reports"] == {}
        assert_partition(expired)
        clock.now += 121
        assert service.get(job["job_id"], OWNER) == expired
        for _ in range(12):
            with pytest.raises(mod.VTJobError) as exc:
                service.create(payload(["9.9.9.9"]), OWNER)
            assert (exc.value.code, exc.value.status) == ("capacity", 429)
            service.start()
        assert len(service._threads) == 1 and calls == [IP]
        release.set()
        drained = eventually(lambda: (r := service.get(job["job_id"], OWNER))["counts"]["running"] == 0 and r)
        expected = json.loads(json.dumps(expired))
        expected["counts"]["running"] = 0
        assert drained == expected
        # Retention begins after physical retirement; late output never revives it.
        clock.now += 120
        with pytest.raises(mod.VTJobError) as exc:
            service.get(job["job_id"], OWNER)
        assert exc.value.code == "not_found"
        successor = terminal(service, service.create(payload(["9.9.9.9"]), OWNER))
        assert successor["status"] == "completed" and calls == [IP, "9.9.9.9"]
    finally:
        release.set()
        service.close()


def test_cancel_drops_unscheduled_work_and_acknowledges_only_real_retirement():
    entered, release = threading.Event(), threading.Event()
    calls = []

    def lookup(ip, **kwargs):
        calls.append(ip)
        entered.set()
        assert release.wait(2)
        return CLEAN

    service = module().DomainVTJobs(lookup, workers=1)
    service.start()
    try:
        job = service.create(payload([IP, "1.1.1.1"]), OWNER)
        assert entered.wait(1)
        cancelled = service.cancel(job["job_id"], OWNER)
        assert cancelled["status"] == "cancelled" and cancelled["reason"] == "cancelled"
        assert cancelled["cancellation_requested"] and not cancelled["cancellation_complete"]
        assert cancelled["counts"]["running"] == 1 and cancelled["counts"]["pending"] == 2
        assert service.cancel(job["job_id"], OWNER) == cancelled
        before = time.monotonic()
        assert service.close(timeout=0.02) == {"remaining": 1, "running": 1, "queued": 0}
        assert time.monotonic() - before < 0.3
        release.set()
        done = eventually(lambda: (r := service.get(job["job_id"], OWNER))["cancellation_complete"] and r)
        assert done["reports"] == {} and calls == [IP]
        assert done["status"] == "cancelled" and done["counts"]["pending"] == 2
        assert_partition(done)
    finally:
        release.set()
        service.close()


def test_default_eight_job_four_worker_caps_and_queued_cancellation():
    mod = module()
    release, four_running = threading.Event(), threading.Event()
    calls, gate = [], threading.Lock()

    def lookup(ip, **kwargs):
        with gate:
            calls.append(ip)
            if len(calls) == 4:
                four_running.set()
        assert release.wait(3)
        return CLEAN

    service = mod.DomainVTJobs(lookup)
    service.start()
    try:
        first = service.create(payload([f"8.8.8.{n}" for n in range(1, 9)], workers=32), OWNER)
        assert four_running.wait(1)
        jobs = [first] + [service.create(payload([f"9.9.9.{n}"]), OWNER) for n in range(1, 8)]
        with pytest.raises(mod.VTJobError) as exc:
            service.create(payload(), OWNER)
        assert (exc.value.code, exc.value.status) == ("capacity", 429)
        assert len(service._threads) == 4 and len(calls) == 4
        cancelled = service.cancel(jobs[-1]["job_id"], OWNER)
        assert cancelled["cancellation_complete"] and cancelled["counts"]["attempted"] == 0
        assert cancelled["counts"]["pending"] == 1
        stopped = service.close(timeout=0)
        assert stopped == {"remaining": 4, "running": 4, "queued": 0}
        assert all(service.get(job["job_id"], OWNER)["status"] == "cancelled" for job in jobs)
        with pytest.raises(mod.VTJobError) as exc:
            service.create(payload(), OWNER)
        assert exc.value.code == "unavailable"
    finally:
        release.set()
        service.close()


def test_stop_before_start_and_partial_thread_start_failure_are_permanent():
    mod = module()
    stopped = mod.DomainVTJobs(mock.Mock())
    stopped.stop_admission()
    with mock.patch("threading.Thread.start") as start:
        stopped.start()
        assert not start.called
    assert stopped.close() == {"remaining": 0, "running": 0, "queued": 0}
    service = mod.DomainVTJobs(mock.Mock())
    original = threading.Thread.start
    started = []

    def fail_second(thread):
        if started:
            raise RuntimeError("private thread startup failure")
        started.append(thread)
        return original(thread)

    with mock.patch("threading.Thread.start", autospec=True, side_effect=fail_second):
        with pytest.raises(RuntimeError, match="private thread startup failure"):
            service.start()
    try:
        with pytest.raises(mod.VTJobError) as exc:
            service.create(payload(), OWNER)
        assert exc.value.code == "unavailable"
        service.start()
        assert service.close() == {"remaining": 0, "running": 0, "queued": 0}
        assert not started[0].is_alive()
    finally:
        service.stop_admission()
        started[0].join(1)


def test_callback_and_close_join_allow_actual_peer_lock_acquisition():
    entered, release, join_entered, closed = [threading.Event() for _ in range(4)]
    probes, receipts = [], []
    service = None

    def lookup(ip, **kwargs):
        probes.append(peer_can_acquire(service._condition))
        entered.set()
        assert release.wait(3)
        return CLEAN

    service = module().DomainVTJobs(lookup, workers=1)
    assert peer_can_acquire(service._condition)
    with service._condition:
        assert not peer_can_acquire(service._condition)
    service.start()
    closer = None
    try:
        service.create(payload(), OWNER)
        assert entered.wait(1) and probes == [True]
        worker = service._threads[0]
        real_join = worker.join

        def join(timeout=None):
            probes.append(peer_can_acquire(service._condition))
            join_entered.set()
            real_join(timeout)

        def close():
            receipts.append(service.close(timeout=1))
            closed.set()

        with mock.patch.object(worker, "join", side_effect=join):
            closer = threading.Thread(target=close)
            closer.start()
            assert join_entered.wait(1)
            assert probes == [True, True]
            assert not closed.wait(0.02)
            release.set()
            closer.join(2)
            assert not closer.is_alive() and closed.is_set()
        assert receipts == [{"remaining": 0, "running": 0, "queued": 0}]
    finally:
        release.set()
        if closer:
            closer.join(2)
        service.close()


def test_round_robin_fairness_and_requested_single_worker_limit():
    entered, release = threading.Event(), threading.Event()
    calls = []

    def lookup(ip, **kwargs):
        calls.append(ip)
        if len(calls) == 1:
            entered.set()
            assert release.wait(2)
        return CLEAN

    service = module().DomainVTJobs(lookup, workers=1)
    service.start()
    try:
        first = service.create(payload(["8.8.8.1", "8.8.8.2", "8.8.8.3"]), OWNER)
        assert entered.wait(1)
        second = service.create(payload(["9.9.9.1", "9.9.9.2"]), OWNER)
        release.set()
        assert terminal(service, first)["status"] == "completed"
        assert terminal(service, second)["status"] == "completed"
        assert calls.index("9.9.9.1") < calls.index("8.8.8.3")
    finally:
        release.set()
        service.close()

    entered.clear()
    release.clear()
    calls.clear()
    service = module().DomainVTJobs(lookup)
    service.start()
    try:
        first = service.create(payload(["8.8.8.1", "8.8.8.2"], workers=1), OWNER)
        assert entered.wait(1)
        second = terminal(service, service.create(payload(["9.9.9.1"]), OWNER))
        assert second["status"] == "completed"
        assert service.get(first["job_id"], OWNER)["counts"]["running"] == 1
        assert "8.8.8.2" not in calls
    finally:
        release.set()
        service.close()


@pytest.mark.parametrize("failure,code", [(None, "unavailable"), ({}, "invalid_response"),
    ({"asn": 1}, "invalid_response"), ({"malicious": True, "suspicious": 0}, "invalid_response"),
    ({"malicious": -1, "suspicious": 0}, "invalid_response"),
    ({"malicious": 0}, "invalid_response"),
    (RuntimeError("PRIVATE_API_KEY raw provider failure"), "unavailable"),
    (SystemExit("PRIVATE_API_KEY worker callback abort"), "unavailable")])
def test_unavailable_reports_are_not_clean_and_callback_failure_does_not_kill_worker(failure, code):
    calls = []

    def lookup(ip, **kwargs):
        calls.append(ip)
        if ip != IP:
            return CLEAN
        if isinstance(failure, BaseException):
            raise failure
        return failure

    service = module().DomainVTJobs(lookup, workers=1)
    service.start()
    try:
        done = terminal(service, service.create(payload([IP, IP]), OWNER))
        assert done["status"] == "partial" and done["reason"] == "unavailable"
        assert done["reports"] == {} and done["errors"] == {code: 1}
        assert done["counts"]["failed"] == done["counts"]["attempted"] == 1
        assert done["counts"]["pending"] == 0
        assert "PRIVATE_API_KEY" not in json.dumps(done)
        assert_partition(done)
        other = terminal(service, service.create(payload(["1.1.1.1"]), OWNER))
        assert other["status"] == "completed" and calls == [IP, "1.1.1.1"]
        assert service._threads[0].is_alive()
    finally:
        service.close()


@pytest.mark.parametrize("code,expected", [("disabled", "disabled"), ("timeout", "timeout"),
    ("rate_limited", "rate_limited"), ("unauthorized", "unauthorized"),
    ("not_found", "not_found"), ("upstream_error", "upstream_error"),
    ("invalid_response", "invalid_response"), ("response_too_large", "response_too_large"),
    ("cache_busy", "cache_busy"), ("unavailable", "unavailable"),
    ("PRIVATE_API_KEY", "unavailable"), ([], "unavailable"), (None, "unavailable")])
def test_diagnostics_have_closed_codes_and_finite_numeric_timings(code, expected):
    def lookup(ip, *, deadline, diagnostics):
        diagnostics.update(error_code=code, lookup_ms=float("inf"), cache_wait_ms=float("nan"),
                           inflight_wait_ms=True, flush_ms=-1, raw="PRIVATE_API_KEY")
        return None

    service = module().DomainVTJobs(lookup)
    service.start()
    try:
        done = terminal(service, service.create(payload(), OWNER))
        assert done["errors"] == {expected: 1} and done["reports"] == {}
        assert set(done["timings"]) == {"elapsed_ms", "lookup_ms", "cache_wait_ms",
                                          "inflight_wait_ms", "flush_ms"}
        assert all(type(value) is int and 0 <= value <= 100000000 for value in done["timings"].values())
        assert all(done["timings"][name] == 0 for name in ["cache_wait_ms", "inflight_wait_ms", "flush_ms"])
        assert "PRIVATE_API_KEY" not in json.dumps(done, allow_nan=False)
    finally:
        service.close()


def test_compaction_and_diagnostic_projection_happen_outside_owner_lock():
    probes = []
    service = None

    class Report(dict):
        def get(self, *args):
            probes.append(peer_can_acquire(service._condition))
            return super().get(*args)

    def lookup(ip, *, deadline, diagnostics):
        assert set(diagnostics) == {"error_code", "lookup_ms", "cache_wait_ms", "inflight_wait_ms", "flush_ms"}
        diagnostics.update(lookup_ms=2.9, cache_wait_ms=3, inflight_wait_ms=4,
                           flush_ms=10**100, raw="PRIVATE_API_KEY")
        return Report(malicious=0, suspicious=1, harmless=True, undetected=-1,
                      last_analysis_date=123, asn=2**63, as_owner="😀" * 10000,
                      country="ABC" * 10000, raw={"key": "PRIVATE_API_KEY"})

    service = module().DomainVTJobs(lookup)
    service.start()
    try:
        done = terminal(service, service.create(payload(), OWNER))
        assert done["status"] == "completed" and probes and all(probes)
        report = done["reports"][IP]
        assert report == dict(malicious=0, suspicious=1, last_analysis_date=123,
                              as_owner="😀" * 256, country="ABCABCAB")
        assert len(json.dumps(report).encode()) < 4096
        assert done["timings"]["lookup_ms"] == 2
        assert done["timings"]["cache_wait_ms"] == 3
        assert done["timings"]["inflight_wait_ms"] == 4
        assert done["timings"]["flush_ms"] == 20000
        assert "PRIVATE_API_KEY" not in json.dumps(done)
    finally:
        service.close()


def test_failure_cooldown_is_cross_job_bounded_and_never_retries_within_job():
    clock, calls = Clock(), []

    def lookup(ip, **kwargs):
        calls.append(ip)
        return None

    service = module().DomainVTJobs(lookup, workers=1, cooldown_entries=2, clock=clock)
    service.start()
    try:
        first = terminal(service, service.create(payload([IP, IP, IP]), OWNER))
        assert calls == [IP] and first["counts"]["failed"] == 1
        second = terminal(service, service.create(payload([IP]), OWNER))
        assert second["status"] == "partial" and second["errors"] == {"unavailable": 1}
        assert calls == [IP]
        assert second["counts"]["attempted"] == second["counts"]["failed"] == 1
        assert_partition(second)
        for ip in ["1.1.1.1", "9.9.9.9"]:
            terminal(service, service.create(payload([ip]), OWNER))
        assert len(service._cooldowns) == 2 and IP not in service._cooldowns
        terminal(service, service.create(payload(), OWNER))
        assert calls.count(IP) == 2
        clock.now += 30
        assert calls.count(IP) == 2
        terminal(service, service.create(payload(), OWNER))
        assert calls.count(IP) == 3
        assert len(service._cooldowns) <= 2
    finally:
        service.close()


def test_result_byte_limit_preserves_bounded_prefix_and_explicit_unavailable_coverage():
    calls = []

    def lookup(ip, **kwargs):
        calls.append(ip)
        return dict(CLEAN, as_owner="😀" * 256)

    service = module().DomainVTJobs(lookup, workers=1, job_bytes=6144)
    service.start()
    try:
        done = terminal(service, service.create(payload(["8.8.8.1", "8.8.8.2", "8.8.8.3"]), OWNER))
        assert done["status"] == "partial" and done["reason"] == "result_limit"
        assert done["counts"]["completed"] == 1 and done["counts"]["failed"] == 1
        assert done["counts"]["pending"] == 1 and done["counts"]["attempted"] == 2
        assert done["errors"] == {"response_too_large": 1}
        assert calls == ["8.8.8.1", "8.8.8.2"]
        assert len(json.dumps(done, ensure_ascii=True).encode()) <= 6144
        assert_partition(done)
    finally:
        service.close()


def test_global_result_budget_is_shared_and_count_eviction_refunds_exact_owner():
    clock = Clock()
    service = module().DomainVTJobs(lambda *args, **kwargs: dict(CLEAN, as_owner="😀" * 256),
                                   workers=1, job_bytes=16384, total_bytes=16384, clock=clock)
    service.start()
    try:
        first = terminal(service, service.create(payload(["8.8.8.1", "8.8.8.2", "8.8.8.3"]), OWNER))
        assert first["status"] == "completed"
        second = terminal(service, service.create(payload(["9.9.9.1", "9.9.9.2", "9.9.9.3"]), OWNER))
        assert second["status"] == "partial" and second["reason"] == "result_limit"
        assert sum(len(json.dumps(item).encode()) for item in [first, second]) <= 16384
        assert service._retained_bytes <= 16384
        assert service._retained_bytes == sum(job.result_bytes for job in service._jobs.values())
        clock.now += 120
        with pytest.raises(module().VTJobError) as exc:
            service.get(first["job_id"], OWNER)
        assert exc.value.code == "not_found"
        assert service._retained_bytes == 0
        next_job = terminal(service, service.create(payload(), OWNER))
        assert next_job["status"] == "completed"
    finally:
        service.close()

    service = module().DomainVTJobs(lambda *args, **kwargs: CLEAN, max_jobs=1)
    service.start()
    try:
        first = terminal(service, service.create(payload(), OWNER))
        second = terminal(service, service.create(payload(["1.1.1.1"]), OWNER))
        with pytest.raises(module().VTJobError) as exc:
            service.get(first["job_id"], OWNER)
        assert exc.value.code == "not_found"
        assert second["status"] == "completed" and len(service._jobs) == 1
        assert service._retained_bytes == sum(job.result_bytes for job in service._jobs.values())
    finally:
        service.close()


def test_default_one_mib_per_job_cap_and_finite_report_projection():
    service = module().DomainVTJobs(lambda *args, **kwargs: dict(CLEAN, as_owner="😀" * 256), workers=1)
    service.start()
    try:
        ips = [f"8.9.{i // 256}.{i % 256}" for i in range(700)]
        done = terminal(service, service.create(payload(ips), OWNER))
        assert done["status"] == "partial" and done["reason"] == "result_limit"
        assert 0 < done["counts"]["completed"] < 700
        assert len(json.dumps(done).encode()) <= 1048576
        assert service._retained_bytes <= 1048576
        assert_partition(done)
    finally:
        service.close()


def test_idle_worker_cannot_pin_evicted_report_owner_after_budget_refund():
    clock, idle = Clock(), threading.Event()
    service = module().DomainVTJobs(lambda *args, **kwargs: dict(CLEAN, as_owner="😀" * 256),
                                   workers=1, clock=clock)
    real_wait = service._condition.wait

    def wait(timeout=None):
        if service._jobs and all(job.status in TERMINAL for job in service._jobs.values()):
            idle.set()
        return real_wait(timeout)

    with mock.patch.object(service._condition, "wait", side_effect=wait):
        service.start()
        try:
            job = service.create(payload(), OWNER)
            terminal(service, job)
            assert idle.wait(1)
            with service._condition:
                reference = weakref.ref(service._jobs[job["job_id"]])
            clock.now += 120
            with pytest.raises(module().VTJobError):
                service.get(job["job_id"], OWNER)
            assert service._retained_bytes == 0
            assert reference() is None, "idle worker retained an evicted result owner"
        finally:
            service.close()


def test_exact_json_types_and_raw_count_limit_precede_member_parsing():
    class Text(str):
        pass

    class Object(dict):
        pass

    class Array(list):
        pass

    mod = module()
    service = mod.DomainVTJobs(lambda *args, **kwargs: CLEAN)
    service.start()
    try:
        bodies = [Object(payload()), payload(Array([IP])), payload([Text(IP)]),
                  {Text("ips"): [IP], "budget": 1, "workers": 1}]
        for body in bodies:
            with pytest.raises(mod.VTJobError) as exc:
                service.create(body, OWNER)
            assert exc.value.code == "invalid_request"
        with mock.patch.object(mod, "IPv4Address") as parser:
            with pytest.raises(mod.VTJobError):
                service.create(payload([IP] * 5001), OWNER)
            assert not parser.called
        assert service._jobs == {}
    finally:
        service.close()


@pytest.mark.parametrize("withdrawal", ["deadline", "cancel", "stop"])
def test_dispatch_rechecks_original_deadline_before_entering_provider(withdrawal):
    clock = Clock()
    entered, release = threading.Event(), threading.Event()
    lookup = mock.Mock(return_value=CLEAN)
    service = module().DomainVTJobs(lookup, workers=1, clock=clock)
    invoke = service._invoke

    def delayed(*args):
        entered.set()
        assert release.wait(2)
        return invoke(*args)

    with mock.patch.object(service, "_invoke", side_effect=delayed):
        service.start()
        try:
            job = service.create(payload(), OWNER)
            assert entered.wait(1)
            if withdrawal == "deadline":
                clock.now += 20
                expected_status, expected_reason = "partial", "timeout"
            elif withdrawal == "cancel":
                service.cancel(job["job_id"], OWNER)
                expected_status, expected_reason = "cancelled", "cancelled"
            else:
                service.stop_admission()
                expected_status, expected_reason = "cancelled", "shutdown"
            release.set()
            done = terminal(service, job)
            assert done["status"] == expected_status and done["reason"] == expected_reason
            eventually(lambda: service.get(job["job_id"], OWNER)["counts"]["running"] == 0)
            assert not lookup.called
        finally:
            release.set()
            service.close()


def test_default_global_four_mib_limit_with_five_retained_jobs():
    service = module().DomainVTJobs(lambda *args, **kwargs: dict(CLEAN, as_owner="😀" * 256), workers=1)
    service.start()
    try:
        jobs = []
        for network in range(1, 6):
            ips = [f"8.{network}.{i // 256}.{i % 256}" for i in range(320)]
            jobs.append(terminal(service, service.create(payload(ips), OWNER)))
        assert all(item["status"] == "completed" for item in jobs[:4])
        assert jobs[4]["status"] == "partial" and jobs[4]["reason"] == "result_limit"
        assert len(service._jobs) == 5
        assert service._retained_bytes <= 4194304
        assert sum(len(json.dumps(item).encode()) for item in jobs) <= 4194304
        for item in jobs:
            assert len(json.dumps(item).encode()) <= 1048576
            assert_partition(item)
    finally:
        service.close()


def test_real_short_deadline_settles_on_idle_worker_without_poll_or_native_release():
    entered, release, settled = [threading.Event() for _ in range(3)]

    def lookup(ip, **kwargs):
        entered.set()
        assert release.wait(2)
        return CLEAN

    service = module().DomainVTJobs(lookup, workers=2, deadline_seconds=0.03)
    settle = service._settle

    def observe(job, status, reason, now):
        settle(job, status, reason, now)
        if reason == "timeout":
            settled.set()

    with mock.patch.object(service, "_settle", side_effect=observe):
        service.start()
        try:
            job = service.create(payload(), OWNER)
            assert entered.wait(1)
            assert settled.wait(1), "idle fixed worker did not observe the original deadline"
            done = service.get(job["job_id"], OWNER)
            assert done["status"] == "partial" and done["counts"]["running"] == 1
            assert not release.is_set() and done["reports"] == {}
        finally:
            release.set()
            service.close()


def test_all_5000_unique_ips_are_admitted_without_retry_or_preview_truncation():
    calls = []

    def lookup(ip, **kwargs):
        calls.append(ip)
        return CLEAN

    service = module().DomainVTJobs(lookup, workers=1)
    service.start()
    try:
        ips = [f"8.10.{i // 256}.{i % 256}" for i in range(5000)]
        done = terminal(service, service.create(payload(ips), OWNER))
        assert done["status"] == "completed"
        assert done["counts"]["requested"] == done["counts"]["completed"] == 5000
        assert calls == ips
        assert_partition(done)
    finally:
        service.close()


def test_start_return_failure_keeps_actual_native_thread_joinable():
    service = module().DomainVTJobs(mock.Mock())
    real_start = threading.Thread.start
    started = []

    def fail_after_start(thread):
        real_start(thread)
        started.append(thread)
        raise RuntimeError("private post-start failure")

    with mock.patch("threading.Thread.start", autospec=True, side_effect=fail_after_start):
        with pytest.raises(RuntimeError, match="private post-start failure"):
            service.start()
    try:
        assert len(started) == 1
        assert service.close() == {"remaining": 0, "running": 0, "queued": 0}
        assert not started[0].is_alive()
        with pytest.raises(module().VTJobError) as exc:
            service.create(payload(), OWNER)
        assert exc.value.code == "unavailable"
    finally:
        service.close()


def test_public_envelope_reservation_covers_closed_metadata_maxima():
    service = module().DomainVTJobs(lambda *args, **kwargs: CLEAN)
    service.start()
    try:
        job = service.create(payload([]), OWNER)
        for key in job["counts"]:
            job["counts"][key] = 5000
        job["counts"]["running"] = 4
        job["reason"] = "result_limit"
        job["status"] = "cancelled"
        job["remaining_ms"] = 20000
        job["errors"] = {code: 5000 for code in module()._ERROR_CODES}
        job["timings"] = dict.fromkeys(job["timings"], 100000000)
        assert len(json.dumps(job, ensure_ascii=True).encode()) < module()._ENVELOPE_BYTES
    finally:
        service.close()
