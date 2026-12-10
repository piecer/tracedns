"""Server-owned, explicitly started Domain Verify VT batch jobs."""
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from ipaddress import IPv4Address
import json
import math
import re
import threading
import time
import uuid

from .enrichment import _compact


_TERMINAL = frozenset(("completed", "partial", "cancelled"))
_TIMINGS = ("lookup_ms", "cache_wait_ms", "inflight_wait_ms", "flush_ms")
_ERROR_CODES = frozenset(("disabled", "timeout", "rate_limited", "unauthorized", "not_found",
                          "upstream_error", "invalid_response", "response_too_large",
                          "cache_busy", "unavailable"))
# Conservative ASCII-JSON reservation for every envelope, including all error
# codes, counters and timing maxima. Report entries are charged separately.
_ENVELOPE_BYTES = 2048


class VTJobError(Exception):
    """Transport-independent, fixed-code admission/ownership refusal."""

    def __init__(self, code, status):
        super().__init__(code)
        self.code = code
        self.status = status


@dataclass
class _Job:
    job_id: str
    owner: tuple
    todo: deque
    requested: int
    eligible: int
    budget: int
    selected: int
    skipped: int
    workers: int
    created: float
    deadline: float
    status: str = "queued"
    reason: str | None = None
    attempted: int = 0
    failed: int = 0
    running: set = field(default_factory=set)
    reports: dict = field(default_factory=dict)
    errors: dict = field(default_factory=dict)
    timings: dict = field(default_factory=lambda: dict.fromkeys(_TIMINGS, 0))
    finished: float | None = None
    retired_at: float | None = None
    cancellation_requested: bool = False
    result_bytes: int = _ENVELOPE_BYTES


class DomainVTJobs:
    """Bounded, fixed-lifetime workers; constructor/start never call lookup.

    Wire counts use unique canonical IPv4 identities, not raw token count:
    requested = eligible + skipped; eligible = selected + omitted;
    selected = completed + failed + pending. The raw list still has its own
    pre-normalization cap. Budget applies only to eligible global unicast IPs.
    ``attempted`` includes cooldown refusals (an adjudicated attempt, not an
    assertion of a network dial). ``failed`` and errors count unavailable
    attempted outcomes; clean zero reports require BOTH risk counters.

    ``pending`` is unresolved coverage, including unstarted work abandoned at
    terminal deadline/cancel/result-limit. It is not a promise of future work.
    ``running`` separately counts physical worker custody, including projection
    and publication. Logical terminal state freezes results/errors/timings;
    only running/cancellation_complete can change while callbacks drain.
    Cancellation is best effort and cannot interrupt native provider code.

    The last pre-callback locked check is dispatch's linearization point;
    cancellation after it may overlap an already admitted callback. Every
    lookup receives the ORIGINAL monotonic deadline. No watchdog/dispatcher
    or replacement threads are created if all workers hang: public operations
    and returning/idle workers observe expiry, without releasing live slots.

    TTL starts at physical retirement (never evict a draining owner). Fully
    retired jobs can be evicted earlier for count/byte admission. Byte limits
    conservatively charge ASCII-JSON envelopes and compact reports, not Python
    heap overhead or caller-owned detached snapshots. Each envelope reserves
    2048 bytes, so smaller downward test budgets refuse admission. Cooldown
    expiry/oldest-entry eviction may permit a later job, never a same-job retry.

    Reasons are null, budget, ineligible, unavailable, timeout, result_limit,
    cancelled or shutdown. Only fixed error codes/numeric timings are exposed.
    Owner identity is the exact bounded (id, session_id) pair; the HTTP adapter
    remains responsible for authentication, role authorization and body bytes.
    """

    def __init__(self, lookup, *, workers=4, max_jobs=8, max_ips=5000,
                 job_bytes=1048576, total_bytes=4194304, ttl=120,
                 deadline_seconds=20, cooldown_seconds=30, cooldown_entries=2048,
                 clock=time.monotonic):
        for name, value, maximum in (("workers", workers, 4), ("max_jobs", max_jobs, 8),
                                     ("max_ips", max_ips, 5000), ("job_bytes", job_bytes, 1048576),
                                     ("total_bytes", total_bytes, 4194304),
                                     ("cooldown_entries", cooldown_entries, 2048)):
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError(f"invalid {name}")
        for name, value, maximum in (("ttl", ttl, 120), ("deadline_seconds", deadline_seconds, 20),
                                     ("cooldown_seconds", cooldown_seconds, 30)):
            if (type(value) not in (int, float) or not 0 <= value <= maximum
                    or not math.isfinite(value) or (name == "deadline_seconds" and value == 0)):
                raise ValueError(f"invalid {name}")
        self._lookup = lookup
        self._workers = workers
        self._max_jobs = max_jobs
        self._max_ips = max_ips
        self._job_bytes = job_bytes
        self._total_bytes = total_bytes
        self._ttl = ttl
        self._deadline_seconds = deadline_seconds
        self._cooldown_seconds = cooldown_seconds
        self._cooldown_entries = cooldown_entries
        self._clock = clock
        self._condition = threading.Condition()
        self._threads = []
        self._jobs = {}
        self._order = deque()
        self._cooldowns = OrderedDict()
        self._retained_bytes = 0
        self._started = False
        self._stopped = False

    def start(self):
        with self._condition:
            if self._started or self._stopped or self._lookup is None:
                return
            self._started = True
            try:
                for _ in range(self._workers):
                    thread = threading.Thread(target=self._work, daemon=True, name="domain-vt-job")
                    self._threads.append(thread)
                    thread.start()
            except BaseException:
                self._stopped = True
                self._condition.notify_all()
                raise

    def create(self, payload, principal):
        owner = self._owner(principal)
        ips, requested, skipped = self._validate(payload)
        with self._condition:
            if not self._started or self._stopped:
                raise VTJobError("unavailable", 503)
            now = self._clock()
            self._refresh(now)
            if self._job_bytes < _ENVELOPE_BYTES or self._total_bytes < _ENVELOPE_BYTES:
                raise VTJobError("capacity", 429)
            while (len(self._jobs) >= self._max_jobs
                   or self._retained_bytes + _ENVELOPE_BYTES > self._total_bytes):
                retired = [job for job in self._jobs.values() if job.retired_at is not None]
                if not retired:
                    raise VTJobError("capacity", 429)
                self._drop(min(retired, key=lambda job: job.retired_at))
            selected = ips[:payload["budget"]]
            job = _Job(uuid.uuid4().hex, owner, deque(selected), requested, len(ips),
                       payload["budget"], len(selected), skipped,
                       min(payload["workers"], self._workers), now, now + self._deadline_seconds)
            self._jobs[job.job_id] = job
            self._order.append(job)
            self._retained_bytes += job.result_bytes
            self._finish_if_done(job, now)
            self._condition.notify_all()
            return self._snapshot(job, now)

    @staticmethod
    def _owner(principal, code="invalid_request", status=400):
        if type(principal) is not dict:
            raise VTJobError(code, status)
        values = (principal.get("id"), principal.get("session_id"))
        if any(type(value) is not str or not 1 <= len(value) <= 256 or not value.strip()
               for value in values):
            raise VTJobError(code, status)
        return values

    def _validate(self, payload):
        if (type(payload) is not dict or len(payload) != 3
                or any(type(key) is not str for key in payload)
                or set(payload) != {"ips", "budget", "workers"}
                or type(payload["ips"]) is not list or len(payload["ips"]) > self._max_ips
                or type(payload["budget"]) is not int or not 0 <= payload["budget"] <= 5000
                or type(payload["workers"]) is not int or not 1 <= payload["workers"] <= 32):
            raise VTJobError("invalid_request", 400)
        unique = {}
        for token in payload["ips"]:
            if type(token) is not str or not 7 <= len(token) <= 15:
                raise VTJobError("invalid_request", 400)
            try:
                address = IPv4Address(token)
            except ValueError:
                raise VTJobError("invalid_request", 400) from None
            unique[str(address)] = address.is_global and not address.is_multicast
        ips = [ip for ip, eligible in unique.items() if eligible]
        return ips, len(unique), len(unique) - len(ips)

    def _owned(self, job_id, principal):
        owner = self._owner(principal, "not_found", 404)
        if type(job_id) is not str or re.fullmatch("[0-9a-f]{32}", job_id) is None:
            raise VTJobError("not_found", 404)
        job = self._jobs.get(job_id)
        if job is None or job.owner != owner:
            raise VTJobError("not_found", 404)
        return job

    def get(self, job_id, principal):
        with self._condition:
            now = self._clock()
            self._refresh(now)
            return self._snapshot(self._owned(job_id, principal), now)

    def cancel(self, job_id, principal):
        with self._condition:
            now = self._clock()
            self._refresh(now)
            job = self._owned(job_id, principal)
            if job.status not in _TERMINAL:
                job.cancellation_requested = True
                self._settle(job, "cancelled", "cancelled", now)
                self._condition.notify_all()
            return self._snapshot(job, now)

    def _finish_if_done(self, job, now):
        if job.status in _TERMINAL and not job.running and job.retired_at is None:
            job.retired_at = now
        if job.status in _TERMINAL or job.todo or job.running:
            return
        reason = ("unavailable" if job.failed else "budget" if job.eligible > job.selected
                  else "ineligible" if job.skipped else None)
        self._settle(job, "partial" if reason else "completed", reason, now)

    @staticmethod
    def _settle(job, status, reason, now):
        job.status = status
        job.reason = reason
        job.finished = now
        job.todo.clear()
        if not job.running:
            job.retired_at = now

    def _drop(self, job):
        del self._jobs[job.job_id]
        self._order.remove(job)
        self._retained_bytes -= job.result_bytes

    def _refresh(self, now):
        while self._cooldowns:
            first = next(iter(self._cooldowns))
            if self._cooldowns[first] > now:
                break
            del self._cooldowns[first]
        for job in tuple(self._jobs.values()):
            if job.status not in _TERMINAL and now >= job.deadline:
                for ip in job.running:
                    self._remember_failure(ip, now)
                self._settle(job, "partial", "timeout", job.deadline)
                if not job.running:
                    job.retired_at = now
            if job.retired_at is not None and now - job.retired_at >= self._ttl:
                self._drop(job)

    def _snapshot(self, job, now):
        completed = len(job.reports)
        return dict(
            job_id=job.job_id, status=job.status, reason=job.reason,
            remaining_ms=(0 if job.status in _TERMINAL else
                          max(0, min(20000, int((job.deadline - now) * 1000)))),
            counts=dict(requested=job.requested, eligible=job.eligible, budget=job.budget,
                        selected=job.selected, attempted=job.attempted, completed=completed,
                        pending=job.selected - completed - job.failed, failed=job.failed,
                        omitted=job.eligible - job.selected, skipped=job.skipped,
                        running=len(job.running)),
            reports={ip: dict(report) for ip, report in job.reports.items()},
            errors=dict(job.errors),
            timings=dict(job.timings, elapsed_ms=max(0, int((
                (job.finished if job.finished is not None else now) - job.created) * 1000))),
            cancellation_requested=job.cancellation_requested,
            cancellation_complete=job.cancellation_requested and not job.running,
        )

    def _pick(self):
        for _ in range(len(self._order)):
            job = self._order[0]
            self._order.rotate(-1)
            if job.status not in _TERMINAL and job.todo and len(job.running) < job.workers:
                ip = job.todo.popleft()
                job.attempted += 1
                job.status = "running"
                cooling = ip in self._cooldowns
                if cooling:
                    self._fail(job, "unavailable")
                    self._finish_if_done(job, self._clock())
                else:
                    job.running.add(ip)
                return job, ip, cooling
        return None

    @staticmethod
    def _fail(job, code):
        job.failed += 1
        job.errors[code] = job.errors.get(code, 0) + 1

    def _remember_failure(self, ip, now):
        if not self._cooldown_seconds:
            return
        self._cooldowns[ip] = now + self._cooldown_seconds
        self._cooldowns.move_to_end(ip)
        while len(self._cooldowns) > self._cooldown_entries:
            self._cooldowns.popitem(last=False)

    @staticmethod
    def _milliseconds(value):
        if type(value) not in (int, float) or value < 0:
            return 0
        if type(value) is float and not math.isfinite(value):
            return 0
        return int(min(20000, value))

    def _invoke(self, ip, job):
        """The provider and report hooks run outside the registry condition.

        Catch callback BaseException here, not around the owner: even a callback
        SystemExit cannot strand its slot or silently shrink this fixed pool.
        No raw response, diagnostic object or exception escapes this frame.
        """
        diagnostics: dict = dict.fromkeys(_TIMINGS, 0)
        diagnostics["error_code"] = None
        with self._condition:
            self._refresh(self._clock())
            if self._stopped or job.status in _TERMINAL:
                return None, None, dict.fromkeys(_TIMINGS, 0), 0
        try:
            raw = self._lookup(ip, deadline=job.deadline, diagnostics=diagnostics)
            report = _compact(raw)
            code = diagnostics.get("error_code")
            code = code if type(code) is str and code in _ERROR_CODES else "unavailable"
            if raw is not None and (not report or not {"malicious", "suspicious"} <= report.keys()):
                report, code = None, "invalid_response"
        except BaseException:
            report, code = None, "unavailable"
        timings = {key: self._milliseconds(diagnostics.get(key)) for key in _TIMINGS}
        size = len(json.dumps({ip: report}, ensure_ascii=True, allow_nan=False)) if report else 0
        return report, code, timings, size

    def _work(self):
        while True:
            with self._condition:
                if self._stopped:
                    return
                self._refresh(self._clock())
                item = self._pick()
                while item is None and not self._stopped:
                    deadlines = [job.deadline for job in self._jobs.values()
                                 if job.status not in _TERMINAL]
                    timeout = max(0, min(deadlines) - self._clock()) if deadlines else None
                    self._condition.wait(timeout)
                    self._refresh(self._clock())
                    if not self._stopped:
                        item = self._pick()
                if self._stopped:
                    return
                assert item is not None
                job, ip, cooling = item
                if cooling:
                    job = item = None
                    continue
            report, code, timings, size = self._invoke(ip, job)
            with self._condition:
                now = self._clock()
                self._refresh(now)
                job.running.remove(ip)
                if job.status not in _TERMINAL:
                    for key, value in timings.items():
                        job.timings[key] += value
                    if report is not None:
                        if (job.result_bytes + size > self._job_bytes
                                or self._retained_bytes + size > self._total_bytes):
                            self._fail(job, "response_too_large")
                            self._settle(job, "partial", "result_limit", now)
                        else:
                            job.reports[ip] = report
                            job.result_bytes += size
                            self._retained_bytes += size
                    else:
                        self._fail(job, code)
                if report is None and code is not None:
                    self._remember_failure(ip, now)
                self._finish_if_done(job, now)
                self._condition.notify_all()
                # An idle fixed worker must not pin evicted/credited result bytes.
                job = item = report = timings = None

    def stop_admission(self):
        with self._condition:
            self._stopped = True
            now = self._clock()
            self._refresh(now)
            for job in self._jobs.values():
                if job.status not in _TERMINAL:
                    job.cancellation_requested = True
                    self._settle(job, "cancelled", "shutdown", now)
            self._condition.notify_all()

    def close(self, timeout=1):
        """Stop permanently and share one join deadline; report real live work."""
        self.stop_admission()
        deadline = time.monotonic() + max(0, timeout)
        for thread in self._threads:
            if thread.ident is not None:
                thread.join(max(0, deadline - time.monotonic()))
        with self._condition:
            running = sum(len(job.running) for job in self._jobs.values())
            queued = sum(len(job.todo) for job in self._jobs.values())
            return dict(remaining=running + queued, running=running, queued=queued)
