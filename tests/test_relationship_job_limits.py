import json
import threading
import unittest
from concurrent.futures import Future
from typing import cast
from unittest import mock

from http_api import relationship_handlers as rh


class PendingExecutor:
    def __init__(self):
        self.futures = []
        self.submissions = []

    def submit(self, *args, **kwargs):
        future = Future()
        self.futures.append(future)
        self.submissions.append((args, kwargs))
        return future


class LockAwareCancelableFuture:
    def __init__(self, service, *, cancellable=True):
        self.service = service
        self.cancellable = cancellable
        self.cancel_called_outside_lock = False

    def cancel(self):
        # RLock reentry on this thread cannot prove that the caller unlocked it.
        result = Future()

        def probe():
            try:
                acquired = self.service.lock.acquire(blocking=False)
                if acquired:
                    self.service.lock.release()
                result.set_result(acquired)
            except BaseException as exc:
                result.set_exception(exc)

        worker = threading.Thread(target=probe)
        worker.start()
        worker.join(timeout=5)
        assert not worker.is_alive(), 'nonblocking lock probe did not finish'
        self.cancel_called_outside_lock = result.result(timeout=0)
        return self.cancel_called_outside_lock and self.cancellable


class FailIfCancelledFuture:
    def cancel(self):
        raise AssertionError("cancel must not be called for terminal jobs")


class TestRelationshipLockProbe(unittest.TestCase):
    def test_free_lock_control(self):
        service = rh.RelationshipJobService()
        future = LockAwareCancelableFuture(service)
        self.assertTrue(future.cancel())
        self.assertTrue(future.cancel_called_outside_lock)

    def test_held_rlock_control(self):
        service = rh.RelationshipJobService()
        future = LockAwareCancelableFuture(service)
        with service.lock:
            self.assertFalse(future.cancel())
        self.assertFalse(future.cancel_called_outside_lock)


def test_limit_fixture_preserves_legacy_owner_state():
    legacy = (rh._legacy_job_service, rh._IP_REL_JOBS, rh._IP_REL_JOB_EXECUTOR)
    probe = TestRelationshipJobLimit()
    probe.setUp()
    try:
        assert rh._legacy_job_service is legacy[0]
        assert rh._IP_REL_JOBS is legacy[1]
        assert rh._IP_REL_JOB_EXECUTOR is legacy[2]
        assert isinstance(probe.service, rh.RelationshipJobService)
    finally:
        probe.tearDown()


class TestRelationshipJobLimit(unittest.TestCase):
    def setUp(self):
        self.service = rh.RelationshipJobService()
        self.service.executor = PendingExecutor()

    def test_rejects_submission_when_all_pending_slots_are_used(self):
        with mock.patch.object(rh, "_IP_REL_JOB_MAX_PENDING", 2):
            rh.start_ip_relationship_job({"ips": ["1.1.1.1"]}, service=self.service)
            rh.start_ip_relationship_job({"ips": ["8.8.8.8"]}, service=self.service)
            with self.assertRaises(rh.RelationshipJobCapacityError):
                rh.start_ip_relationship_job({"ips": ["9.9.9.9"]}, service=self.service)

        self.assertEqual(len(self.service.jobs), 2)
        executor = cast(PendingExecutor, self.service.executor)
        self.assertEqual(len(executor.futures), 2)

    def test_capacity_preflight_rejects_before_expensive_request_preparation(self):
        self.service.jobs = {
            "first": {"status": "running"},
            "second": {"status": "queued"},
        }

        with mock.patch.object(rh, "_IP_REL_JOB_MAX_PENDING", 2):
            with self.assertRaisesRegex(
                rh.RelationshipJobCapacityError,
                "queue is full",
            ):
                rh.ensure_ip_relationship_job_capacity(service=self.service)

    def test_submission_snapshots_current_vt_runtime_config_for_worker(self):
        config = {"api_key": "rotated-key", "cache_ttl": 12345}

        with mock.patch.object(rh, "get_vt_runtime_config", return_value=config):
            rh.start_ip_relationship_job({"ips": ["1.1.1.1"]}, service=self.service)

        executor = cast(PendingExecutor, self.service.executor)
        args, kwargs = executor.submissions[0]
        self.assertEqual(kwargs, {})
        self.assertEqual(args[3], config)

    def test_submission_snapshots_bounded_json_local_dns_context_for_worker(self):
        context = {
            "8.8.8.8": {
                "domains": {"b.example", "a.example"},
                "record_types": {"TXT"},
                "decoders": {"TXT:cafebabe_xor_base64"},
                "count": 2,
                "last_ts": 123,
            }
        }

        misp_context = {
            "event": {"id": "42"},
            "access": {"tlp_tags": ["tlp:amber"]},
        }
        rh.start_ip_relationship_job(
            {"ips": ["8.8.8.8"]},
            local_dns_context=context,
            misp_context=misp_context,
            service=self.service,
        )
        misp_context["event"]["id"] = "mutated"

        executor = cast(PendingExecutor, self.service.executor)
        args, kwargs = executor.submissions[0]
        self.assertEqual(kwargs, {})
        self.assertEqual(args[4], {
            "8.8.8.8": {
                "domains": ["a.example", "b.example"],
                "record_types": ["TXT"],
                "decoders": ["TXT:cafebabe_xor_base64"],
                "count": 2,
                "last_ts": 123,
            }
        })
        self.assertFalse(args[5]["truncated"])
        self.assertEqual(args[6]["event"]["id"], "42")

    def test_local_context_byte_cap_and_truncation_metadata_reach_worker(self):
        context = {
            f"2001:db8::{index}": {
                "domains": [f"{label}.example" for label in range(33)],
                "record_types": ["A"],
            }
            for index in range(8)
        }

        with mock.patch.object(rh, "_IP_REL_LOCAL_CONTEXT_MAX_BYTES", 600):
            rh.start_ip_relationship_job(
                {"ips": list(context), "include_vt": False},
                local_dns_context=context,
                service=self.service,
            )

        executor = cast(PendingExecutor, self.service.executor)
        args, kwargs = executor.submissions[0]
        snapshot = args[4]
        metadata = args[5]
        self.assertEqual(kwargs, {})
        self.assertLessEqual(
            len(json.dumps(snapshot, ensure_ascii=False, separators=(",", ":")).encode("utf-8")),
            600,
        )
        self.assertTrue(metadata["truncated"])
        self.assertTrue(metadata["byte_limit_reached"])
        self.assertGreater(metadata["ips_omitted"], 0)

    def assert_request_rejected_before_submit(self, data):
        with self.assertRaises(rh.RelationshipRequestError) as caught:
            rh.start_ip_relationship_job(data, service=self.service)

        self.assertEqual(caught.exception.status_code, 400)
        executor = cast(PendingExecutor, self.service.executor)
        self.assertEqual(executor.futures, [])
        self.assertEqual(self.service.jobs, {})

    def test_rejects_non_object_payload_before_submit(self):
        self.assert_request_rejected_before_submit(["1.1.1.1"])

    def test_rejects_invalid_ips_type_before_submit(self):
        self.assert_request_rejected_before_submit({"ips": {"ip": "1.1.1.1"}})

    def test_rejects_empty_input_before_submit(self):
        self.assert_request_rejected_before_submit({"ips": ""})

    def test_rejects_invalid_only_input_before_submit(self):
        self.assert_request_rejected_before_submit({"ips": ["not-an-ip", "also-bad"]})

    def test_rejects_malformed_bucket_max_before_submit(self):
        with self.assertRaises(rh.RelationshipRequestError) as ctx:
            rh.start_ip_relationship_job({"ips": ["8.8.8.8"], "bucket_max": "bad"}, service=self.service)

        self.assertEqual(ctx.exception.status_code, 400)
        self.assertEqual(ctx.exception.payload["error"], "bucket_max must be an integer")
        executor = cast(PendingExecutor, self.service.executor)
        self.assertEqual(executor.futures, [])

    def test_rejects_more_than_20000_tokens_before_submit(self):
        self.assert_request_rejected_before_submit({"ips": " ".join(["bad"] * 20001)})

    def test_rejects_more_than_10000_unique_valid_ips_before_submit(self):
        ips = [f"2001:db8::{index:x}" for index in range(10001)]
        self.assert_request_rejected_before_submit({"ips": ips})

    def test_cleanup_keeps_active_jobs_past_ttl(self):
        self.service.jobs["active"] = {
            "status": "running",
            "created_at": 100,
            "done_at": None,
        }
        with mock.patch.object(rh, "_IP_REL_JOB_TTL_SECONDS", 300):
            rh._cleanup_ip_rel_jobs(now=401, service=self.service)
        self.assertIn("active", self.service.jobs)

    def test_shutdown_releases_executor_without_waiting_for_running_jobs(self):
        executor = mock.Mock()
        self.service.executor = executor

        rh.shutdown_ip_relationship_jobs(wait=False, service=self.service)

        self.assertIsNone(self.service.executor)
        executor.shutdown.assert_called_once_with(wait=False, cancel_futures=True)

    def test_cleanup_removes_only_expired_terminal_jobs(self):
        self.service.jobs["done"] = {
            "status": "completed",
            "created_at": 10,
            "done_at": 100,
        }
        with mock.patch.object(rh, "_IP_REL_JOB_TTL_SECONDS", 300):
            rh._cleanup_ip_rel_jobs(now=401, service=self.service)
        self.assertNotIn("done", self.service.jobs)

    def test_cleanup_bounds_terminal_jobs_by_count_and_result_bytes(self):
        for index, result_bytes in enumerate((40, 40, 40), start=1):
            self.service.jobs[f"done-{index}"] = {
                "status": "completed",
                "created_at": index,
                "done_at": index,
                "result_bytes": result_bytes,
            }
        self.service.jobs["active"] = {
            "status": "running",
            "created_at": 0,
            "done_at": None,
        }

        with (
            mock.patch.object(rh, "_IP_REL_JOB_MAX_TERMINAL", 2),
            mock.patch.object(rh, "_IP_REL_JOB_MAX_RESULT_BYTES", 70),
        ):
            rh._cleanup_ip_rel_jobs(now=10, service=self.service)

        self.assertEqual(set(self.service.jobs), {"active", "done-3"})

    def test_submission_releases_oversized_result_future(self):
        import gc
        import weakref

        class Payload(dict):
            pass

        refs = []

        class ImmediateExecutor:
            def submit(self, fn, *args):
                result = fn(*args)
                result['payload'] = Payload(result['payload'])
                refs.append(weakref.ref(result['payload']))
                future = Future()
                future.set_result(result)
                return future

        self.service.executor = ImmediateExecutor()
        with mock.patch.object(rh, '_IP_REL_JOB_MAX_RESULT_BYTES', 1024 * 1024):
            job_id = rh.start_ip_relationship_job({
                'ips': [f'2001:db8::{i:x}' for i in range(2000)],
                'include_vt': False,
            }, service=self.service)['job_id']
        payload, status = rh.get_ip_relationship_job(job_id, include_result=True, service=self.service)
        self.assertEqual(status, 200)
        self.assertEqual(payload['status_code'], 413)
        self.assertTrue(payload['result']['result_too_large'])
        gc.collect()
        self.assertTrue(refs[0]() is None, 'terminal job retains rejected payload through its Future')

    def test_completion_replaces_oversized_result_with_explicit_failure(self):
        future = Future()
        future.set_result({"status_code": 200, "payload": {"status": "ok", "data": "x" * 1000}})
        self.service.jobs["oversized"] = {
            "job_id": "oversized",
            "status": "running",
            "done_at": None,
        }

        with mock.patch.object(rh, "_IP_REL_JOB_MAX_RESULT_BYTES", 256):
            rh._ip_rel_job_done("oversized", future, service=self.service)

        job = self.service.jobs["oversized"]
        self.assertEqual(job["status"], "failed")
        self.assertEqual(job["status_code"], 413)
        self.assertTrue(job["result"]["result_too_large"])
        self.assertEqual(job["result"]["max_result_bytes"], 256)
        self.assertGreater(job["result"]["result_bytes"], 256)
        self.assertNotIn("data", job["result"])

    def test_cancel_calls_future_outside_job_lock(self):
        future = LockAwareCancelableFuture(self.service)
        self.service.jobs["pending"] = {
            "job_id": "pending",
            "status": "running",
            "future": future,
            "done_at": None,
        }

        payload, status = rh.cancel_ip_relationship_job("pending", service=self.service)

        self.assertEqual(status, 200)
        self.assertTrue(payload["cancelled"])
        self.assertTrue(future.cancel_called_outside_lock)

    def test_cancel_pending_future_sets_terminal_cancelled_status(self):
        future = Future()
        self.service.jobs["pending"] = {
            "job_id": "pending",
            "status": "running",
            "future": future,
            "done_at": None,
        }
        future.add_done_callback(
            lambda completed: rh._ip_rel_job_done("pending", completed, service=self.service)
        )

        payload, status = rh.cancel_ip_relationship_job("pending", service=self.service)
        job_payload, job_status = rh.get_ip_relationship_job("pending", service=self.service)

        self.assertEqual(status, 200)
        self.assertEqual(
            payload,
            {"status": "cancelled", "job_id": "pending", "cancelled": True},
        )
        self.assertEqual(job_status, 200)
        self.assertEqual(job_payload["status"], "cancelled")
        self.assertIsNotNone(job_payload["done_at"])

    def test_cancel_missing_job_returns_not_found(self):
        payload, status = rh.cancel_ip_relationship_job("missing", service=self.service)

        self.assertEqual(status, 404)
        self.assertEqual(payload, {"error": "job not found"})

    def test_cancel_already_cancelled_job_is_idempotent(self):
        self.service.jobs["cancelled"] = {
            "job_id": "cancelled",
            "status": "cancelled",
            "future": FailIfCancelledFuture(),
            "done_at": 123,
        }

        payload, status = rh.cancel_ip_relationship_job("cancelled", service=self.service)

        self.assertEqual(status, 200)
        self.assertEqual(
            payload,
            {"status": "cancelled", "job_id": "cancelled", "cancelled": True},
        )

    def test_completion_callback_does_not_overwrite_terminal_cancelled_status(self):
        future = Future()
        future.set_result({"status_code": 200, "payload": {"status": "ok"}})
        self.service.jobs["cancelled"] = {
            "job_id": "cancelled",
            "status": "cancelled",
            "done_at": 123,
        }

        rh._ip_rel_job_done("cancelled", future, service=self.service)

        self.assertEqual(self.service.jobs["cancelled"]["status"], "cancelled")
        self.assertEqual(self.service.jobs["cancelled"]["done_at"], 123)

    def test_cancel_running_job_returns_conflict_and_reason(self):
        future = LockAwareCancelableFuture(self.service, cancellable=False)
        self.service.jobs["running"] = {
            "job_id": "running",
            "status": "running",
            "future": future,
            "done_at": None,
        }

        payload, status = rh.cancel_ip_relationship_job("running", service=self.service)

        self.assertEqual(status, 409)
        self.assertEqual(
            payload,
            {
                "status": "running",
                "job_id": "running",
                "cancelled": False,
                "reason": "already_running",
            },
        )
        self.assertTrue(future.cancel_called_outside_lock)

    def test_cancel_completed_or_failed_job_returns_finished_conflict(self):
        for terminal_status in ("completed", "failed"):
            with self.subTest(status=terminal_status):
                self.service.jobs[terminal_status] = {
                    "job_id": terminal_status,
                    "status": terminal_status,
                    "future": FailIfCancelledFuture(),
                    "done_at": 123,
                }

                payload, status = rh.cancel_ip_relationship_job(terminal_status, service=self.service)

                self.assertEqual(status, 409)
                self.assertEqual(
                    payload,
                    {
                        "status": terminal_status,
                        "job_id": terminal_status,
                        "cancelled": False,
                        "reason": "already_finished",
                    },
                )

    def test_get_job_reports_not_found_and_only_includes_terminal_result_on_request(self):
        payload, status = rh.get_ip_relationship_job("missing", include_result=True, service=self.service)
        self.assertEqual((payload, status), ({"error": "job not found"}, 404))

        self.service.jobs["done"] = {
            "job_id": "done",
            "status": "completed",
            "created_at": 10,
            "done_at": rh.time.time(),
            "status_code": 200,
            "error": None,
            "result": {"status": "ok"},
        }
        without_result, status = rh.get_ip_relationship_job("done", service=self.service)
        with_result, _ = rh.get_ip_relationship_job("done", include_result=True, service=self.service)

        self.assertEqual(status, 200)
        self.assertNotIn("result", without_result)
        self.assertEqual(with_result["result"], {"status": "ok"})

    def test_done_callback_maps_success_http_failure_exception_and_cancellation(self):
        cases = []

        success = Future()
        success.set_result({"status_code": 200, "payload": {"status": "ok"}})
        cases.append(("success", success, "completed", 200, None))

        http_failure = Future()
        http_failure.set_result({"status_code": 400, "payload": {"error": "bad"}})
        cases.append(("http-failure", http_failure, "failed", 400, None))

        exception = Future()
        exception.set_exception(RuntimeError("worker failed"))
        cases.append(("exception", exception, "failed", 500, "relationship analysis failed"))

        cancelled = Future()
        cancelled.cancel()
        cases.append(("cancelled-future", cancelled, "cancelled", None, None))

        for job_id, future, expected_status, expected_code, expected_error in cases:
            with self.subTest(job_id=job_id):
                self.service.jobs[job_id] = {
                    "job_id": job_id,
                    "status": "running",
                    "done_at": None,
                }
                rh._ip_rel_job_done(job_id, future, service=self.service)
                job = self.service.jobs[job_id]
                self.assertEqual(job["status"], expected_status)
                self.assertIsNotNone(job["done_at"])
                if expected_code is not None:
                    self.assertEqual(job["status_code"], expected_code)
                if expected_error is not None:
                    self.assertEqual(job["error"], expected_error)

        self.assertEqual(self.service.jobs["success"]["result"], {"status": "ok"})
        self.assertEqual(self.service.jobs["http-failure"]["result"], {"error": "bad"})
        failed_payload, failed_status = rh.get_ip_relationship_job("exception", service=self.service)
        self.assertEqual(failed_status, 200)
        self.assertNotIn("worker failed", str(failed_payload))

    def test_done_callback_ignores_job_removed_before_completion(self):
        future = Future()
        future.set_result({"status_code": 200, "payload": {"status": "ok"}})

        rh._ip_rel_job_done("removed", future, service=self.service)

        self.assertNotIn("removed", self.service.jobs)

    def test_submission_failure_removes_provisional_job(self):
        class BrokenExecutor:
            def submit(self, *_args, **_kwargs):
                raise RuntimeError("executor unavailable")

        self.service.executor = BrokenExecutor()

        with self.assertRaisesRegex(RuntimeError, "executor unavailable"):
            rh.start_ip_relationship_job({"ips": ["1.1.1.1"]}, service=self.service)

        self.assertEqual(self.service.jobs, {})

    def test_cancel_without_future_truthfully_reports_running(self):
        self.service.jobs["queued"] = {
            "job_id": "queued",
            "status": "queued",
            "future": None,
            "done_at": None,
        }

        payload, status = rh.cancel_ip_relationship_job("queued", service=self.service)

        self.assertEqual(status, 409)
        self.assertEqual(payload, {
            "status": "queued",
            "job_id": "queued",
            "cancelled": False,
            "reason": "already_running",
        })

    def test_parent_logs_phase_costs_without_exposing_inputs_or_changing_result(self):
        elapsed = 0
        ips = ['2001:db8::1', '2001:db8::2']
        context = {ip: {'domains': ['private.test'], 'decoders': ['TXT:private']} for ip in ips}
        reports, visit = rh._relationship_reports, rh.topology.visit_candidates

        def timed_reports(*args, **kwargs):
            nonlocal elapsed
            elapsed += 2
            return reports(*args, **kwargs)

        def timed_visit(*args, **kwargs):
            nonlocal elapsed
            elapsed += 3
            return visit(*args, **kwargs)

        with (
            mock.patch.object(rh.time, 'perf_counter', side_effect=lambda: elapsed),
            mock.patch.object(rh, '_relationship_reports', timed_reports),
            mock.patch.object(rh.topology, 'visit_candidates', timed_visit),
        ):
            job = rh.start_ip_relationship_job({'ips': ips, 'include_vt': False},
                                               local_dns_context=context, service=self.service)
            executor = cast(PendingExecutor, self.service.executor)
            (worker, *args), kwargs = executor.submissions[0]
            elapsed += 7  # Time before the submitted worker starts.
            result = worker(*args, **kwargs)
            with self.assertLogs(rh.logger, 'INFO') as captured:
                executor.futures[0].set_result(result)

        self.assertEqual([record.getMessage() for record in captured.records], [
            'Relationship job submit_to_result_ms=12000 worker_ms=5000 vt_ms=2000 pairs_ms=3000 '
            'candidates=1 enumerated=1 candidate_limit_reached=False work_limit_reached=False'
        ])
        public, code = rh.get_ip_relationship_job(job['job_id'], include_result=True, service=self.service)
        self.assertEqual(code, 200)
        self.assertEqual(public['result']['pair_count'], 1)
        self.assertNotIn('pairs_ms', json.dumps(public))

    def test_worker_payload_returns_public_analysis_response(self):
        result = rh._run_ip_relationship_analysis_payload({
            "ips": ["1.1.1.1"],
            "include_vt": False,
        })

        self.assertEqual(result["status_code"], 200)
        self.assertEqual(result["payload"]["status"], "ok")
        self.assertEqual(result["payload"]["valid_count"], 1)

    def test_worker_applies_vt_runtime_snapshot_before_analysis(self):
        config = {"api_key": "rotated-key", "cache_ttl": 12345}

        with mock.patch.object(rh, "apply_vt_runtime_config") as apply_config:
            rh._run_ip_relationship_analysis_payload(
                {"ips": ["1.1.1.1"], "include_vt": False},
                vt_runtime_config=config,
            )

        apply_config.assert_called_once_with(config)


def test_legacy_default_owner_compatibility_smoke():
    """Only this compatibility case substitutes the historical global owner."""
    executor = PendingExecutor()
    with (
        mock.patch.object(rh, '_legacy_job_service', rh._LegacyRelationshipJobService()),
        mock.patch.object(rh, '_IP_REL_JOBS', {}),
        mock.patch.object(rh, '_IP_REL_JOB_EXECUTOR', executor),
        mock.patch.object(rh, '_get_ip_rel_job_executor', side_effect=lambda: executor) as get_executor,
    ):
        job_id = rh.start_ip_relationship_job({'ips': ['1.1.1.1']})['job_id']
        get_executor.assert_called_once_with()
        assert rh._IP_REL_JOBS[job_id]['future'] is executor.futures[0]
        assert rh.get_ip_relationship_job(job_id)[1] == 200
        payload, status = rh.cancel_ip_relationship_job(job_id)
        assert status == 200 and payload['cancelled'] is True
        assert rh._IP_REL_JOBS[job_id]['status'] == 'cancelled'
        assert rh._IP_REL_JOBS[job_id]['done_at'] is not None


if __name__ == "__main__":
    unittest.main()
