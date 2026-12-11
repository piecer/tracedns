"""Real authenticated app and native-protocol peer; no model or external I/O.

Only native content and explicit audit/source fault barriers are controlled.
HTTP routes, jobs, engine, projections, decoder subprocesses and stores are real.
"""
import copy
import json
from pathlib import Path
import sys
import threading
import time
from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer as ControlServer
from types import SimpleNamespace

from local_ai_error_diagnostics import error_record, request_id_from_log
from local_ai_privacy_diagnostics import PrivacyDiagnostics
from local_ai_store_diagnostics import StoreDiagnostics
from test_local_ai_provider import DIGEST, MODEL, envelope, http_response, peer
from test_local_ai_sources import InlineExecutor
from test_stage3_core_runtime import app_factory


class HistoryReadiness:
    """Order the two background readers before history acceptance, not policy.

    The actual worker callbacks pause outside owner locks and before creating
    source-check budgets. Foreground requests, source/auth checks and native
    fences are untouched. Owners stay live; teardown releases before shutdown.
    This controlled schedule is not a native availability fix.
    """

    def __init__(self, model, service):
        self.model, self.service = model, service
        self._conditions = (model._condition, service._condition)
        self._authority = model.publication_authority()
        self._ready_bindings = None
        self._release = threading.Event()
        self._entered = {key: threading.Event() for key in ('model', 'maintenance')}
        self._resumed = {key: threading.Event() for key in self._entered}
        self._lock = threading.Lock()
        self._failures = []

    def _call(self, key, operation, *args):
        self._entered[key].set()
        # Deadlock guard matches the existing browser subprocess cap. This
        # does not alter a product wait, slice, interval or absolute deadline.
        if not self._release.wait(100):
            with self._lock:
                self._failures.append(key + '_release_timeout')
        try:
            return operation(*args)
        finally:
            self._resumed[key].set()

    def install(self, monkeypatch):
        capture, prune = self.model._capture, self.service._prune

        def capture_ready(previous):
            if previous is not None and threading.current_thread() is self.model._thread:
                return self._call('model', capture, previous)
            return capture(previous)

        def prune_ready():
            if threading.current_thread() is self.service._maintenance_worker:
                return self._call('maintenance', prune)
            return prune()

        monkeypatch.setattr(self.model, '_capture', capture_ready)
        monkeypatch.setattr(self.service, '_prune', prune_ready)

    def snapshot(self):
        with self.model._condition:
            model_live = not self.model._stopped and self.model._thread is not None and self.model._thread.is_alive()
            model_ready = self.model._payload is not None and not self.model._stale and self.model._error is None
        with self.service._condition:
            service_live = (self.service._accepting and not self.service._stopped and not self.service._closing
                            and all(thread is not None and thread.is_alive() for thread in
                                    (self.service._worker, self.service._maintenance_worker)))
        with self._lock:
            failures = list(self._failures)
        return {'model_parked': self._entered['model'].is_set() and not self._release.is_set(),
                'maintenance_parked': self._entered['maintenance'].is_set() and not self._release.is_set(),
                'model_live': model_live, 'model_ready': model_ready, 'service_live': service_live,
                'authority_unchanged': model_live and self.model.publication_authority() == self._authority,
                'bindings_unchanged': (self.model._condition, self.service._condition) == self._conditions,
                'failures': failures}

    def wait_ready(self):
        assert all(event.wait(5) for event in self._entered.values()), 'history background readers must reach unlocked gates'
        state = self.snapshot()
        assert all(state[key] for key in state if key != 'failures'), state
        assert not state['failures'], state
        # Service handles may be None at install. Pin the actual started
        # owners/conditions/threads only after both real callbacks are parked.
        bindings = (self.model, self.service, self.model._condition, self.service._condition,
                    self.model._thread, self.service._worker, self.service._maintenance_worker)
        assert all(actual is original for actual, original in zip(bindings[2:4], self._conditions))
        if self._ready_bindings is None:
            self._ready_bindings = bindings
        else:
            assert all(actual is original for actual, original in zip(bindings, self._ready_bindings)), (
                'history readiness cannot repin replacement owners or workers')

    def release(self):
        self._release.set()

    def wait_resumed(self):
        assert all(event.wait(5) for event in self._resumed.values()), 'history callbacks must resume natively'
        with self._lock:
            assert not self._failures, self._failures

    def release_receipt(self):
        assert self._ready_bindings is not None, 'history readiness must precede release receipt'
        model, service, model_condition, service_condition, model_thread, worker, maintenance = self._ready_bindings

        def identities():
            return {'model_owner_unchanged': self.model is model,
                    'service_owner_unchanged': self.service is service,
                    'bindings_unchanged': (model._condition is model_condition
                                           and service._condition is service_condition),
                    'threads_unchanged': (model._thread is model_thread and service._worker is worker
                                          and service._maintenance_worker is maintenance)}

        state = identities()
        assert all(state.values()), state
        # Neither wait holds an owner condition or creates a source-check
        # budget. Release-set alone is not completion of either native call.
        self.release()
        self.wait_resumed()
        state = identities()
        with model_condition:
            model_live = not model._stopped and model_thread.is_alive()
        with service_condition:
            service_live = (service._accepting and not service._stopped and not service._closing
                            and worker.is_alive() and maintenance.is_alive())
        with self._lock:
            failures = list(self._failures)
        receipt = {**state, 'released': self._release.is_set(),
                   'model_resumed': self._resumed['model'].is_set(),
                   'maintenance_resumed': self._resumed['maintenance'].is_set(),
                   'model_live': model_live, 'service_live': service_live, 'failures': failures}
        # Deliberate config writes can revoke the original publication. Do not
        # refresh its authority or require model_ready/authority equality here.
        assert all(receipt[key] for key in receipt if key != 'failures'), receipt
        assert not receipt['failures'], receipt
        return receipt


class HistoryPrivacyGate:
    """One real model-lock conflict, scoped to this engine's prepare thread.

    The holder starts only after native capture, immediately before the first
    native fence. It never replaces the lock, exception, Builder or deadline.
    This schedules a refusal; it does not identify a historical CI lock holder.
    """

    def __init__(self, model):
        from http_api.read_model import BackgroundReadModel
        assert type(model) is BackgroundReadModel
        self.model = model
        self._lock = threading.Lock()
        self._local = threading.local()
        self._release = threading.Event()
        self._thread = None
        self._record = {'armed': False, 'fired': 0, 'native_fence_calls': 0,
                        'holder_acquired': False, 'holder_released': False,
                        'same_model': False, 'preparing_thread': False,
                        'phase': None, 'native_code': None,
                        'deadline_unchanged': False, 'remaining_s': None, 'failures': []}

    def snapshot(self):
        with self._lock:
            return copy.deepcopy(self._record)

    def arm(self):
        with self._lock:
            assert not self._record['armed'] and not self._record['fired'], 'one history fault only'
            self._record['armed'] = True

    @contextmanager
    def preparing(self):
        previous = getattr(self._local, 'preparing', False)
        self._local.preparing = True
        try:
            yield
        finally:
            self._local.preparing = previous

    def install(self, monkeypatch):
        from security import derived_redaction as native
        original = native.Builder.fence

        def fence(owner):
            with self._lock:
                selected = (self._record['armed'] and owner.model is self.model
                            and getattr(self._local, 'preparing', False))
                if selected:
                    self._record.update(armed=False, fired=1, same_model=True,
                                        preparing_thread=True, phase=owner.status)
            if not selected:
                return original(owner)
            held = threading.Event()
            deadline = owner.budget.deadline

            def hold():
                acquired = self.model._condition.acquire(timeout=5)
                with self._lock:
                    self._record['holder_acquired'] = acquired
                try:
                    if not acquired:
                        with self._lock:
                            self._record['failures'].append('holder_acquire_timeout')
                        return
                    held.set()
                    if not self._release.wait(5):
                        with self._lock:
                            self._record['failures'].append('holder_release_timeout')
                finally:
                    if acquired:
                        self.model._condition.release()
                        with self._lock:
                            self._record['holder_released'] = True

            self._thread = threading.Thread(target=hold, name='history-model-condition-holder')
            self._thread.start()
            try:
                if not held.wait(5):
                    with self._lock:
                        self._record['failures'].append('fence_holder_timeout')
                    raise AssertionError('history condition holder did not start')
                with self._lock:
                    self._record['native_fence_calls'] += 1
                try:
                    return original(owner)
                except native.Reject as error:
                    with self._lock:
                        self._record['native_code'] = 'lock_busy' if error.args == ('lock_busy',) else 'other'
                    raise
            finally:
                self._release.set()
                self._thread.join(5)
                with self._lock:
                    self._record['deadline_unchanged'] = owner.budget.deadline == deadline
                    self._record['remaining_s'] = deadline - time.monotonic()
                    if self._thread.is_alive():
                        self._record['failures'].append('holder_join_timeout')

        monkeypatch.setattr(native.Builder, 'fence', fence)

    def close(self):
        self._release.set()
        if self._thread is not None:
            self._thread.join(5)
            assert not self._thread.is_alive(), 'history holder must retire'
        assert not self.snapshot()['failures'], 'history event gate failed, not a native privacy outcome'


@contextmanager
def application(root, monkeypatch, *, enabled=True, history_schedule=False, initial_privacy_refusal=False):
    from http_api import relationship_handlers as rh
    from http_server import ThreadingHTTPServer, make_handler
    from security import http as security_http
    from security.store import SecurityStore

    assert type(initial_privacy_refusal) is bool
    assert not initial_privacy_refusal or (enabled and history_schedule)
    prior_threads = set(threading.enumerate())
    cleanup = {}
    native_gate = threading.Event()
    audit_gate = threading.Event()
    native_gate.set()
    audit_gate.set()
    state = {"native_mode": "normal", "audit_mode": "normal", "native_entered": 0,
             "audit_entered": 0, "store_failure": False, "misp_fixture_reads": 0, "forbidden": [], "http": []}
    diagnostics = {"unexpected_errors": [], "unexpected_error_count": 0}
    diagnostics_lock = threading.Lock()
    log_error = security_http.LOGGER.error

    def observe_error(*args, **kwargs):
        error = sys.exc_info()[1]
        if error is not None:
            with diagnostics_lock:
                diagnostics["unexpected_error_count"] += 1
                if len(diagnostics["unexpected_errors"]) < 16:
                    record = error_record(error)
                    request_id = request_id_from_log(args)
                    record["request_id_valid"] = request_id is not None
                    if request_id is not None:
                        record["request_id"] = request_id
                    diagnostics["unexpected_errors"].append(record)
        return log_error(*args, **kwargs)

    monkeypatch.setattr(security_http.LOGGER, 'error', observe_error)

    def forbidden(*args, **kwargs):
        state["forbidden"].append("external provider")
        raise AssertionError("No external provider allowed in the application fixture")

    def reply(sock, stop):
        state["native_entered"] += 1
        while not native_gate.wait(.05):
            if stop.is_set():
                return
        request = json.loads(native_requests[-1]["body"])
        schema = request["format"]
        props = schema.get("oneOf", [schema])[0]["properties"]
        value = {key: props[key]["const"] for key in ("version", "kind", "language", "snapshot_digest")}
        if state["native_mode"] == "invalid":
            value = {"PRIVATE_PROVIDER_PROSE": "never display or retry"}
        elif value["kind"] == "decoder_suggest":
            value.update(candidates=[{"steps": [{"op": "base64"}, {"op": "ascii"}]}],
                         insufficient_reason=None)
        else:
            check = "inspect_pair_coverage" if value["kind"] == "relationship_pair" else "inspect_delivery_progress"
            value.update(summary=[{"text": "보존된 근거를 확인하세요. 귀속 증거가 아닙니다."
                                   if value["language"] == "ko" else
                                   "Inspect retained evidence; this is not attribution.",
                                   "evidence_ids": ["e1"]}],
                         counterpoints=[], limitations=[],
                         next_checks=[{"code": check, "evidence_ids": ["e1"]}])
        sock.sendall(http_response(envelope(json.dumps(value))))

    history_gate = readiness = readiness_release = initial_refusal = None
    history_ready = False
    resources = ExitStack()
    cleanup_error = None
    primary = None

    def finish(operation, *args):
        nonlocal cleanup_error
        try:
            operation(*args)
            return True
        except BaseException as error:
            if cleanup_error is None:
                cleanup_error = error
            return False

    try:
        privacy_diagnostics = resources.enter_context(PrivacyDiagnostics())
        origin, native_requests, _ = resources.enter_context(peer(chat=reply))
        store_hooks = resources.enter_context(ExitStack())
        history_hooks = resources.enter_context(ExitStack())
        config = {"domains": [], "servers": [], "interval": 60, "config_revision": 0,
                  "alerts": {}, "custom_decoders": [
                      {"name": f"fixture_{i}", "steps": [{"op": "base64"}, {"op": "ascii"}]}
                      for i in range(6)],
                  "local_ai": {"enabled": True, "origin": origin, "model": MODEL, "model_digest": DIGEST}}
        if not enabled:
            config['local_ai'] = {'enabled': False}
        # The ordinary runtime also owns its sightings side-stream. Isolate it
        # before constructing the application, without relying on caller env.
        monkeypatch.setenv("MISP_SIGHTING_BATCH_FILE", str(root / "sightings.json"))
        core = app_factory(root / "ledger", config=config)
        server = control = server_thread = control_thread = None
        try:
            store = SecurityStore(root / "security" / "auth.db", create=True)
            store.bootstrap("fixture", "fixture-only-password")
            original_audit = store.audit_llm_lifecycle
            original_provider_state = store.llm_provider_state

            def provider_state():
                if state['store_failure']:
                    raise OSError('private store fault')
                return original_provider_state()

            monkeypatch.setattr(store, 'llm_provider_state', provider_state)

            def audit(*args, **kwargs):
                if kwargs["outcome"] == "completed":
                    state["audit_entered"] += 1
                    assert audit_gate.wait(15), "test must release terminal audit"
                    if state["audit_mode"] == "failed":
                        raise OSError("private fixture audit failure")
                return original_audit(*args, **kwargs)

            if not initial_privacy_refusal:
                monkeypatch.setattr(store, "audit_llm_lifecycle", audit)
            store_diagnostics = StoreDiagnostics(store)
            # Own restoration before hooks can change any instance binding.
            if not initial_privacy_refusal:
                store_hooks.callback(store_diagnostics.__exit__, None, None, None)
                store_diagnostics.__enter__()
            handler = make_handler(config, core.cfg.lock, str(root / "ledger" / "config"),
                                   str(root / "history"), core.current, core.history,
                                   security_store=store, insecure_http=True,
                                   state_repository=core.repo, config_service=core.service,
                                   delivery_diagnostics=core.delivery.store.diagnostics_snapshot,
                                   delivery_health=core.delivery.health_snapshot)
            if initial_privacy_refusal:
                from local_ai_initial_admission_refusal import InitialAdmissionPrivacyRefusal
                initial_refusal = InitialAdmissionPrivacyRefusal(
                    config, core.cfg.lock, core.service.read_model, handler.local_ai, store)
                initial_refusal.install(audit_lifecycle=audit)
                # Nest store observation outside the owned refusal hooks. Its
                # restoration must reveal, never overwrite, retained hooks.
                store_hooks.callback(store_diagnostics.__exit__, None, None, None)
                store_diagnostics.__enter__()
            if history_schedule:
                assert enabled
                readiness = HistoryReadiness(core.service.read_model, handler.local_ai)
                readiness.install(history_hooks.enter_context(monkeypatch.context()))
            checkout = Path(__file__).resolve().parents[1]
            modules = ['http_server', 'http_api_handlers', 'security.store']
            if enabled:
                modules += ['local_ai.engine', 'local_ai.service', 'local_ai.sources',
                            'local_ai.provider', 'local_ai.decoder', 'local_ai.privacy',
                            'security.derived_redaction', 'http_api.read_model']
            for name in modules:
                filename = sys.modules[name].__file__
                assert filename is not None
                assert Path(filename).resolve() == checkout / (name.replace('.', '/') + '.py')

            class Producer(InlineExecutor):
                def __init__(self):
                    self._processes = {}

                def shutdown(self, **kwargs):
                    pass  # Inline execution creates no pool or processes.

            handler.relationship_jobs.executor = Producer()
            for name in ("begin_cache_batch", "end_cache_batch", "get_vt_runtime_config"):
                monkeypatch.setattr(rh, name, None)
            monkeypatch.setattr(rh, "_load_geoip_reader", lambda path: None)
            monkeypatch.setattr(rh, "get_ip_report", forbidden)
            # Only the exclusion test uses this in-memory source. No MISP
            # transport/client is constructed; normalization/scoring stay real.
            import mispupdate_code

            def synthetic_event(event_id):
                assert event_id == 17
                state['misp_fixture_reads'] += 1
                return {'Event': {'id': '17', 'distribution': '3', 'Attribute': []}}

            monkeypatch.setattr(mispupdate_code, 'misp', SimpleNamespace(get_event=synthetic_event))

            class ObservedHandler(handler):
                def send_response(self, code, message=None):
                    state["http"].append({"method": self.command, "path": self.path, "status": code})
                    return super().send_response(code, message)

                def log_message(self, *args):
                    pass

            def snapshot():
                with diagnostics_lock:
                    errors = copy.deepcopy(diagnostics)
                return {**copy.deepcopy(state), **errors,
                        "history_privacy": None if history_gate is None else history_gate.snapshot(),
                        "history_readiness": None if readiness is None else {
                            **readiness.snapshot(),
                            "model_owner_unchanged": core.service.read_model is readiness.model,
                            "service_owner_unchanged": handler.local_ai is readiness.service},
                        "history_readiness_release": copy.deepcopy(readiness_release),
                        "initial_privacy_refusal": None if initial_refusal is None else initial_refusal.snapshot(),
                        "privacy_diagnostics": privacy_diagnostics.snapshot(),
                        "store_diagnostics": store_diagnostics.snapshot(),
                        "native": [{"path": r["path"], "body": r["body"].decode()} for r in native_requests],
                        "config": {k: copy.deepcopy(v) for k, v in config.items()
                                   if k in ("config_revision", "custom_decoders", "custom_a_decoders")},
                        "interlock": original_provider_state()}

            class Control(BaseHTTPRequestHandler):
                def log_message(self, *args):
                    pass

                def do_GET(self):
                    body = json.dumps(snapshot()).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def do_POST(self):
                    nonlocal history_gate, readiness_release
                    value = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                    action = value["action"]
                    if action == 'privacy':
                        assert value['mode'] == 'busy-next-prepare' and history_gate is None
                        gate = history_gate = HistoryPrivacyGate(core.service.read_model)
                        hooks = history_hooks.enter_context(monkeypatch.context())
                        history_hooks.callback(gate.close)
                        gate.install(hooks)
                        engine = handler.local_ai._engine
                        prepare = engine.prepare

                        def preparing(*args, **kwargs):
                            with gate.preparing():
                                return prepare(*args, **kwargs)

                        hooks.setattr(engine, 'prepare', preparing)
                        gate.arm()
                    elif action == 'readiness':
                        if readiness is None or value['mode'] != 'release':
                            self.send_error(400, 'unknown readiness control')
                            return
                        assert core.service.read_model is readiness.model
                        assert handler.local_ai is readiness.service
                        readiness_release = readiness.release_receipt()
                    elif action == "native":
                        state["native_mode"] = value["mode"]
                        (native_gate.clear if value["mode"] == "gate" else native_gate.set)()
                    elif action == "audit":
                        state["audit_mode"] = value["mode"]
                        (audit_gate.clear if value["mode"] == "gate" else audit_gate.set)()
                    elif action == 'availability':
                        if value['mode'] == 'unavailable':
                            state['store_failure'] = True
                        elif value['mode'] == 'stopped':
                            handler.local_ai.stop_admission()
                        elif value['mode'] == 'unsettled':
                            assert store.begin_llm_provider('f' * 32, store.list_users()[0])
                        else:
                            raise AssertionError('unknown availability fault')
                    else:
                        raise AssertionError("unknown fixture control")
                    self.do_GET()

            server = ThreadingHTTPServer(("127.0.0.1", 0), ObservedHandler)
            control = ControlServer(("127.0.0.1", 0), Control)
            server_thread = threading.Thread(target=server.serve_forever)
            control_thread = threading.Thread(target=control.serve_forever)
            server_thread.start()
            control_thread.start()
            if readiness is not None:
                readiness.wait_ready()
                history_ready = True
            assert native_requests == []
            yield SimpleNamespace(origin=f"http://127.0.0.1:{server.server_port}",
                                  control=f"http://127.0.0.1:{control.server_port}", snapshot=snapshot, cleanup=cleanup,
                                  initial_privacy_refusal=initial_refusal)
        finally:
            if readiness is not None:
                finish(readiness.release)  # Resume live callbacks before ordinary teardown.
            finish(native_gate.set)
            finish(audit_gate.set)
            for listener, thread in ((control, control_thread), (server, server_thread)):
                if listener is not None:
                    # shutdown requires a started serve_forever loop. A failed
                    # setup may own a listener but not yet a started thread.
                    if thread is not None and thread.is_alive():
                        finish(listener.shutdown)
                    finish(listener.server_close)

            def joined(thread):
                if thread.ident is not None:
                    thread.join(5)
                assert not thread.is_alive()

            for thread in (control_thread, server_thread):
                if thread is not None:
                    finish(joined, thread)
            finish(core.delivery.stop)
            if readiness is not None and history_ready:
                finish(readiness.wait_resumed)
            if readiness is not None:
                cleanup['history_callbacks_resumed'] = all(event.is_set() for event in readiness._resumed.values())

            def checked_background():
                assert not state["forbidden"], state["forbidden"]
                from local_ai import decoder
                assert decoder._active_child is None
                if server is not None:
                    cleanup['background_shutdown'] = server.background_shutdown
                    assert all(row is None or not isinstance(row, dict) or row.get('complete', True)
                               for row in server.background_shutdown)

            finish(checked_background)
            if initial_refusal is not None:
                finish(store_hooks.close)
                finish(initial_refusal.close)
                cleanup['initial_privacy_refusal'] = initial_refusal.snapshot()

                def checked_refusal_restoration():
                    assert cleanup['initial_privacy_refusal']['cleanup'] == 'RESTORED'
                    assert cleanup['initial_privacy_refusal']['failures'] == []

                finish(checked_refusal_restoration)
    except BaseException as error:
        primary = error
        raise
    finally:
        # Preserve the old hook lifetime/order: retire the owned workers before
        # restoring history/store bindings, the peer and privacy observations.
        # ExitStack still attempts every registered exit if one of them fails.
        restored = finish(resources.close)
        cleanup['remaining_owned_threads'] = [thread.name for thread in threading.enumerate()
                                               if thread not in prior_threads and thread.is_alive()]
        from local_ai import decoder
        cleanup['decoder_child'] = None if decoder._active_child is None else 'active'
        cleanup['native_peer_retired'] = restored and not cleanup['remaining_owned_threads']

        def checked_retirement():
            assert decoder._active_child is None
            assert cleanup['remaining_owned_threads'] == []

        finish(checked_retirement)
        if cleanup_error is not None:
            cleanup['error'] = type(cleanup_error).__name__
            if primary is None:
                raise cleanup_error
            note = getattr(primary, 'add_note', None)
            if note is not None:
                note('secondary application cleanup failure: ' + type(cleanup_error).__name__)
