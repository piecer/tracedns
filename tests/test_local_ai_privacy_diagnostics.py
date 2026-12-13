"""Test-only evidence must observe native decisions, never make them."""
import importlib.util
import json
import threading
import time
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from test_ai_settings_api import app as app


def test_browser_source_manifest_covers_both_diagnostic_helpers():
    import hashlib
    import test_local_ai_app_browser as browser

    manifest = browser.source_manifest()
    for name in ('tests/local_ai_error_diagnostics.py', 'tests/local_ai_privacy_diagnostics.py'):
        assert name in manifest, 'executed diagnostic helpers must be source-bound'
        assert manifest[name]['sha256'] == hashlib.sha256((browser.ROOT / name).read_bytes()).hexdigest()


@pytest.mark.parametrize('fail_at', [1, 2, 3])
def test_privacy_hook_registration_failure_restores_before_enter_returns(fail_at, monkeypatch):
    import local_ai_privacy_diagnostics as diagnostics
    original = (diagnostics.privacy._check, diagnostics.native.Reject.__init__, diagnostics.native.Builder.slice)
    observer = diagnostics.PrivacyDiagnostics()
    callback = observer._stack.callback
    calls = []
    failure = MemoryError('PRIVATE_SENTINEL')
    def fail_once(*args, **kwargs):
        calls.append(True)
        if len(calls) == fail_at:
            raise failure
        return callback(*args, **kwargs)
    monkeypatch.setattr(observer._stack, 'callback', fail_once)
    try:
        with pytest.raises(MemoryError) as caught:
            observer.__enter__()
        assert caught.value is failure and len(calls) == fail_at
        assert (diagnostics.privacy._check, diagnostics.native.Reject.__init__, diagnostics.native.Builder.slice) == original
    finally:
        # Rescue the known RED only after the mechanism's restoration assertion.
        observer._stack.close()
        diagnostics.privacy._check, diagnostics.native.Reject.__init__, diagnostics.native.Builder.slice = original


@pytest.mark.parametrize('fail_at', range(1, 8))
@pytest.mark.parametrize('inherited', [False, True])
def test_settings_hook_registration_failure_still_calls_unmodified_test(tmp_path, monkeypatch, fail_at, inherited):
    import local_ai_privacy_diagnostics as diagnostics
    from http_api import ai_settings, local_ai
    class Handler:
        def send_response(self, code, message=None):
            return None
    class Inherited(Handler):
        pass
    handler = Inherited if inherited else Handler
    fake = SimpleNamespace(core=SimpleNamespace(service=object()), config={'config_revision': 0}, handler=handler)
    slots = ((diagnostics.privacy, '_check'), (diagnostics.native.Reject, '__init__'),
             (diagnostics.native.Builder, 'slice'), (ai_settings, 'encode_receipt'),
             (local_ai, '_write'), (ai_settings, '_write'))
    originals = [getattr(owner, name) for owner, name in slots]
    response = handler.send_response
    callback = diagnostics.ExitStack.callback
    registrations = []
    called = []
    token = object()
    def fail_once(stack, *args, **kwargs):
        registrations.append(True)
        if len(registrations) == fail_at:
            raise MemoryError('PRIVATE_SENTINEL')
        return callback(stack, *args, **kwargs)
    @diagnostics.settings_evidence
    def invoke(app, tmp_path, scenario):
        called.append(True)
        assert [getattr(owner, name) for owner, name in slots] == originals
        assert handler.send_response is response
        assert ('send_response' in vars(handler)) is (not inherited)
        return token
    monkeypatch.setattr(diagnostics.ExitStack, 'callback', fail_once)
    monkeypatch.delenv('UI_APP_EVIDENCE', raising=False)
    try:
        assert invoke(fake, tmp_path, 'return') is token
        assert called == [True] and len(registrations) == fail_at
        assert [getattr(owner, name) for owner, name in slots] == originals
    finally:
        for (owner, name), value in zip(slots, originals):
            setattr(owner, name, value)
        if inherited:
            if 'send_response' in vars(handler):
                del handler.send_response
        else:
            setattr(handler, 'send_response', response)


@pytest.mark.parametrize('setup', ['mkdir', 'registration'])
@pytest.mark.parametrize('test_raises', [False, True])
def test_settings_setup_unwind_failure_never_skips_original_test(tmp_path, monkeypatch, setup, test_raises):
    import local_ai_privacy_diagnostics as diagnostics
    from http_api import ai_settings, local_ai
    original_stack = diagnostics.ExitStack
    original_callback = original_stack.callback
    slots = ((diagnostics.privacy, '_check'), (diagnostics.native.Reject, '__init__'),
             (diagnostics.native.Builder, 'slice'), (ai_settings, 'encode_receipt'),
             (local_ai, '_write'), (ai_settings, '_write'))
    before = [getattr(owner, name) for owner, name in slots]
    setup_error, cleanup_error, primary = (RuntimeError('PRIVATE_SENTINEL') for _ in range(3))
    closed, registered, fired, called = [], [], [], []
    class CloseFaultStack(original_stack):
        def close(self):
            closed.append(True)
            if len(closed) == 1:
                raise cleanup_error
            return super().close()
    def fail_setup(*args, **kwargs):
        fired.append(True)
        raise setup_error
    def callback(stack, *args, **kwargs):
        registered.append(True)
        if len(registered) == 4:
            fail_setup()
        return original_callback(stack, *args, **kwargs)
    monkeypatch.setattr(diagnostics, 'ExitStack', CloseFaultStack)
    monkeypatch.delenv('UI_APP_EVIDENCE', raising=False)
    if setup == 'mkdir':
        monkeypatch.setattr(diagnostics.tempfile, 'mkdtemp', fail_setup)
    else:
        monkeypatch.setattr(CloseFaultStack, 'callback', callback)
    token = object()
    fake = SimpleNamespace(core=SimpleNamespace(service=object()), config={'config_revision': 0})
    @diagnostics.settings_evidence
    def invoke(app, tmp_path, scenario):
        called.append(True)
        if test_raises:
            raise primary
        return token
    try:
        if test_raises:
            with pytest.raises(RuntimeError) as caught:
                invoke(fake, tmp_path, 'fail')
            assert caught.value is primary
        else:
            assert invoke(fake, tmp_path, 'return') is token
        assert called == [True] and fired == [True] and len(closed) == 2
        assert [getattr(owner, name) for owner, name in slots] == before
    finally:
        for (owner, name), value in zip(slots, before):
            setattr(owner, name, value)


@contextmanager
def held_by_peer(lock):
    entered, release = threading.Event(), threading.Event()
    def hold():
        with lock:
            entered.set()
            assert release.wait(5)
    thread = threading.Thread(target=hold)
    thread.start()
    try:
        assert entered.wait(5)
        yield
    finally:
        release.set()
        thread.join(5)
        assert not thread.is_alive()


def test_native_condition_rejection_survives_privacy_sanitation():
    assert importlib.util.find_spec('local_ai_privacy_diagnostics') is not None
    from local_ai_privacy_diagnostics import PrivacyDiagnostics
    from local_ai import privacy
    from http_api.read_model import BackgroundReadModel
    from security import derived_redaction as native

    model = BackgroundReadModel(lambda _: None, lambda _: {})
    lock = threading.RLock()
    original_init, original_check = native.Reject.__init__, privacy._check
    deadline = time.monotonic() + 5
    with PrivacyDiagnostics() as evidence:
        with held_by_peer(model._condition), pytest.raises(privacy.PrivacyError) as caught:
            privacy.require_secret_free({'safe': True}, {'api_key': 'PRIVATE_SENTINEL'}, lock, model, deadline)
        assert caught.value.code == 'privacy_failed'
        snapshot = evidence.snapshot()
        rejects = [row for row in snapshot['records'] if row['event'] == 'reject']
        assert len(rejects) == 1
        row = rejects[0]
        assert row['code'] == 'lock_busy'
        assert row['function'] == 'Builder.slice'
        assert row['phase'] == 'capture'
        assert row['config_acquired'] is True and row['model_acquired'] is False
        assert 0 < row['remaining_s'] <= 5
        assert row['slice_remaining_s'] is None
        assert row['capture_failed'] is False
        assert type(row['line']) is int and row['line'] > 0
        assert 'PRIVATE_SENTINEL' not in json.dumps(snapshot)
        before = evidence.snapshot()
        assert privacy.require_secret_free({'safe': True}, {}, lock, model, deadline) == b'{"safe":true}'
        assert evidence.snapshot() == before
    assert native.Reject.__init__ is original_init and privacy._check is original_check


@pytest.mark.parametrize('fault', ['slice', 'unicode'])
def test_native_terminal_nonreject_keeps_origin_after_serialized_sanitation(monkeypatch, fault):
    from local_ai_privacy_diagnostics import PrivacyDiagnostics
    from local_ai import privacy
    from http_api.read_model import BackgroundReadModel
    from security import derived_redaction as native

    original = native.Builder.own_key
    def delayed(self, key):
        # Let the real 2ms slice expire; do not replace its clock or constants.
        threading.Event().wait(native.SLICE * 2)
        return original(self, key)
    config = {'safe': 0}
    if fault == 'slice':
        monkeypatch.setattr(native.Builder, 'own_key', delayed)
    else:
        config = {'\ud800': 0}
    deadline = time.monotonic() + 5
    before = native.Builder.slice
    with PrivacyDiagnostics() as evidence:
        with pytest.raises(privacy.PrivacyError):
            privacy.require_secret_free({}, config, threading.RLock(),
                                        BackgroundReadModel(lambda _: None, lambda _: {}), deadline)
        rows = evidence.snapshot()['records']
        assert rows, 'terminal non-Reject failures need native evidence, too'
        row = rows[0]
        assert row['terminal_status'] == ('deadline' if fault == 'slice' else 'invalid')
        assert row['native_kind'] == ('slice_full' if fault == 'slice' else 'UnicodeError')
        assert row['function'] == 'Builder.own_key'
        import inspect
        source, first = inspect.getsourcelines(original)
        statement = 'raise _SliceFull() from None' if fault == 'slice' else "data.extend(key[i:i + 1024].encode('utf8'))"
        assert row['line'] == first + next(i for i, text in enumerate(source) if statement in text)
        assert row['phase'] == 'capture'
        assert row['config_acquired'] is True and row['model_acquired'] is True
        assert row['capture_missing'] is False and row['remaining_s'] > 0
        assert type(row['slice_remaining_s']) is float
        if fault == 'slice':
            assert row['slice_remaining_s'] < 0
    assert native.Builder.slice is before


def test_check_failure_without_native_reject_is_explicit_and_exception_identity_survives(monkeypatch):
    from local_ai_privacy_diagnostics import PrivacyDiagnostics
    from local_ai import privacy
    original = RuntimeError('PRIVATE_SENTINEL')
    def failed(*args):
        raise original
    monkeypatch.setattr(privacy, '_check', failed)
    with PrivacyDiagnostics() as evidence:
        with pytest.raises(RuntimeError) as caught:
            privacy._check(None, None, None, None, float('nan'), None)
        assert caught.value is original
        rows = evidence.snapshot()['records']
        assert rows and rows[0]['event'] == 'check_failed'
        assert rows[0]['capture_missing'] is True
        assert rows[0]['remaining_s'] is None
        assert 'PRIVATE_SENTINEL' not in json.dumps(rows)


def test_worker_fixture_snapshot_installs_and_retires_privacy_diagnostics(tmp_path, monkeypatch):
    from local_ai_app_fixture import application
    from security import derived_redaction as native
    before = native.Builder.slice
    with application(tmp_path / 'app', monkeypatch) as app:
        assert 'privacy_diagnostics' in app.snapshot()
        assert native.Builder.slice is not before
        snapshot = app.snapshot()['privacy_diagnostics']
        assert snapshot['count'] == 0 and snapshot['records'] == []
    assert native.Builder.slice is before


@pytest.mark.parametrize('failure', ['nonzero', 'timeout'])
def test_settings_evidence_survives_native_commit_and_browser_failure(app, tmp_path, monkeypatch, failure):
    import subprocess
    import test_ai_settings_application_browser as acceptance
    from http_api import ai_settings
    root = tmp_path / 'uploaded'
    monkeypatch.setenv('UI_APP_EVIDENCE', str(root))
    monkeypatch.setenv('DIAGNOSTIC_PRIVATE_SENTINEL', 'PRIVATE_SENTINEL')
    before = ai_settings.encode_receipt
    original = subprocess.TimeoutExpired('PRIVATE_SENTINEL', 100, stderr='PRIVATE_SENTINEL')
    def run(*args, **kwargs):
        assert kwargs['timeout'] == 100
        status, body = app.client.call('POST', '/ai/settings', {'revision': app.config['config_revision'],
                                                             'settings': {'enabled': False}})
        assert status == 200 and body['revision'] == app.config['config_revision']
        if failure == 'timeout':
            raise original
        return SimpleNamespace(returncode=1, stdout='PRIMARY_SCENARIO_CONTROL', stderr='PRIVATE_SENTINEL')
    monkeypatch.setattr(acceptance.subprocess, 'run', run)
    expected = subprocess.TimeoutExpired if failure == 'timeout' else AssertionError
    for _ in range(2):
        with pytest.raises(expected) as caught:
            acceptance.test_actual_ai_settings_application_browser(app, tmp_path, 'rate-error')
        if failure == 'timeout':
            assert caught.value is original
    reports = sorted(root.glob('*/server.json'))
    assert len(reports) == 2, 'direct same-scenario callers must not collide or lose failed receipts'
    for report in reports:
        raw = report.read_text()
        assert 'PRIVATE_SENTINEL' not in raw
        document = json.loads(raw)
        assert document['outcome'] == ('timeout' if failure == 'timeout' else 'assertion_failed')
        assert document['revision'] in (1, 2)
        assert document['privacy_diagnostics']['records'] == []
        encodes = document['settings_encode']['records']
        assert [r['phase'] for r in encodes] == ['commit', 'response']
        assert all(r['outcome'] == 'returned' and r['revision'] in (1, 2) for r in encodes)
        http = document['settings_http']['records']
        assert len(http) == 1 and http[0]['status'] == 200
        assert http[0]['shape'] == 'receipt' and http[0]['committed'] is True
    assert ai_settings.encode_receipt is before


def test_numeric_metadata_is_closed_even_for_hostile_or_huge_values():
    from local_ai_privacy_diagnostics import _number, _revision
    class Hostile:
        def __float__(self):
            pytest.fail('must not coerce metadata')
        def __eq__(self, other):
            pytest.fail('must not compare arbitrary metadata')
        def __repr__(self):
            pytest.fail('must not format metadata')
    for value in (None, True, 'PRIVATE_SENTINEL', {}, Hostile(), float('nan'), float('inf'), 10 ** 1000):
        assert _number(value, -86400, 86400) is None
        assert _revision({'config_revision': value}) is None
    assert _number(-0.002, -86400, 86400) == -0.002
    assert _revision({'config_revision': 0}) == 0


def test_numeric_metadata_never_invokes_hostile_metaclass_equality():
    from local_ai_privacy_diagnostics import _number
    class HostileMeta(type):
        def __eq__(cls, other):
            pytest.fail('metadata type checks must use identity')
    class Hostile(metaclass=HostileMeta):
        pass
    assert _number(Hostile(), 0, 1) is None


def test_native_records_are_bounded_detached_and_observer_failure_cannot_mask(monkeypatch):
    import local_ai_privacy_diagnostics as diagnostics
    from local_ai import privacy
    from http_api.read_model import BackgroundReadModel
    from security import derived_redaction as native
    model = BackgroundReadModel(lambda _: None, lambda _: {})
    deadline = time.monotonic() + 5
    with diagnostics.PrivacyDiagnostics() as evidence, held_by_peer(model._condition):
        for _ in range(20):
            with pytest.raises(privacy.PrivacyError):
                privacy.require_secret_free({}, {}, threading.RLock(), model, deadline)
        snapshot = evidence.snapshot()
        assert snapshot['count'] == 40 and len(snapshot['records']) == 16
        assert snapshot['truncated'] is True and snapshot['capture_failed'] is False
        snapshot['records'].clear()
        assert len(evidence.snapshot()['records']) == 16
        def broken(*args):
            raise RuntimeError('PRIVATE_SENTINEL')
        monkeypatch.setattr(evidence, '_native', broken)
        with pytest.raises(privacy.PrivacyError) as caught:
            privacy.require_secret_free({}, {}, threading.RLock(), model, deadline)
        assert caught.value.code == 'privacy_failed'
        assert evidence.snapshot()['capture_failed'] is True
        error = native.Reject('lock_busy')
        assert type(error) is native.Reject and error.args == ('lock_busy',)
        assert 'PRIVATE_SENTINEL' not in json.dumps(evidence.snapshot())


def test_diagnostic_contention_does_not_block_native_refusal():
    from local_ai_privacy_diagnostics import PrivacyDiagnostics
    from local_ai import privacy
    from http_api.read_model import BackgroundReadModel
    model = BackgroundReadModel(lambda _: None, lambda _: {})
    with PrivacyDiagnostics() as evidence:
        with held_by_peer(model._condition), held_by_peer(evidence._lock):
            with pytest.raises(privacy.PrivacyError):
                privacy.require_secret_free({}, {}, threading.RLock(), model, time.monotonic() + 5)
        assert evidence.snapshot()['contended'] is True
        assert evidence.snapshot()['truncated'] is True
        assert evidence.snapshot()['count'] == 0


def test_success_and_native_slice_yield_keep_budget_counters_without_observer_clocks(monkeypatch):
    import local_ai_privacy_diagnostics as diagnostics
    from local_ai import privacy
    from http_api.read_model import BackgroundReadModel
    from security import derived_redaction as native
    model = BackgroundReadModel(lambda _: None, lambda _: {})
    lock = threading.RLock()
    deadline = time.monotonic() + 5
    def exercise():
        budget = native.RedactionBudget(deadline=deadline)
        owner = native.Builder({}, lock, model, budget=budget)
        before = budget.counters()
        result = owner.slice()
        after = budget.counters()
        owner.discard()
        assert budget.counters()['worker_bytes'] == budget.counters()['metadata_bytes'] == 0
        budget.close()
        return before, result, after
    baseline = exercise()
    original = native.Builder.walk_locked
    def yielding(owner):
        original(owner)
        owner.visit(513)  # Native normal-yield catch after actual traversal progress.
    monkeypatch.setattr(native.Builder, 'walk_locked', yielding)
    def forbidden_clock():
        pytest.fail('diagnostics must not sample clocks on successful calls')
    monkeypatch.setattr(diagnostics, 'time', SimpleNamespace(monotonic=forbidden_clock))
    with diagnostics.PrivacyDiagnostics() as evidence:
        observed = exercise()
        assert observed == baseline and observed[1] is baseline[1]
        assert privacy.require_secret_free({}, {}, lock, model, deadline) == b'{}'
        assert evidence.snapshot()['records'] == []


@pytest.mark.parametrize('code', ['config_revision_conflict', 'config_save_failed',
                                 'config_storage_unavailable', 'config_revision_exhausted',
                                 'PRIVATE_SENTINEL'])
def test_settings_error_code_capture_is_closed_and_complete(tmp_path, monkeypatch, code):
    from local_ai_privacy_diagnostics import settings_evidence
    from http_api import local_ai
    token = object()
    monkeypatch.setattr(local_ai, '_write', lambda *args: token)
    monkeypatch.delenv('UI_APP_EVIDENCE', raising=False)
    fake = SimpleNamespace(core=SimpleNamespace(service=object()), config={'config_revision': 0})
    handler = SimpleNamespace(path='/ai/settings')
    @settings_evidence
    def invoke(app, tmp_path, scenario):
        return local_ai._write(handler, json.dumps({'error': 'PRIVATE_SENTINEL', 'code': code}).encode(), 503)
    assert invoke(fake, tmp_path, 'return') is token
    report = json.loads(next((tmp_path / 'evidence').glob('*/server.json')).read_text())
    row = report['settings_http']['records'][0]
    assert row['status'] == 503 and row['shape'] == 'error'
    assert row['code'] == (None if code == 'PRIVATE_SENTINEL' else code)
    assert row['capture_missing'] is (code == 'PRIVATE_SENTINEL')
    assert 'PRIVATE_SENTINEL' not in json.dumps(report)


def test_settings_malformed_wire_keeps_status_without_body_or_exception_prose(tmp_path, monkeypatch):
    from local_ai_privacy_diagnostics import settings_evidence
    from http_api import local_ai
    token = object()
    monkeypatch.setattr(local_ai, '_write', lambda *args: token)
    fake = SimpleNamespace(core=SimpleNamespace(service=object()), config={'config_revision': 1})
    handler = SimpleNamespace(path='/ai/settings', _ai_settings_committed=True)
    @settings_evidence
    def invoke(app, tmp_path, scenario):
        return local_ai._write(handler, b'PRIVATE_SENTINEL', 503)
    monkeypatch.delenv('UI_APP_EVIDENCE', raising=False)
    assert invoke(fake, tmp_path, 'rate-error') is token
    report = json.loads(next((tmp_path / 'evidence').glob('*/server.json')).read_text())
    assert report['settings_http']['records'], 'malformed metadata must not erase native HTTP status'
    row = report['settings_http']['records'][0]
    assert row['status'] == 503 and row['shape'] == 'unavailable'
    assert report['settings_http']['capture_failed'] is True
    assert 'PRIVATE_SENTINEL' not in json.dumps(report)


@pytest.mark.parametrize('failure', ['mkdir', 'write', 'append'])
def test_settings_observer_fault_preserves_return_and_original_exception(tmp_path, monkeypatch, failure):
    import local_ai_privacy_diagnostics as diagnostics
    fake = SimpleNamespace(core=SimpleNamespace(service=object()), config={'config_revision': 0})
    token = object()
    original = RuntimeError('PRIVATE_SENTINEL')
    def broken(*args, **kwargs):
        raise original
    if failure == 'mkdir':
        monkeypatch.setattr(diagnostics.tempfile, 'mkdtemp', broken)
    elif failure == 'write':
        monkeypatch.setattr(diagnostics.json, 'dump', broken)
    else:
        monkeypatch.setattr(diagnostics._Records, '_append', broken)
    @diagnostics.settings_evidence
    def invoke(app, tmp_path, scenario):
        if scenario == 'fail':
            raise original
        return token
    monkeypatch.delenv('UI_APP_EVIDENCE', raising=False)
    assert invoke(fake, tmp_path, 'return') is token
    with pytest.raises(RuntimeError) as caught:
        invoke(fake, tmp_path, 'fail')
    assert caught.value is original


def test_final_fence_condition_failure_is_not_capture_or_authority_mutation(monkeypatch):
    from local_ai_privacy_diagnostics import PrivacyDiagnostics
    from local_ai import privacy
    from http_api.read_model import BackgroundReadModel
    from security import derived_redaction as native
    model = BackgroundReadModel(lambda _: None, lambda _: {})
    before = native.Builder.__init__
    gates = []
    constructions = []
    def initialize(owner, *args, **kwargs):
        before(owner, *args, **kwargs)
        constructions.append(True)
        if len(constructions) == 2:
            gate = held_by_peer(model._condition)
            gate.__enter__()
            gates.append(gate)
    monkeypatch.setattr(native.Builder, '__init__', initialize)
    try:
        with PrivacyDiagnostics() as evidence:
            with pytest.raises(privacy.PrivacyError):
                privacy.require_secret_free({}, {}, threading.RLock(), model, time.monotonic() + 5)
            row = next(r for r in evidence.snapshot()['records'] if r['event'] == 'reject')
            assert row['phase'] == 'final_fence'
            assert row['code'] == row['terminal_status'] == 'lock_busy'
            assert row['config_acquired'] is True and row['model_acquired'] is False
            assert row['remaining_s'] > 0 and row['slice_remaining_s'] is None
    finally:
        for gate in gates:
            gate.__exit__(None, None, None)


def test_final_serialized_status_without_native_exception_marks_missing_origin(monkeypatch):
    from local_ai_privacy_diagnostics import PrivacyDiagnostics
    from local_ai import privacy
    from http_api.read_model import BackgroundReadModel
    from security import derived_redaction as native
    original = native.Builder.walk_locked
    def revoke(owner):
        original(owner)
        owner.budget.close()  # Actual final eligibility, no manufactured exception.
    monkeypatch.setattr(native.Builder, 'walk_locked', revoke)
    with PrivacyDiagnostics() as evidence:
        with pytest.raises(privacy.PrivacyError):
            privacy.require_secret_free({}, {}, threading.RLock(),
                                        BackgroundReadModel(lambda _: None, lambda _: {}), time.monotonic() + 5)
        row = evidence.snapshot()['records'][0]
        assert row['terminal_status'] == 'invalid' and row['capture_missing'] is True
        assert row['phase'] == 'capture'
        assert row['function'] is None and row['line'] is None


def test_settings_committed_privacy_failure_retains_native_site_phase_and_http(app, tmp_path, monkeypatch):
    from local_ai_privacy_diagnostics import settings_evidence
    from http_api import ai_settings
    before = ai_settings.encode_receipt
    def busy(ctx, payload, *, post):
        with held_by_peer(ctx.read_model._condition):
            return before(ctx, payload, post=post)
    monkeypatch.setattr(ai_settings, 'encode_receipt', busy)
    monkeypatch.delenv('UI_APP_EVIDENCE', raising=False)
    @settings_evidence
    def invoke(app, tmp_path, scenario):
        status, body = app.client.call('POST', '/ai/settings', {'revision': 0, 'settings': {'enabled': False}})
        assert status == 503 and body['code'] == 'privacy_unavailable'
        assert app.config['config_revision'] == 1
        raise AssertionError('PRIMARY_SCENARIO_CONTROL')
    with pytest.raises(AssertionError, match='PRIMARY_SCENARIO_CONTROL'):
        invoke(app, tmp_path, 'reconfigure')
    report = json.loads(next((tmp_path / 'evidence').glob('*/server.json')).read_text())
    assert report['revision'] == 1
    assert report['settings_encode']['records'] == [{'phase': 'commit', 'revision': 1, 'outcome': 'raised'}]
    http = report['settings_http']['records'][0]
    assert http['status'] == 503 and http['code'] == 'privacy_unavailable'
    assert http['shape'] == 'error' and http['committed'] is True
    row = report['privacy_diagnostics']['records'][0]
    assert row['code'] == 'lock_busy' and row['model_acquired'] is False
    assert row['function'] == 'Builder.slice' and row['remaining_s'] > 0


def test_settings_security_fallback_retains_http_status_even_without_ai_write(app, tmp_path, monkeypatch):
    from local_ai_privacy_diagnostics import settings_evidence
    def broken(*args, **kwargs):
        raise RuntimeError('PRIVATE_SENTINEL')
    monkeypatch.setattr(app.store, 'authenticate', broken)
    monkeypatch.delenv('UI_APP_EVIDENCE', raising=False)
    @settings_evidence
    def invoke(app, tmp_path, scenario):
        status, body = app.client.call('GET', '/ai/settings')
        assert status == 503 and body['error'] == 'Service unavailable'
    invoke(app, tmp_path, 'reconfigure')
    report = json.loads(next((tmp_path / 'evidence').glob('*/server.json')).read_text())
    assert report['settings_http']['records'], 'security fallback must retain the actual status'
    row = report['settings_http']['records'][0]
    assert row['status'] == 503 and row['shape'] == 'unavailable' and row['capture_missing'] is True
    assert 'PRIVATE_SENTINEL' not in json.dumps(report)


def test_slice_observer_context_failure_still_delegates_original_method(monkeypatch):
    from local_ai_privacy_diagnostics import PrivacyDiagnostics
    from http_api.read_model import BackgroundReadModel
    from security import derived_redaction as native
    class BrokenLocal:
        def __getattribute__(self, name):
            raise RuntimeError('PRIVATE_SENTINEL')
    with PrivacyDiagnostics() as evidence:
        monkeypatch.setattr(evidence, '_local', BrokenLocal())
        budget = native.RedactionBudget(deadline=time.monotonic() + 5)
        owner = native.Builder({}, threading.RLock(), BackgroundReadModel(lambda _: None, lambda _: {}), budget=budget)
        try:
            assert owner.slice() == 'captured'
            assert evidence.snapshot()['capture_failed'] is True
        finally:
            owner.discard()
            budget.close()


def test_failed_second_acquisition_does_not_report_previous_slice_deadline(monkeypatch):
    from local_ai_privacy_diagnostics import PrivacyDiagnostics
    from local_ai import privacy
    from http_api.read_model import BackgroundReadModel
    from security import derived_redaction as native
    def check(payload, config, config_lock, read_model, deadline, max_bytes, *, allow_slice_resume):
        assert allow_slice_resume is False
        budget = native.RedactionBudget(deadline=deadline)
        owner = native.Builder(config, config_lock, read_model, budget=budget, quantum=1)
        try:
            assert owner.slice() == 'more'
            assert hasattr(owner, 'slice_end')
            with held_by_peer(read_model._condition):
                return owner.slice()
        finally:
            owner.discard()
            budget.close()
    monkeypatch.setattr(privacy, '_check', check)
    with PrivacyDiagnostics() as evidence:
        assert privacy.require_secret_free({}, {'safe': 0}, threading.RLock(),
                                           BackgroundReadModel(lambda _: None, lambda _: {}),
                                           time.monotonic() + 5) == 'lock_busy'
        row = evidence.snapshot()['records'][0]
        assert row['model_acquired'] is False
        assert row['slice_remaining_s'] is None, 'no slice was started by this failed acquisition'


@pytest.mark.parametrize('kind', ['Encoding', 'Projector'])
def test_native_code_whitelist_includes_inherited_slice(kind):
    import inspect
    import local_ai_privacy_diagnostics as diagnostics

    operation = getattr(diagnostics.native, kind)
    code = inspect.unwrap(operation.slice).__code__
    assert diagnostics._NATIVE_CODES.get(code) == '_Operation.slice'


@pytest.mark.parametrize('phase', ['encoding_before', 'projector', 'encoding_after'])
def test_inherited_native_slice_refusal_retains_site_without_changing_decision(monkeypatch, phase):
    import inspect
    from http_api.read_model import BackgroundReadModel
    from local_ai import privacy
    from local_ai_privacy_diagnostics import PrivacyDiagnostics
    from security import derived_redaction as native

    before = (privacy._check, native.Reject.__init__, native.Builder.slice,
              native._Operation.slice, native._Operation._check_dependencies)
    dependencies = native._Operation._check_dependencies
    kind = native.Projector if phase == 'projector' else native.Encoding
    ordinal = 2 if phase == 'encoding_after' else 1
    entered, fired = [], []
    deadline = time.monotonic() + 5

    def delayed(owner):
        result = dependencies(owner)
        if type(owner) is kind and owner.slices == 0:
            entered.append(owner)
            if len(entered) == ordinal:
                fired.append(owner)
                # The actual inherited slice has sampled its start already.
                # Consume its real slice; do not replace clocks or raise Reject.
                threading.Event().wait(native.SLICE * 2)
        return result

    with PrivacyDiagnostics() as evidence:
        with monkeypatch.context() as patch:
            patch.setattr(native._Operation, '_check_dependencies', delayed)
            with pytest.raises(privacy.PrivacyError) as caught:
                privacy.require_secret_free({'safe': 'PRIVATE_SENTINEL'}, {}, threading.RLock(),
                                            BackgroundReadModel(lambda _: None, lambda _: {}), deadline)
            assert caught.value.code == 'privacy_failed'
        snapshot = evidence.snapshot()
    assert before == (privacy._check, native.Reject.__init__, native.Builder.slice,
                      native._Operation.slice, native._Operation._check_dependencies)
    assert native.SLICE == .002 and len(entered) == ordinal and len(fired) == 1
    owner = fired[0]
    assert owner.steps == 0 and owner.status == 'deadline' and owner.budget.deadline == deadline
    counters = owner.budget.counters()
    assert counters['closed'] and not counters['active']
    assert all(counters[key] == 0 for key in ('worker_bytes', 'metadata_bytes',
                                             'hold_worker_bytes', 'hold_metadata_bytes'))
    assert not snapshot['capture_failed'] and not snapshot['truncated']
    assert 'PRIVATE_SENTINEL' not in json.dumps(snapshot)
    rejects = [row for row in snapshot['records'] if row['event'] == 'reject']
    assert len(rejects) == 1
    row = rejects[0]
    assert row['code'] == 'deadline' and 0 < row['remaining_s'] <= 5
    assert row['function'] == '_Operation.slice'
    source, first = inspect.getsourcelines(inspect.unwrap(native._Operation.slice))
    assert row['line'] == first + next(i for i, text in enumerate(source) if "raise Reject('deadline')" in text)
    assert row['capture_missing'] is False
    # Do not pretend that a shared inherited method identifies which operation
    # failed, or invent Builder-only acquisition/slice measurements.
    assert row['phase'] == 'check'
    assert row['config_acquired'] is row['model_acquired'] is row['slice_remaining_s'] is None
