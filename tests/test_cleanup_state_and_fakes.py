"""Cleanup-only characterization; parent owns execution and implementation.

``test_behavior_*`` describes existing behavior and should pass before cleanup.
``test_structural_*`` is an intentional maintainability RED, not evidence of a
behavioral defect. No original fault selectors or lifecycle assertions change.
"""
import ast
from pathlib import Path

import pytest

import security.derived_redaction as redaction
from tests import test_delivery_adapters_steps as canonical
from tests import test_delivery_provider_diagnostics as diagnostic
from tests.test_stage4_redaction_plan import finish, owners
from tests.test_stage4_redaction_projection import drain


def test_structural_redaction_has_no_shadow_phase_storage():
    """Structural RED: retire the unused field, not the real lifecycle state."""
    tree = ast.parse(Path(redaction.__file__).read_text(encoding='utf-8'))
    stores = [node.lineno for node in ast.walk(tree)
              if isinstance(node, ast.Attribute) and node.attr == '_phase'
              and isinstance(node.ctx, ast.Store)]
    assert not stores, f'write-only _phase storage remains at lines {sorted(stores)}'


def test_structural_diagnostic_transport_reuses_canonical_fake():
    """Structural RED: require reuse rather than another equivalent copy."""
    assert diagnostic.Transport is canonical.Transport


def test_structural_diagnostic_response_reuses_lifecycle_but_keeps_reads():
    """Structural RED: retain the instrumented subclass, inherit close."""
    assert diagnostic.Response is not canonical.Response
    assert issubclass(diagnostic.Response, canonical.Response)
    assert diagnostic.Response.close is canonical.Response.close
    assert diagnostic.Response.iter_content is not canonical.Response.iter_content


@pytest.fixture(params=['builder', 'admission', 'projector', 'encoding'])
def lifecycle_owner(request, monkeypatch):
    # Controlled time makes these small sequential controls deterministic. The
    # existing real-clock, concurrent and allocation-fault suites remain gates.
    clock = [10.0]
    monkeypatch.setattr(redaction.time, 'monotonic', lambda: clock[0])
    budget = redaction.RedactionBudget(deadline=20.0)
    sibling = budget.reserve(worker=17, metadata=19)
    serials, handles = [], []
    kind = request.param
    try:
        if kind in ('builder', 'projector'):
            config = {}
            lock, model = owners(config)
            builder = redaction.Builder(config, lock, model, budget=budget)
            serials.append(builder)
            if kind == 'projector':
                assert finish(builder).status == 'done'
                plan = builder.take()
                assert plan is not None
                handles.append(plan)
        if kind in ('projector', 'encoding'):
            source = redaction.OwnedPayload.admit('public', budget=budget)
            handles.append(source)
        if kind == 'builder':
            owner = builder
        elif kind == 'admission':
            owner = redaction.OwnedPayload.admit_sliced('public', budget=budget)
        elif kind == 'projector':
            owner = redaction.Projector(plan, source, budget=budget, output_cap=5)
        else:
            owner = redaction.Encoding(source, budget=budget)
        if owner not in serials:
            serials.append(owner)
        yield kind, owner, budget, clock, handles
    finally:
        for owner in reversed(serials):
            owner.discard()
        for handle in reversed(handles):
            handle.close()
        sibling.close()
        counts = budget.counters()
        assert counts['worker_bytes'] == counts['metadata_bytes'] == 0
        assert counts['hold_worker_bytes'] == counts['hold_metadata_bytes'] == 0
        assert counts['active'] is False


def _ready(kind, owner):
    if kind == 'builder':
        finish(owner)
    else:
        drain(owner)
    assert owner.status == owner.counters()['status'] == 'done'


def test_behavior_owner_transfers_exactly_one_live_lease(lifecycle_owner):
    kind, owner, budget, _, handles = lifecycle_owner
    assert owner.status == owner.counters()['status'] == 'more'
    initial = budget.counters()
    assert owner.take() is None
    assert budget.counters() == initial
    _ready(kind, owner)
    lease = owner._lease
    charged = budget.counters()
    output = owner.take()
    assert output is not None
    handles.append(output)
    assert output._lease is lease and not lease.closed
    assert output.budget is budget and budget.deadline == 20.0
    assert owner.status == owner.counters()['status'] == 'taken'
    assert owner._lease is owner.result is None
    assert not owner._running and not any(owner._pinned)
    assert owner._dependencies == ()
    assert budget.counters()['active'] is False
    for key in ('worker_bytes', 'metadata_bytes', 'worker_peak', 'metadata_peak'):
        assert budget.counters()[key] == charged[key]
    if kind == 'builder':
        assert type(output) is redaction.OwnedPlan
        assert output.value.replacements == ()
    elif kind == 'encoding':
        assert type(output) is redaction.OwnedBytes
        assert output.value == b'"public"'
    else:
        assert type(output) is redaction.OwnedPayload
        assert output.value == 'public'
        assert output.output_cap == (5 if kind == 'projector' else 1048576)
    transferred = budget.counters()
    assert owner.take() is None
    assert owner.discard() is None
    assert owner.slice() == 'taken'
    assert budget.counters() == transferred
    worker, metadata = lease.worker, lease.metadata
    output.close()
    assert lease.closed
    assert budget.counters()['worker_bytes'] == transferred['worker_bytes'] - worker
    assert budget.counters()['metadata_bytes'] == transferred['metadata_bytes'] - metadata
    closed = budget.counters()
    output.close()
    assert budget.counters() == closed
    with pytest.raises(redaction.Reject, match='^invalid$'):
        output.value


@pytest.mark.parametrize('terminal', ['discard', 'deadline'])
def test_behavior_ready_owner_retires_without_transfer(lifecycle_owner, terminal):
    kind, owner, budget, clock, handles = lifecycle_owner
    _ready(kind, owner)
    lease = owner._lease
    worker, metadata = lease.worker, lease.metadata
    before = budget.counters()
    if terminal == 'discard':
        assert owner.discard() is None
        expected = 'stopped'
    else:
        clock[0] = budget.deadline
        assert owner.take() is None
        expected = 'deadline'
    assert budget.deadline == 20.0
    assert owner.status == owner.counters()['status'] == expected
    assert owner._lease is owner.result is None and lease.closed
    assert not owner._running and not any(owner._pinned)
    assert all(handle._pins == 0 for handle in handles)
    after = budget.counters()
    assert after['active'] is False
    assert after['worker_bytes'] == before['worker_bytes'] - worker
    assert after['metadata_bytes'] == before['metadata_bytes'] - metadata
    assert after['worker_peak'] == before['worker_peak']
    assert after['metadata_peak'] == before['metadata_peak']
    assert owner.take() is None
    assert owner.discard() is None
    assert owner.slice() == expected
    assert budget.counters() == after


@pytest.mark.parametrize('lifecycle_owner', ['projector'], indirect=True)
def test_behavior_output_cap_remains_live_after_transfer(lifecycle_owner):
    kind, owner, budget, _, handles = lifecycle_owner
    _ready(kind, owner)
    projected = owner.take()
    assert projected is not None
    handles.append(projected)
    assert projected.output_cap == 5
    # Deliberate private-field control: getattr must keep reading the live field,
    # not an inferred constant or a snapshot cached by a replacement property.
    projected._output_cap = 6
    assert projected.output_cap == 6
    encoding = redaction.Encoding(projected, budget=budget, output_cap=100)
    try:
        assert encoding.output_cap == 6
        assert drain(encoding).status == 'capacity'
        assert encoding.take() is None
        assert projected.value == 'public'
    finally:
        encoding.discard()


@pytest.mark.parametrize('response_type', [canonical.Response, diagnostic.Response])
def test_behavior_response_body_raw_headers_and_idempotent_close(response_type):
    body = {'text': '\u00e9', 'items': [1, None]}
    headers = {'Content-Type': 'application/json'}
    response = response_type(body, status=201, headers=headers)
    assert response.status_code == 201
    assert response.raw == b'{"text": "\\u00e9", "items": [1, null]}'
    assert response.headers is headers
    assert response.closed is False
    chunks = list(response.iter_content(7))
    assert b''.join(chunks) == response.raw
    if response_type is diagnostic.Response:
        assert response.reads == len(chunks)
    response.close()
    response.close()
    assert response.closed is True
    assert response.headers is headers
    assert response.raw == b'{"text": "\\u00e9", "items": [1, null]}'
    empty_headers = {}
    raw = bytearray(b'\x00\xff')
    explicit = response_type(object(), raw=raw, headers=empty_headers)
    assert explicit.raw is raw
    assert explicit.headers == {} and explicit.headers is not empty_headers
    assert response_type(object(), raw=b'').raw == b''
    assert response_type().raw == b'null'
    assert response_type().headers is not response_type().headers


def test_behavior_diagnostic_response_keeps_keyword_only_options():
    with pytest.raises(TypeError):
        diagnostic.Response(None, 201)
    assert diagnostic.Response(None, status=201).status_code == 201


def test_behavior_diagnostic_reads_are_lazy_and_count_before_slicing():
    response = diagnostic.Response(raw=b'abcde')
    stream = response.iter_content(2)
    assert response.reads == 0
    assert next(stream) == b'ab' and response.reads == 1
    assert next(stream) == b'cd' and response.reads == 2
    assert next(stream) == b'e' and response.reads == 3
    with pytest.raises(StopIteration):
        next(stream)
    assert response.reads == 3
    empty = diagnostic.Response(raw=b'')
    assert list(empty.iter_content(2)) == [] and empty.reads == 0

    failure = RuntimeError('slice control')

    class FailingRaw:
        def __len__(self):
            return 1

        def __getitem__(self, key):
            assert response.reads == 1
            raise failure

    response = diagnostic.Response(raw=FailingRaw())
    with pytest.raises(RuntimeError) as caught:
        next(response.iter_content(2))
    assert caught.value is failure and response.reads == 1
    response.close()
    assert response.closed


@pytest.mark.parametrize('transport_type', [canonical.Transport, diagnostic.Transport])
def test_behavior_transport_records_before_pop_and_preserves_identity(transport_type):
    first, last = object(), object()
    failure = RuntimeError('queued failure')
    transport = transport_type(first, failure, last)
    headers, body = {'X-Test': 'fixture'}, b'body'
    assert transport.request('POST', 'fixture:first', headers=headers, data=body) is first
    assert transport.calls == [('POST', 'fixture:first', {'headers': headers, 'data': body})]
    assert transport.calls[0][2]['headers'] is headers
    assert transport.calls[0][2]['data'] is body
    with pytest.raises(RuntimeError) as caught:
        transport.request('GET', 'fixture:failure')
    assert caught.value is failure
    assert transport.responses == [last]
    assert transport.request('GET', 'fixture:last') is last
    with pytest.raises(IndexError):
        transport.request('GET', 'fixture:empty')
    assert transport.calls[1:] == [('GET', 'fixture:failure', {}),
                                   ('GET', 'fixture:last', {}),
                                   ('GET', 'fixture:empty', {})]
    assert transport.responses == []


def test_behavior_diagnostic_subclass_override_keeps_inherited_lifecycle():
    failure = RuntimeError('interrupted fixture')

    class Interrupted(diagnostic.Response):
        def iter_content(self, chunk_size):
            yield b'prefix'
            raise failure

    headers = {'Content-Length': '12'}
    response = Interrupted(raw=b'unused', status=202, headers=headers)
    stream = response.iter_content(3)
    assert next(stream) == b'prefix'
    with pytest.raises(RuntimeError) as caught:
        next(stream)
    assert caught.value is failure
    assert response.reads == 0
    assert response.status_code == 202 and response.headers is headers
    assert response.raw == b'unused' and response.closed is False
    response.close()
    response.close()
    assert response.closed is True
