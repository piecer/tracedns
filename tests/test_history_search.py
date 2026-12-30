"""Query requests share a read version, not a giant cross-request history snapshot."""
import io
import json
from urllib.parse import urlencode

import pytest

from monitor.runtime_state import bump_state_version, state_lock
from tests.test_background_read_http import request


def get(handler, path, **params):
    handler.wfile = io.BytesIO()
    handler.path = path + '?' + urlencode(params)
    handler.do_GET()
    wire = handler.wfile.getvalue()
    assert len(wire) == int(handler.response_headers['Content-Length'])
    return handler.status, json.loads(wire)


def init(handler):
    status, payload = get(handler, '/results', aggregate=1, history_scope=1)
    assert status == 200 and 'results' not in payload
    assert 'history_scope' in payload
    return payload['history_scope']


def test_search_preserves_list_order_membership_event_order_and_partial_errors():
    names = ['z.test', '23', '1', 'broken.test', 'a.test']
    events = [{'ts': 1, 'old': {'values': ['xyz']}}, {'ts': 2, 'new': {'values': ['xy']}},
              {'ts': 3, 'values': ['axy']}, {'ts': 4, 'values': ['XY'], 'decoded_ips': ['xy']}]
    history = {name: {'events': events} for name in [*names, 'not-listed.test']}
    history['broken.test'] = {'events': [None]}
    h = request(None, dict.fromkeys(names, {}), history)
    assert 'history_scope' not in get(h, '/results', aggregate=1)[1]
    scope = init(h)
    assert init(h) == scope
    code, body = get(h, '/history-search', scope=scope, q='xy')
    assert code == 200 and body['failed_targets'] == 1
    assert body['next_cursor'] is None and body['total_targets'] == body['completed_targets'] == 5
    assert body['matches'] == [dict(event, domain=d) for d in ['1', '23', 'z.test', 'a.test'] for event in events[:3]]
    with state_lock():
        bump_state_version()
    assert get(h, '/history-search', scope=scope, q='xy')[0] == 409
    assert init(h) != scope


def test_listed_target_owns_matches_even_when_a_legacy_event_names_another_domain():
    event = {'domain': 'not-listed.test', 'values': ['xy'], 'ts': 42}
    h = request(None, {'listed.test': {}}, {'listed.test': {'events': [event]}})
    code, body = get(h, '/history-search', scope=init(h), q='xy')
    assert code == 200 and body['matches'] == [dict(event, domain='listed.test')]
    assert event['domain'] == 'not-listed.test'


def test_search_cursor_bounds_zero_hits_and_continues_inside_a_single_target():
    names = [f'd{i}.test' for i in range(180)]
    events = [{'values': ['find'], 'ts': i} for i in range(110)]
    h = request(None, dict.fromkeys(names, {}), {names[0]: {'events': events}})
    scope = init(h)
    cursor, hits, calls = '0.0', [], 0
    while cursor is not None:
        code, body = get(h, '/history-search', scope=scope, cursor=cursor, q='find')
        assert code == 200 and body['scope'] == scope and body['next_cursor'] != cursor
        assert len(body['matches']) <= 50 and body['scanned_events'] <= 2048
        assert body['scanned_targets'] <= 128 and len(h.wfile.getvalue()) <= 1024 * 1024
        cursor = body['next_cursor']
        hits.extend(body['matches'])
        calls += 1
        assert calls <= 5
    assert calls > 2 and body['completed_targets'] == len(names)
    assert hits == [dict(event, domain=names[0]) for event in events]
    assert get(h, '/history-search', scope=scope, cursor='0.999', q='find')[0] == 400
    assert get(h, '/history-search', scope=scope, q='')[0] == 400
    assert get(h, '/history-search', scope=scope, q='x' * 1025)[0] == 400


def test_search_redacts_before_filtering_and_does_not_publish_retired_generation():
    h = request(None, {'a.test': {}}, {'a.test': {'events': [{'values': ['hidden-fixture']}]}})
    scope = init(h)
    h.sanitize_response = lambda obj, code: json.loads(json.dumps(obj).replace('hidden-fixture', 'public'))
    assert get(h, '/history-search', scope=scope, q='hidden-fixture')[1]['matches'] == []
    assert get(h, '/history-search', scope=scope, q='public')[1]['matches'][0]['values'] == ['public']

    def change(value, code):
        with state_lock():
            bump_state_version()
        return value
    h.sanitize_response = change
    assert get(h, '/history-search', scope=scope, q='hidden')[0] == 409


def test_search_matches_public_history_and_rejects_configuration_only_changes():
    from security.redaction import sanitize
    event = {'new': {'values': ['visible-fixture-only-marker']}, 'server': 'fixture-only-marker'}
    h = request(None, {'a.test': {}}, {'a.test': {'events': [event]}})
    h.shared_config.update(_config_revision=10, alerts={'api_key': 'fixture-only-marker'})
    h.sanitize_response = lambda obj, code: sanitize(obj, h.shared_config)
    scope = init(h)
    _, history = get(h, '/history', domain='a.test')
    public = history['history']['events'][0]
    assert public != event
    assert get(h, '/history-search', scope=scope, q='fixture-only-marker')[1]['matches'] == []
    assert get(h, '/history-search', scope=scope, q='visible')[1]['matches'] == [dict(public, domain='a.test')]
    h.shared_config['_config_revision'] += 1
    assert get(h, '/history-search', scope=scope, q='visible')[0] == 409
    assert init(h) != scope


def test_sparse_search_resumes_at_the_first_unscanned_event():
    names = ['a', 'b', 'c']
    history = {name: {'events': [{'values': ['miss']}] * 1000} for name in names}
    history['c']['events'][48] = {'values': ['found']}
    h = request(None, dict.fromkeys(names, {}), history)
    scope = init(h)
    _, first = get(h, '/history-search', scope=scope, q='found')
    assert first['matches'] == [] and first['scanned_events'] == 2048 and first['next_cursor'] == '2.48'
    _, second = get(h, '/history-search', scope=scope, q='found', cursor=first['next_cursor'])
    assert second['matches'] == [{'domain': 'c', 'values': ['found']}]
    assert second['scanned_events'] == 952 and second['next_cursor'] is None


def test_search_byte_budget_and_large_event_failure_are_not_silent():
    events = [{'ts': i, 'values': ['한' * 100_000]} for i in range(8)]
    h = request(None, {'a': {}, 'b': {}, 'c': {}}, {'a': {'events': events},
                'b': {'events': [{'values': ['한' * 400_000]}]}, 'c': {'events': [{'ts': 8, 'values': ['한']}]}})
    scope, cursor, hits, failures = init(h), '0.0', [], 0
    for _ in range(12):
        status, body = get(h, '/history-search', scope=scope, q='한', cursor=cursor)
        assert status == 200 and len(h.wfile.getvalue()) <= 1024 * 1024
        hits.extend(item['ts'] for item in body['matches'])
        failures += body['failed_targets']
        cursor = body['next_cursor']
        if cursor is None:
            break
    assert cursor is None and hits == list(range(9)) and failures == 1


def test_redaction_is_batched_even_for_an_empty_match_set():
    events = [{'ts': i, 'values': ['unrelated']} for i in range(1000)]
    h = request(None, {'a': {}}, {'a': {'events': events}})
    scope = init(h)
    calls = []

    def redact(value, code):
        calls.append(code)
        return value
    h.sanitize_response = redact
    code, body = get(h, '/history-search', scope=scope, q='missing')
    assert code == 200 and not body['matches'] and body['scanned_events'] == 1000
    assert calls == [200]


def test_huge_value_refused_before_event_serialization(monkeypatch):
    from http_api import history_search
    oversized = 'x' * history_search.MAX_RESPONSE
    h = request(None, {'bad': {}, 'ok': {}},
                {'bad': {'events': [{'values': [oversized]}]}, 'ok': {'events': [{'values': ['ok']}]}})
    scope = init(h)
    encode = history_search._wire

    def checked(value):
        assert value.get('domain') != 'bad', 'oversize event fully serialized before admission'
        return encode(value)
    monkeypatch.setattr(history_search, '_wire', checked)
    status, body = get(h, '/history-search', scope=scope, q='ok')
    assert status == 200 and body['failed_targets'] == 1 and body['matches'][0]['domain'] == 'ok'


@pytest.mark.parametrize('role', ['viewer', 'operator', 'admin', 'unknown'])
def test_search_permission_is_the_intersection(role):
    from security.policy import allowed
    assert allowed(role, 'GET', '/history-search') == all(allowed(role, 'GET', path) for path in ('/results', '/history'))
