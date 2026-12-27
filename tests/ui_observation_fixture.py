"""Offline producer fixtures shared by projection and real-browser regressions."""
import json
import sys
from pathlib import Path
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from models import DomainSpec, QueryResult, Snapshot
from monitor.collect import Collected
from monitor.engine import _collect_domain_cycle
from monitor.repository import MonitorStateRepository
from monitor.lifecycle import update_nxdomain_lifecycle
from http_api.basic_handlers import _build_results_payload
from http_api.read_source import build_read_views
from test_background_read_http import request

NAME = 'retained.test'


def warning_states():
    current = {NAME: {'dns:1': Snapshot('A', ['192.0.2.8'], ts=100).to_dict()}}
    history = {}
    for phase, success, errors, ts in [('success', 1, 0, 100), ('error', 0, 1, 200), ('recovered', 1, 0, 300)]:
        update_nxdomain_lifecycle(history, NAME, 1, success, 0, errors, ts)
        if phase == 'recovered':
            current[NAME]['dns:1']['ts'] = ts
        yield phase, current, history


def response(current, history, *, prepared=True, include_raw=False):
    if not prepared:
        return _build_results_payload(current, {k: v['meta'] for k, v in history.items()}, include_raw)
    model = Mock()
    model.read.return_value = (build_read_views((current, history, list(current))),
                              {'ready': True, 'stale': False, 'version': 1})
    handler = request(model)
    handler._handle_results({'read_mode': ['background'], 'aggregate': ['1'],
                             'include_raw': ['1' if include_raw else '0'], 'limit': ['200']})
    assert handler.status == 200
    return json.loads(handler.wfile.getvalue())


def mixed_states():
    """Real retention path: one provider fails after the DNS type changes."""
    current, history = {}, {}
    repository = MonitorStateRepository(current, history, None)

    def cycle(kind, outcomes):
        spec = DomainSpec(NAME, type=kind)
        repository.configure({'domains': [spec.config_fields()], 'servers': ['one', 'two']})
        collected = []
        for server, values in outcomes:
            snapshot = None if values is None else Snapshot(kind, values, ts=100 if kind == 'AAAA' else 200,
                                                          decoded_ips=['192.0.2.17'] if kind == 'TXT' else [])
            collected.append((server, Collected(QueryResult(server, NAME, kind, 'ok' if snapshot else 'error',
                                                           values or []), snapshot), None))
        _collect_domain_cycle(domain=spec, servers=['one', 'two'], current_results=current, history=history,
                              history_dir='', query_fail_counts={}, state_repository=repository,
                              target_lease=repository.capture()[NAME], collected_results=collected,
                              persist_candidate=False, retain_last_good=True)

    cycle('AAAA', [('one', ['2001:db8::8']), ('two', ['2001:db8::9'])])
    yield 'plain', current, history
    cycle('TXT', [('one', None), ('two', ['2001:db8::bad', '192.0.2.99'])])
    yield 'mixed', current, history
    current[NAME]['three'] = Snapshot('A', ['192.0.2.8'], ts=200).to_dict()
    yield 'all', current, history


if __name__ == '__main__':
    if sys.argv[1:] == ['mixed']:
        print(json.dumps({phase: {str(raw): response(current, history, include_raw=raw) for raw in [False, True]}
                          for phase, current, history in mixed_states()}))
    else:
        print(json.dumps({phase: response(current, history)
                          for phase, current, history in warning_states()}))
