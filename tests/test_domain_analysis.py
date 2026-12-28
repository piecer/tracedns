"""Domain analysis: facade seams, full observations and error boundaries."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import threading
from types import SimpleNamespace

import pytest

import http_api_handlers as facade


def _handler(*, config=None, current=None, history=None, **services):
    class Handler(SimpleNamespace):
        principal = {'id': 73}

    facade.attach_api_handlers(
        Handler, frontend_html='', shared_config=config or {}, config_lock=threading.RLock(),
        config_path='', history_dir='', current_results=current or {}, history=history or {},
        purge_removed_domains_state=lambda *_: None, **services,
    )
    handler = Handler()
    handler.sent = []

    def send(payload, code=200):
        handler.sent.append((code, payload))
        return 'sent'

    handler._send_json = send
    return handler


def test_sync_projection_and_live_providers(monkeypatch):
    current = {'a.test': {
        'one': {'values': [' 8.8.8.8 ', '10.0.0.1', 'bad', '8.8.8.8'], 'ts': 9},
        'two': {'type': 'txt', 'values': ['1.1.1.1'], 'decoded_ips': ['8.8.8.8', '9.9.9.9', ''], 'ts': 5},
    }}
    history = {'z.test': {'meta': {'nxdomain_active': True, 'nxdomain_since': '12'}},
               'a.test': {'meta': {'dns_error_only_active': True}}}
    config = {'domains': [' z.test ', {'name': 'alias', 'type': 'ens'}]}
    handler = _handler(config=config, current=current, history=history)
    calls = []
    snapshot = facade.snapshot_current_results_only
    metadata = facade.snapshot_history_meta_only

    def read(source):
        calls.append('current')
        monkeypatch.setattr(facade, 'snapshot_history_meta_only', lambda h: calls.append('meta') or metadata(h))
        return snapshot(source)

    def lookup(ip):
        calls.append(ip)
        if ip == '9.9.9.9':
            raise OSError('provider down')
        return {'asn': 42, 'as_owner': 'owner', 'country': 'KR', 'malicious': '2', 'extra': 'ignored'}

    def begin():
        calls.append('begin')
        monkeypatch.setattr(facade, 'get_ip_report', lookup)
        monkeypatch.setattr(facade, 'end_cache_batch', lambda *, flush: calls.append(('end', flush)))

    monkeypatch.setattr(facade, 'snapshot_current_results_only', read)
    storage = facade.domain_storage_name
    monkeypatch.setattr(facade, 'domain_storage_name', lambda item: 'a.test' if item['name'] == 'alias' else storage(item))
    monkeypatch.setattr(facade, 'get_ip_report', lambda ip: pytest.fail('stale provider'))
    monkeypatch.setattr(facade, 'begin_cache_batch', begin)
    monkeypatch.setattr(facade, 'end_cache_batch', lambda **kw: pytest.fail('stale flush'))
    handler.path = '/domain-analysis?include_vt=invalid'
    assert handler.do_GET() is None
    assert calls == ['current', 'meta', 'begin', '8.8.8.8', '9.9.9.9', ('end', True)]
    brief = {'asn': 42, 'as_owner': 'owner', 'country': 'KR', 'malicious': 2, 'suspicious': 0}
    assert handler.sent == [(200, {'include_vt': True, 'domains': [
        {'domain': 'a.test', 'record_types': ['A', 'ENS', 'TXT'], 'last_ts': 9, 'resolving': True,
         'nxdomain_active': False, 'nxdomain_since': 0, 'dns_error_only_active': True,
         'resolved_ips': ['10.0.0.1', '8.8.8.8'], 'decoded_ips': ['8.8.8.8', '9.9.9.9'],
         'ip_rows': [{'role': 'resolved', 'ip': '10.0.0.1', 'vt': None},
                     {'role': 'resolved', 'ip': '8.8.8.8', 'vt': brief},
                     {'role': 'decoded', 'ip': '8.8.8.8', 'vt': brief},
                     {'role': 'decoded', 'ip': '9.9.9.9', 'vt': None}],
         'as_summary': [{'asn': 42, 'as_owner': 'owner', 'country': 'KR', 'count': 2}]},
        {'domain': 'z.test', 'record_types': ['A'], 'last_ts': 0, 'resolving': False,
         'nxdomain_active': True, 'nxdomain_since': 12, 'dns_error_only_active': False,
         'resolved_ips': [], 'decoded_ips': [], 'ip_rows': [], 'as_summary': []},
    ]})]


def test_invalid_mode_and_prepared_reads_bypass_snapshots(monkeypatch):
    from http_api import prepared_reads
    model, service = object(), object()
    handler = _handler(read_model=model, background_enrichment=service)
    monkeypatch.setattr(facade, 'snapshot_current_results_only', lambda _: pytest.fail('unexpected snapshot'))
    assert handler._handle_domain_analysis({'vt_mode': ['bad']}) == 'sent'
    assert handler.sent == [(400, {'error': 'invalid vt_mode'})]
    qs = {'read_mode': ['background'], 'vt_mode': ['bad']}
    monkeypatch.setattr(prepared_reads, 'serve_prepared', lambda *args: args)
    assert handler._handle_domain_analysis(qs) == (handler, model, service, 'domains', qs)


@pytest.mark.parametrize('budget,expected', [('-2', 0), ('9999', 5000), ('bad', 200)])
def test_background_budget_and_policy_are_live(monkeypatch, budget, expected):
    calls = []

    def request(ips, *, budget, owner):
        calls.append((ips, budget, owner))
        return {'8.8.8.8': {'asn': 1}}, {'status': 'ready'}

    current = {'x': {'one': {'values': ['8.8.8.8', '1.1.1.1'], 'decoded_ips': ['8.8.8.8']}}}
    handler = _handler(current=current, background_enrichment=SimpleNamespace(request=request))
    monkeypatch.setattr(facade, '_is_global_external_lookup_ip', lambda ip: ip == '8.8.8.8')
    monkeypatch.setattr(facade, 'get_ip_report', lambda _: pytest.fail('sync lookup'))
    monkeypatch.setattr(facade, 'begin_cache_batch', lambda: pytest.fail('sync batch'))
    handler._handle_domain_analysis({'vt_mode': ['background'], 'vt_budget': [budget]})
    assert calls == [(['8.8.8.8'], expected, '73')]
    status, payload = handler.sent[0]
    assert status == 200 and payload['enrichment'] == {'status': 'ready'}
    assert [row['vt'] for row in payload['domains'][0]['ip_rows']] == [None, {'asn': 1}, {'asn': 1}]


def test_missing_provider_suppresses_cached_reports_not_background_request(monkeypatch):
    calls = []

    def request(ips, *, budget, owner):
        calls.append(ips)
        return {'8.8.8.8': {'asn': 1}}, {'status': 'ready'}

    handler = _handler(current={'x': {'r': {'values': ['8.8.8.8']}}},
                       background_enrichment=SimpleNamespace(request=request))
    monkeypatch.setattr(facade, 'get_ip_report', None)
    monkeypatch.setattr(facade, 'begin_cache_batch', lambda: pytest.fail('no provider'))
    handler._handle_domain_analysis({'vt_mode': ['background']})
    assert calls == [['8.8.8.8']]
    assert handler.sent[0][1]['domains'][0]['ip_rows'] == [{'role': 'resolved', 'ip': '8.8.8.8', 'vt': None}]


@pytest.mark.parametrize('failure', ['snapshot', 'begin', 'summary', 'flush'])
def test_batch_cleanup_and_error_mapping(monkeypatch, failure):
    handler = _handler(current={'x': {'r': {'values': ['8.8.8.8']}}})
    calls = []

    def step(name):
        calls.append(name)
        if name == failure:
            raise ValueError(name)

    class Counter:
        def __int__(self):
            step('summary')
            return 0

    snapshot = facade.snapshot_current_results_only
    monkeypatch.setattr(facade, 'snapshot_current_results_only', lambda src: step('snapshot') or snapshot(src))
    monkeypatch.setattr(facade, 'get_ip_report', lambda ip: {'malicious': Counter()})
    monkeypatch.setattr(facade, 'begin_cache_batch', lambda: step('begin'))
    monkeypatch.setattr(facade, 'end_cache_batch', lambda *, flush: step('flush') if flush else pytest.fail('no flush'))
    assert handler._handle_domain_analysis({}) is None
    assert handler.sent == [(500, {'error': failure})]
    assert calls == {'snapshot': ['snapshot'], 'begin': ['snapshot', 'begin']}.get(
        failure, ['snapshot', 'begin', 'summary', 'flush'])


def test_feature_executes_without_facade_or_provider_imports():
    assert importlib.util.find_spec('http_api.domain_analysis') is not None, 'standalone route required'
    code = '''
import sys
from types import SimpleNamespace

forbidden = {'http_api_handlers', 'http_server', 'vt_lookup', 'monitor', 'config_manager', 'local_ai'}
attempts = []

class NoAdapters:
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split('.')[0] in forbidden:
            attempts.append(fullname)
            raise ImportError(fullname)

sys.meta_path.insert(0, NoAdapters())
from http_api.domain_analysis import DomainAnalysisDependencies, handle_domain_analysis

def unexpected(*args, **kwargs):
    raise AssertionError('unexpected lookup')

deps = DomainAnalysisDependencies(
    snapshot_current=lambda: (1, {'x': {'one': {'values': ['10.0.0.1']}}}),
    snapshot_history_meta=lambda: (2, {}), normalize_domains=lambda items: items, domain_storage_name=unexpected,
    report_provider=unexpected, begin_cache_batch=unexpected, end_cache_batch=unexpected,
    is_global_external_lookup_ip=unexpected, canonical_ip=unexpected,
)
sent = []
handler = SimpleNamespace(_send_json=lambda obj, code=200: sent.append((code, obj)))
handle_domain_analysis(handler, {'include_vt': ['0']}, {}, deps)
assert sent[0][0] == 200 and sent[0][1]['domains'][0]['resolved_ips'] == ['10.0.0.1']
assert not attempts, attempts
assert not forbidden & sys.modules.keys()
'''
    result = subprocess.run([sys.executable, '-B', '-c', code], cwd=Path(__file__).resolve().parents[1],
                            capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr


def test_attached_handler_delegates_to_feature(monkeypatch):
    handler = _handler()
    assert importlib.util.find_spec('http_api.domain_analysis') is not None, 'standalone route required'
    from http_api import domain_analysis
    monkeypatch.setattr(domain_analysis, 'handle_domain_analysis', lambda *args, **kwargs: args[:2])
    qs = {'include_vt': ['0']}
    assert handler._handle_domain_analysis(qs) == (handler, qs)
