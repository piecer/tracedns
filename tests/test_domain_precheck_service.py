"""Characterize precheck ordering, admission and call-time provider seams."""
import io
import importlib.util
import json
import subprocess
import sys
import threading

import pytest

import http_api_handlers as legacy


class Request:
    def __init__(self, data, *, raw=None, limit=65536):
        body = json.dumps(data).encode() if raw is None else raw
        self.headers = {'Content-Length': str(len(body))}
        self.rfile = io.BytesIO(body)
        self.wfile = io.BytesIO()
        self.max_body_bytes = limit
        self.response = None
        self.status = None

    def _send_json(self, obj, code=200):
        self.response, self.status = obj, code
        return obj

    def send_response(self, status):
        self.status = status

    def send_header(self, *_args):
        pass

    def end_headers(self):
        pass


def explicit_dependencies():
    from http_api.domain_precheck import PrecheckDependencies
    return PrecheckDependencies(
        query_dns=legacy.query_dns, fetch_ens_text_record=legacy.fetch_ens_text_record,
        fetch_sns_txt_record=legacy.fetch_sns_txt_record,
        decode_txt_hidden_ips=legacy.decode_txt_hidden_ips, decode_a_hidden_ips=legacy.decode_a_hidden_ips,
        decode_ens_hidden_ips=legacy.decode_ens_hidden_ips, decode_ens_endpoints=legacy.decode_ens_endpoints,
        analyze_domain_decoding=legacy.analyze_domain_decoding, parse_ens_options=legacy.parse_ens_options,
        ens_options_signature=legacy.ens_options_signature, format_ens_error=legacy.format_ens_error,
        ens_query_error=legacy.EnsQueryError, txt_methods=legacy.TXT_DECODE_METHODS,
        a_methods=legacy.A_DECODE_METHODS, ens_methods=legacy.ENS_DECODE_METHODS,
        default_sns_hosts=legacy.DEFAULT_SOLAR_PROXY_HOSTS, get_ip_report=legacy.get_ip_report,
        begin_cache_batch=legacy.begin_cache_batch, end_cache_batch=legacy.end_cache_batch,
        is_global_external_lookup_ip=legacy._is_global_external_lookup_ip,
        get_request_body=legacy.get_request_body,
    )


@pytest.fixture(params=['legacy', 'direct'])
def run_precheck(request):
    # Attach before monkeypatching: legacy providers must be resolved per call.
    def factory(config=None):
        if request.param == 'direct':
            # No handler attachment, LocalAIService or ConfigService construction.
            assert importlib.util.find_spec('http_api.domain_precheck') is not None, 'feature entrypoint required'
            from http_api.domain_precheck import handle_domain_precheck
            shared = {} if config is None else config
            lock = threading.RLock()

            def run_direct(data=None, **kwargs):
                handler = Request(data, **kwargs)
                handle_domain_precheck(handler, shared, lock, explicit_dependencies())
                return handler

            return run_direct

        class Attached(Request):
            pass

        shared = {} if config is None else config
        legacy.attach_api_handlers(
            Attached, frontend_html='', shared_config=shared,
            config_lock=threading.RLock(), config_path='', history_dir='',
            current_results={}, history={}, purge_removed_domains_state=lambda *_: None,
        )

        def run(data=None, **kwargs):
            handler = Attached(data, **kwargs)
            handler._send_json = Request._send_json.__get__(handler)
            handler._handle_domain_precheck()
            return handler

        return run

    return factory


def fail_provider(*_args, **_kwargs):
    raise AssertionError('provider must not run before admission')


@pytest.mark.parametrize('raw,error', [
    (b'{', 'invalid json'), (b'\xff', 'invalid json'),
    (b'[]', 'JSON object required'), (b'null', 'JSON object required'),
    (b'{}', 'domain required'),
    (b'{"type":"bad"}', 'domain required'),
    (b'{"domain":"x","type":"AAAA"}', 'type must be one of AUTO/A/TXT/ENS/SNS'),
    (b'{"domain":"x","txt_decode":"bad"}', 'unknown txt_decode: bad'),
    (b'{"domain":"x","type":"A","a_decode":"bad"}', 'unknown a_decode: bad'),
])
def test_admission_errors_precede_provider_work(run_precheck, monkeypatch, raw, error):
    run = run_precheck()
    monkeypatch.setattr(legacy, 'query_dns', fail_provider)
    monkeypatch.setattr(legacy, 'get_ip_report', fail_provider)
    result = run(raw=raw)
    assert (result.status, result.response) == (400, {'error': error})


def test_oversized_body_is_not_read(run_precheck, monkeypatch):
    run = run_precheck()
    monkeypatch.setattr(legacy, 'query_dns', fail_provider)
    result = run(raw=b'{"domain":"x"}', limit=2)
    assert result.status == 413
    assert result.rfile.tell() == 0
    assert result.wfile.getvalue() == b'413 Request Entity Too Large (limit 2 bytes)\n'
    assert result.close_connection is True


def test_auto_order_tie_break_defaults_and_config_immutability(run_precheck, monkeypatch):
    config = {'servers': [' config ', 'second']}
    run = run_precheck(config)
    before = {**config, 'servers': list(config['servers'])}
    calls = []

    def dns(server, domain, **options):
        calls.append((server, domain, options))
        return {'status': 'OK', 'values': [' 192.0.2.2 ', '192.0.2.1', '192.0.2.1']}

    monkeypatch.setattr(legacy, 'query_dns', dns)
    monkeypatch.setattr(legacy, 'decode_txt_hidden_ips', lambda *_a, **_k: ['192.0.2.2', '192.0.2.1'])
    response = run({'domain': ' Example.test.. ', 'include_vt': 'off'}).response
    assert list(response) == [
        'status', 'domain', 'requested_type', 'selected_type', 'detected_types', 'servers',
        'include_vt', 'decoder_candidates', 'vt_enabled', 'vt_unavailable_reason', 'ens_decode',
        'ens_node', 'ens_resolver', 'ens_xor_byte', 'ens_options', 'resolved_ips', 'managed_ips',
        'decoded_endpoints', 'by_server', 'ip_rows', 'domain_object', 'notes', 'can_add',
    ]
    assert [(s, k['rtype']) for s, _, k in calls] == [
        ('config', 'TXT'), ('config', 'A'), ('second', 'TXT'), ('second', 'A')]
    assert all(name == 'Example.test' and k['with_meta'] is True for _, name, k in calls)
    assert response['selected_type'] == 'A'
    assert response['detected_types'] == ['A', 'TXT']
    assert response['domain_object'] == {'name': 'Example.test', 'type': 'A'}
    assert response['resolved_ips'] == response['managed_ips'] == ['192.0.2.1', '192.0.2.2']
    assert response['ip_rows'] == [
        {'ip': ip, 'role': 'managed+resolved', 'vt': None} for ip in response['managed_ips']]
    assert response['notes'] == ['Auto-selected type: A']
    assert response['ens_decode'] == 'ipv6_5to8_xor'
    assert response['ens_options'] == {}
    assert response['can_add'] is True
    assert response['vt_enabled'] is response['include_vt'] is False
    assert config == before


@pytest.mark.parametrize('kind,decoder', [('TXT', 'decode_txt_hidden_ips'), ('A', 'decode_a_hidden_ips')])
def test_decoder_exception_preserves_observation_and_a_roles(run_precheck, monkeypatch, kind, decoder):
    run = run_precheck()
    calls = []
    monkeypatch.setattr(legacy, 'query_dns', lambda server, *_a, **_k: calls.append(server) or ['192.0.2.1'])
    monkeypatch.setattr(legacy, decoder, fail_provider)
    response = run({'domain': 'x', 'type': kind, 'a_decode': 'xor32_ipv4',
                    'a_xor_key': '0x01010101', 'servers': [], 'include_vt': False}).response
    assert calls == ['8.8.8.8', '1.1.1.1']
    assert response['managed_ips'] == []
    assert response['resolved_ips'] == (['192.0.2.1'] if kind == 'A' else [])
    assert response['by_server'][0]['status'] == 'ok'
    assert response['can_add'] is True


def test_dns_provider_exception_is_not_swallowed(run_precheck, monkeypatch):
    run = run_precheck()
    monkeypatch.setattr(legacy, 'query_dns', fail_provider)
    with pytest.raises(AssertionError, match='provider must not run'):
        run({'domain': 'x', 'type': 'A'})


def test_missing_ens_provider_keeps_raw_name_and_error(run_precheck, monkeypatch):
    run = run_precheck()
    monkeypatch.setattr(legacy, 'fetch_ens_text_record', fail_provider)
    response = run({'domain': ' Name.eth.. ', 'type': 'ENS', 'include_vt': False}).response
    assert response['domain'] == 'Name.eth..'
    assert response['servers'] == ['(missing ens_rpc_url)']
    assert response['by_server'][0]['error'] == 'ens_rpc_url_not_configured: ENS RPC URL is not configured'
    assert response['can_add'] is False
    assert response['notes'][0] == 'ENS RPC URL is not configured. Set it in Settings or pass ens_rpc_url.'


@pytest.mark.parametrize('kind', ['ENS', 'SNS'])
def test_provider_timeout_keeps_legacy_error_format(run_precheck, monkeypatch, kind):
    run = run_precheck({'DEFAULT_SOLAR_PROXY_HOSTS': ['proxy']})

    def timeout(*_args, **_kwargs):
        raise TimeoutError('fixture timeout')

    monkeypatch.setattr(legacy, 'fetch_ens_text_record', timeout)
    monkeypatch.setattr(legacy, 'fetch_sns_txt_record', timeout)
    response = run({'domain': 'x', 'type': kind, 'ens_rpc_url': 'fixture', 'include_vt': False}).response
    row = response['by_server'][0]
    assert row['status'] == 'error'
    assert 'fixture timeout' in row['error']
    assert response['can_add'] is False


@pytest.mark.parametrize('kind', ['ENS', 'SNS'])
def test_options_admission_precedes_lookup(run_precheck, monkeypatch, kind):
    run = run_precheck()
    monkeypatch.setattr(legacy, 'fetch_ens_text_record', fail_provider)
    monkeypatch.setattr(legacy, 'fetch_sns_txt_record', fail_provider)
    response = run({'domain': 'x', 'type': kind, f'{kind.lower()}_options': {'unknown': True}})
    assert response.status == 400
    assert 'error' in response.response


def test_sns_configured_hosts_options_and_provider_patch(run_precheck, monkeypatch):
    run = run_precheck({'DEFAULT_SOLAR_PROXY_HOSTS': [' first ', 'second']})
    calls = []

    def sns(server, domain, **kwargs):
        calls.append((server, domain, kwargs))
        return '192.0.2.5:443'

    monkeypatch.setattr(legacy, 'fetch_sns_txt_record', sns)
    decoded = []
    monkeypatch.setattr(legacy, 'decode_ens_hidden_ips',
                        lambda value, **kw: decoded.append((value, kw)) or ['192.0.2.5'])
    response = run({'domain': 'x.sol..', 'type': 'SNS', 'sns_decode': 'ROL3210_decode',
                    'sns_options': {'key_u32': '0'}, 'include_vt': False}).response
    assert calls == [(s, 'x.sol', {'timeout': 15, 'verify_tls': True}) for s in ['first', 'second']]
    assert response['managed_ips'] == ['192.0.2.5']
    assert response['decoded_endpoints'] == []
    assert response['domain_object'] == {'name': 'x.sol', 'type': 'SNS', 'sns_decode': 'ROL3210_decode',
                                          'sns_options': {'key_u32': '0'}}
    assert decoded == [('192.0.2.5:443', {'method': 'ROL3210_decode', 'ens_options': {'key_u32': '0'},
                                       'domain': 'x.sol', 'text_key': 'TXT'})] * 2


@pytest.mark.parametrize('kind,module_name,entry', [
    ('RPC', 'http_api.rpc_handlers', 'precheck_rpc'),
    ('DHT', 'http_api.dht_handlers', 'precheck_dht'),
])
def test_specialized_dispatch_precedes_domain_and_decoder_admission(
        run_precheck, monkeypatch, kind, module_name, entry):
    import importlib
    config = {'sentinel': object()}
    run = run_precheck(config)
    seen = []

    def dispatch(handler, data, shared):
        seen.append((data, shared))
        return handler._send_json({'delegated': kind}, 202)

    monkeypatch.setattr(importlib.import_module(module_name), entry, dispatch)
    monkeypatch.setattr(legacy, 'query_dns', fail_provider)
    payload = {'type': f' {kind.lower()} ', 'txt_decode': 'invalid'}
    response = run(payload)
    assert (response.status, response.response) == (202, {'delegated': kind})
    assert seen == [(payload, config)]
    assert seen[0][1] is config


@pytest.mark.parametrize('workers', [1, 4])
def test_candidate_budget_dedup_and_main_enrichment_are_distinct(run_precheck, monkeypatch, workers):
    run = run_precheck()
    calls, batches = [], []
    monkeypatch.setattr(legacy, 'query_dns', lambda *_a, **_k: ['sample'])
    monkeypatch.setattr(legacy, 'decode_txt_hidden_ips', lambda *_a, **_k: ['8.8.8.8', '192.0.2.1'])
    monkeypatch.setattr(legacy, 'analyze_domain_decoding', lambda *_a: {'analysis': {
        'beta': {'score': 1, 'ips': ['8.8.8.8', '1.1.1.1']},
        'alpha': {'score': 2, 'ips': ['192.0.2.1', '8.8.8.8', '8.8.8.8', '9.9.9.9']},
    }})
    monkeypatch.setattr(legacy, 'begin_cache_batch', lambda: batches.append('begin'))
    monkeypatch.setattr(legacy, 'end_cache_batch', lambda **kw: batches.append(kw))

    def report(ip):
        calls.append(ip)
        return {'asn': 1, 'country': 'US', 'as_owner': 'fixture', 'malicious': 2, 'suspicious': 1}

    monkeypatch.setattr(legacy, 'get_ip_report', report)
    response = run({'domain': 'x', 'type': 'TXT', 'servers': ['fixture'], 'analyze_decoders': True,
                    'vt_lookup_budget': 2, 'vt_workers': workers, 'decoder_top_n': 2}).response
    assert calls[0] == '8.8.8.8'
    assert sorted(calls[1:]) == ['8.8.8.8', '9.9.9.9']
    assert batches == ['begin', {'flush': True}]
    assert response['ip_rows'][0] == {'ip': '192.0.2.1', 'role': 'managed', 'vt': None}
    candidates = response['decoder_candidates']
    assert [c['name'] for c in candidates] == ['alpha', 'beta']
    assert [c['ip_count'] for c in candidates] == [4, 2]
    assert candidates[0]['sample_ips'] == ['192.0.2.1', '8.8.8.8', '8.8.8.8', '9.9.9.9']
    assert candidates[0]['vt_summary']['vt_attempted_total'] == 2
    assert candidates[0]['vt_summary']['malicious_total'] == 6


def test_unavailable_vt_and_analysis_exception_are_best_effort(run_precheck, monkeypatch):
    run = run_precheck()
    monkeypatch.setattr(legacy, 'query_dns', lambda *_a, **_k: ['sample'])
    monkeypatch.setattr(legacy, 'get_ip_report', None)
    monkeypatch.setattr(legacy, 'analyze_domain_decoding', fail_provider)
    response = run({'domain': 'x', 'type': 'TXT', 'analyze_decoders': True}).response
    assert response['vt_enabled'] is False
    assert response['vt_unavailable_reason'] == 'vt_lookup_not_available'
    assert response['notes'][-1] == 'VT lookup module is unavailable in this runtime.'
    assert response['decoder_candidates'] == []


def test_feature_import_does_not_construct_http_services_or_load_providers():
    assert importlib.util.find_spec('http_api.domain_precheck') is not None, 'feature entrypoint required'
    code = '''
import sys
from contextlib import nullcontext
from types import SimpleNamespace
from http_api.domain_precheck import PrecheckDependencies, handle_domain_precheck
def forbidden(*args, **kwargs):
    raise AssertionError('unused provider called')
deps = PrecheckDependencies(
    query_dns=lambda *a, **k: ['192.0.2.1'], fetch_ens_text_record=forbidden,
    fetch_sns_txt_record=forbidden, decode_txt_hidden_ips=forbidden, decode_a_hidden_ips=forbidden,
    decode_ens_hidden_ips=forbidden, decode_ens_endpoints=forbidden, analyze_domain_decoding=forbidden,
    parse_ens_options=lambda *a, **k: {}, ens_options_signature=forbidden, format_ens_error=forbidden,
    ens_query_error=RuntimeError, txt_methods={}, a_methods={}, ens_methods={}, default_sns_hosts=[],
    get_ip_report=None, begin_cache_batch=forbidden, end_cache_batch=forbidden,
    is_global_external_lookup_ip=forbidden,
    get_request_body=lambda *a, **k: (b'{"domain":"x","type":"A","include_vt":false}', False),
)
sent = []
handler = SimpleNamespace(max_body_bytes=1024, _send_json=lambda obj, code=200: sent.append((code, obj)))
handle_domain_precheck(handler, {}, nullcontext(), deps)
assert sent[0][0] == 200
assert sent[0][1]['managed_ips'] == ['192.0.2.1']
assert not {'http_api_handlers', 'http_server', 'vt_lookup', 'local_ai', 'monitor', 'dns_query',
            'ens_query', 'sns_query'} & sys.modules.keys()
'''
    result = subprocess.run([sys.executable, '-B', '-c', code], capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr
