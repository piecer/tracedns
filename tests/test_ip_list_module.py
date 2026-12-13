"""IP-list admission, provider ordering and summaries, with and without HTTP."""

import json
import subprocess
import sys
import threading
from copy import deepcopy

import pytest

from tracedns import ip_list


@pytest.fixture
def attached(monkeypatch):
    import http_api_handlers as legacy

    class Handler:
        path = '/ip-list-analysis'

    legacy.attach_api_handlers(
        Handler,
        frontend_html='',
        shared_config={},
        config_lock=threading.RLock(),
        config_path='',
        history_dir='',
        current_results={},
        history={},
        purge_removed_domains_state=lambda *_: None,
        max_body_bytes=12345,
    )
    handler = Handler()
    setattr(handler, '_send_json', lambda payload, code=200: (code, payload))

    def run(body, *, too_large=False):
        def read(request, *, max_length):
            assert request is handler and max_length == 12345
            return body, too_large

        monkeypatch.setattr(legacy, 'get_request_body', read)
        return getattr(handler, 'do_POST')()

    return run


def test_adapter_resolves_providers_at_use_time(attached, monkeypatch):
    import http_api_handlers as legacy

    events = []

    def begin():
        events.append('begin')
        monkeypatch.setattr(legacy, 'get_ip_report', lambda ip: events.append(ip) or {'asn': 123})
        monkeypatch.setattr(legacy, 'end_cache_batch', lambda *, flush: events.append(('end', flush)))

    monkeypatch.setattr(legacy, 'get_ip_report', lambda ip: None)
    monkeypatch.setattr(legacy, 'begin_cache_batch', begin)
    monkeypatch.setattr(legacy, 'end_cache_batch', lambda **kwargs: pytest.fail('stale flush'))
    status, result = attached(b'{"ips":"8.8.8.8"}')
    assert status == 200 and result['ips'][0]['asn'] == '123'
    assert events == ['begin', '8.8.8.8', ('end', True)]
    monkeypatch.setattr(legacy, 'get_ip_report', None)
    assert attached(b'{"ips":"8.8.8.8"}')[1]['hints'][0]['title'] == 'VT Unavailable'
    assert events == ['begin', '8.8.8.8', ('end', True)]


def test_adapter_body_and_admission_errors_do_not_start_batches(attached, monkeypatch):
    import http_api_handlers as legacy

    monkeypatch.setattr(legacy, 'get_ip_report', lambda ip: {})
    monkeypatch.setattr(legacy, 'begin_cache_batch', lambda: pytest.fail('unexpected batch'))
    assert attached(b'{', too_large=True) is None
    assert attached(b'\xff') == (400, {'error': 'invalid json'})
    assert attached(b'') == (400, {'error': 'ips must be a string or list'})
    assert attached(b'{"ips":[null," ; "]}') == (400, {'error': 'no ip inputs'})
    with pytest.raises(AttributeError):  # Non-object JSON has no .get in the legacy route.
        attached(b'[]')


@pytest.fixture(params=['legacy', 'direct'])
def analyze(request, monkeypatch):
    if request.param == 'legacy':
        import http_api_handlers as legacy

        run = request.getfixturevalue('attached')

        def invoke_legacy(data, provider, begin, end):
            monkeypatch.setattr(legacy, 'get_ip_report', provider)
            monkeypatch.setattr(legacy, 'begin_cache_batch', begin)
            monkeypatch.setattr(legacy, 'end_cache_batch', end)
            return run(json.dumps(data).encode())

        return invoke_legacy

    def invoke_direct(data, provider, begin, end):
        deps = ip_list.IPListDependencies(
            report_provider=lambda: provider, begin_cache_batch=begin, end_cache_batch=end
        )
        try:
            parsed = ip_list.parse_ip_list(data)
        except ip_list.IPListInputError as exc:
            return 400, {'error': str(exc)}
        return 200, ip_list.analyze_ip_list(parsed, deps)

    return invoke_direct


def test_cache_only_tail_precedes_live_and_keeps_input_order(analyze):
    events = []

    def report(ip, cache_only=False):
        events.append((ip, cache_only))
        if ip == '1.1.1.1':
            raise TypeError('old provider')
        if ip == '8.8.8.8':
            raise OSError('unavailable')
        return {'asn': 10, 'as_owner': 'Amazon Google', 'country': 'US', 'malicious': '3'}

    data = {
        'ips': ['::1; 8.8.8.8|bad', None, '::01, 1.1.1.1', 'bad', '9.9.9.9'],
        'vt_lookup_budget': '1',
        'row_limit': 0,
        'vt_workers': 100,
    }
    original = deepcopy(data)
    status, result = analyze(data, report, lambda: events.append('begin'), lambda *, flush: events.append(flush))
    assert data == original
    assert status == 200
    assert events == ['begin', ('1.1.1.1', True), ('9.9.9.9', True), ('8.8.8.8', False), True]
    assert (result['submitted_count'], result['unique_input_count'], result['valid_count']) == (7, 6, 4)
    assert (result['row_limit'], result['vt_workers'], result['vt_missing_count']) == (100, 32, 2)
    assert result['invalid_inputs'] == ['bad']
    assert [(row['ip'], row['vt_source']) for row in result['ips']] == [
        ('::1', 'skipped_non_global'),
        ('8.8.8.8', 'unavailable'),
        ('1.1.1.1', 'cache_miss'),
        ('9.9.9.9', 'cached_report'),
    ]
    assert result['as_summary'] == [
        {
            'asn': '10',
            'as_owner': 'Amazon Google',
            'csp': 'amazon',
            'csp_label': 'Amazon AWS',
            'csp_major': True,
            'ip_count': 1,
            'malicious_ips': 1,
            'suspicious_ips': 0,
            'countries': ['US'],
        }
    ]
    assert [hint['title'] for hint in result['hints']] == [
        'AS Concentration',
        'Country Concentration',
        'High Malicious Ratio',
        'High AS Diversity',
        'Major CSP Footprint',
        'VT Lookup Budget Applied',
    ]


def test_standalone_analysis_without_server_or_provider_imports():
    subprocess.run(
        [
            sys.executable,
            '-S',
            '-c',
            """
import sys
for name in ('http_api_handlers', 'http_api', 'http_server', 'monitor', 'local_ai', 'vt_lookup'):
    sys.modules[name] = None
from tracedns.ip_list import IPListDependencies, analyze_ip_list, parse_ip_list
deps = IPListDependencies(lambda: (lambda ip: {'country': 'US'}), lambda: None, lambda *, flush: None)
result = analyze_ip_list(parse_ip_list({'ips': '8.8.8.8'}), deps)
assert result['country_summary'][0]['country'] == 'US'
""",
        ],
        check=True,
    )


def test_invalid_input_caps_and_option_defaults(analyze):
    def unexpected(*args, **kwargs):
        pytest.fail('provider work should be disabled')

    for ips, error in [
        ('1.1.1.1 ' * 20001, 'too many inputs (max 20000 tokens)'),
        ([f'10.0.{i // 256}.{i % 256}' for i in range(10001)], 'too many valid IPs (max 10000)'),
    ]:
        assert analyze({'ips': ips}, unexpected, unexpected, unexpected) == (400, {'error': error})
    data = {
        'ips': [f'bad{i}' for i in range(201)],
        'include_vt': ' OFF ',
        'row_limit': 'bad',
        'vt_workers': None,
        'vt_lookup_budget': -1,
    }
    status, result = analyze(data, unexpected, unexpected, unexpected)
    assert status == 200 and result['invalid_count'] == 201
    assert result['invalid_inputs'] == data['ips'][:200]
    assert (result['row_limit'], result['vt_workers'], result['vt_lookup_budget']) == (1500, 8, 0)
    assert [h['title'] for h in result['hints']] == ['No Valid IP']


def test_batch_ends_on_projection_error_but_not_failed_begin(analyze):
    events = []
    data = {'ips': '8.8.8.8'}

    def report(ip):
        return {'malicious': 'bad-count'}

    def end(*, flush):
        events.append(flush)

    def broken_begin():
        raise RuntimeError('batch unavailable')

    with pytest.raises(RuntimeError, match='batch unavailable'):
        analyze(data, report, broken_begin, end)
    assert events == []
    with pytest.raises(ValueError, match='bad-count'):
        analyze(data, report, lambda: events.append('begin'), end)
    assert events == ['begin', True]


def test_parallel_partial_failure_retries_only_uncollected_rows(analyze, monkeypatch):
    import concurrent.futures as futures
    from collections import Counter

    calls = []

    def report(ip):
        calls.append(ip)
        if ip == '8.8.8.8':
            raise RuntimeError('missing')
        return {'asn': 123}

    def interrupted(pending):
        yield next(iter(pending))
        raise RuntimeError('pool interrupted')

    monkeypatch.setattr(futures, 'as_completed', interrupted)
    data = {'ips': '8.8.8.8 1.1.1.1 9.9.9.9', 'vt_workers': 2}
    status, result = analyze(data, report, lambda: None, lambda *, flush: None)
    assert status == 200 and result['vt_lookup_attempted'] == 3
    assert Counter(calls) == {'8.8.8.8': 1, '1.1.1.1': 2, '9.9.9.9': 2}
    assert [r['vt_source'] for r in result['ips']] == ['unavailable', 'report', 'report']


def test_signals_use_all_reports_and_stable_ties_before_ui_limits(analyze):
    data = {'ips': [f'8.8.{i // 256}.{i % 256}' for i in range(801)], 'row_limit': 100, 'vt_workers': 1}

    def report(ip):
        attrs = {
            'network': '8.8.0.0/16',
            'regional_internet_registry': 'arin',
            'rdap': {'name': 'Example'},
            'jarm': 'A1:23-456789abcdefabcdef',
            'last_https_certificate': {'thumbprint_sha256': 'ff:aa'},
            'last_analysis_results': {'X': {'category': 'Malicious'}, 'Z': {'category': 'suspicious'}},
        }
        return {'asn': ip, 'country': ip, 'raw': {'data': {'attributes': attrs}}}

    status, result = analyze(data, report, lambda: None, lambda *, flush: None)
    assert status == 200 and result['ips_displayed_count'] == 100
    assert len(result['as_summary']) == len(result['as_country_summary']) == 800
    assert len(result['country_summary']) == 400
    assert result['characteristics'] == {
        'vt_enriched_count': 801,
        'network': {'value': '8.8.0.0/16', 'count': 801},
        'prefix24': {'value': '8.8.2.0/24', 'count': 256},
        'jarm': {'value': 'a123456789..abcdef', 'count': 801},
        'cert_sha256': {'value': 'ffaa', 'count': 801},
        'rdap_name': {'value': 'Example', 'count': 801},
        'rir': {'value': 'ARIN', 'count': 801},
        'vt_engine': {'value': 'Z', 'count': 801, 'rows': 801},
    }
    assert [h['title'] for h in result['hints']][-4:] == [
        'UI Row Limit Applied',
        'AS Summary Limited',
        'Country Summary Limited',
        'AS×Country Summary Limited',
    ]
