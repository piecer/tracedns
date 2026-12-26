"""Domain precheck feature, with request-scoped, explicit provider dependencies.

The legacy HTTP facade supplies callables at invocation time. This module neither
constructs services nor imports that facade; snapshot/cache owners stay outside.
"""
from dataclasses import dataclass
import ipaddress
import json
from typing import Callable, Mapping, Sequence

from ens_decoder import WATCH_METHOD, canonical_ens_method, ens_watch_target
from tracedns import ens_record_evidence as evidence


@dataclass(frozen=True)
class PrecheckDependencies:
    query_dns: Callable
    fetch_ens_text_record: Callable
    fetch_sns_txt_record: Callable
    decode_txt_hidden_ips: Callable
    decode_a_hidden_ips: Callable
    decode_ens_hidden_ips: Callable
    decode_ens_endpoints: Callable
    analyze_domain_decoding: Callable
    parse_ens_options: Callable
    ens_options_signature: Callable
    format_ens_error: Callable
    ens_query_error: type[Exception]
    txt_methods: Mapping
    a_methods: Mapping
    ens_methods: Mapping
    default_sns_hosts: Sequence
    get_ip_report: Callable | None
    begin_cache_batch: Callable
    end_cache_batch: Callable
    is_global_external_lookup_ip: Callable
    get_request_body: Callable


@dataclass(frozen=True)
class PrecheckRequest:
    requested_type: str
    domain: str
    txt_decode: str
    a_decode: str
    a_xor_key: str
    ens_text_key: str
    ens_node: str
    ens_resolver: str
    ens_decode: str
    sns_decode: str
    ens_xor_byte: str
    ens_options: dict
    sns_options: dict
    a_decode_active: bool
    include_vt: bool
    analyze_decoders: bool
    decoder_top_n: int
    vt_lookup_budget: int
    vt_workers: int
    vt_mode: str = 'inline'


@dataclass
class Observations:
    probe_types: list
    type_scores: dict
    type_value_counts: dict
    type_managed_counts: dict
    type_resolved_ip_sets: dict
    type_managed_ip_sets: dict
    type_decoded_endpoint_sets: dict
    raw_only_a: set
    detected_types: set
    by_server: list


@dataclass(frozen=True)
class Selection:
    selected_type: str
    resolved_ips: list
    managed_ips: list
    decoded_endpoints: list


def _is_ipv4(value):
    try:
        addr = ipaddress.ip_address(str(value or '').strip())
        return bool(addr.version == 4)
    except Exception:
        return False


def _parse_request(handler, data, deps):
    """Admit options before any observation, analysis or enrichment."""
    requested_type = str(data.get('type') or 'AUTO').strip().upper()
    domain = str(data.get('domain') or '').strip()
    if requested_type != 'ENS':
        domain = domain.rstrip('.')
    if not domain:
        return None, handler._send_json({'error': 'domain required'}, 400)

    if requested_type not in ('AUTO', 'A', 'TXT', 'ENS', 'SNS'):
        return None, handler._send_json({'error': 'type must be one of AUTO/A/TXT/ENS/SNS'}, 400)

    txt_decode = str(data.get('txt_decode') or 'cafebabe_xor_base64').strip() or 'cafebabe_xor_base64'
    a_decode = str(data.get('a_decode') or 'none').strip() or 'none'
    a_xor_key = str(data.get('a_xor_key') or '').strip()
    # The Add flow already treats an explicit key as selecting this decoder.
    # Apply that same choice before observing, classifying and planning VT.
    if requested_type in ('AUTO', 'A') and a_xor_key and a_decode.lower() == 'none':
        a_decode = 'xor32_ipv4'
    ens_text_key = str(data.get('ens_text_key') or 'ipv6').strip() or 'ipv6'
    ens_node = str(data.get('ens_node') or '').strip()
    ens_resolver = str(data.get('ens_resolver') or '').strip()
    ens_decode = canonical_ens_method(str(data.get('ens_decode') or 'ipv6_5to8_xor').strip() or 'ipv6_5to8_xor')
    sns_decode = str(data.get('sns_decode') or 'ROL3210_decode').strip() or 'ROL3210_decode'
    ens_xor_byte = str(data.get('ens_xor_byte') or '').strip()
    ens_options_raw = data.get('ens_options')
    ens_options = {}
    sns_options = {}
    if requested_type in ('ENS', 'SNS'):
        from decoder_validation import validate_domain_decoder_options
        try:
            # Validate original types before string coercion, lookup,
            # decoder analysis or enrichment; share mutation admission.
            admitted_options = validate_domain_decoder_options(dict(data, name=domain))
        except ValueError as error:
            return None, handler._send_json({'error': str(error)}, 400)
        if requested_type == 'ENS':
            ens_options = admitted_options
        else:
            sns_options = admitted_options
    else:
        ens_options = deps.parse_ens_options(ens_options_raw, legacy_xor_byte=ens_xor_byte, strict=False)
    a_decode_active = a_decode.lower() not in ('', 'none')
    if requested_type in ('AUTO', 'TXT') and txt_decode not in deps.txt_methods:
        return None, handler._send_json({'error': f'unknown txt_decode: {txt_decode}'}, 400)
    if requested_type in ('AUTO', 'A') and a_decode_active and a_decode not in deps.a_methods:
        return None, handler._send_json({'error': f'unknown a_decode: {a_decode}'}, 400)
    if requested_type == 'ENS' and ens_decode not in deps.ens_methods:
        return None, handler._send_json({'error': f'unknown ens_decode: {ens_decode}'}, 400)
    if requested_type == 'ENS' and ens_decode in (WATCH_METHOD, evidence.METHOD) and 'ens_rpc_url' in data:
        return None, handler._send_json({'error': 'ENS watch requires the saved RPC provider'}, 400)
    if requested_type == 'SNS' and sns_decode not in deps.ens_methods:
        return None, handler._send_json({'error': f'unknown sns_decode: {sns_decode}'}, 400)

    vt_mode = data.get('vt_mode', 'inline')
    if type(vt_mode) is not str or vt_mode not in ('inline', 'prepare'):
        return None, handler._send_json({'error': 'vt_mode must be inline or prepare'}, 400)
    include_vt_raw = data.get('include_vt', True)
    if isinstance(include_vt_raw, str):
        include_vt = include_vt_raw.strip().lower() not in ('0', 'false', 'off', 'no', 'n')
    else:
        include_vt = bool(include_vt_raw)

    analyze_decoders = bool(data.get('analyze_decoders', False))
    try:
        decoder_top_n = int(data.get('decoder_top_n', 8))
    except Exception:
        decoder_top_n = 8
    decoder_top_n = max(1, min(50, decoder_top_n))

    try:
        vt_lookup_budget = int(data.get('vt_lookup_budget', 200))
    except Exception:
        vt_lookup_budget = 200
    vt_lookup_budget = max(0, min(5000, vt_lookup_budget))

    try:
        vt_workers = int(data.get('vt_workers', 8))
    except Exception:
        vt_workers = 8
    vt_workers = max(1, min(32, vt_workers))
    return PrecheckRequest(
        requested_type=requested_type,
        domain=domain,
        txt_decode=txt_decode,
        a_decode=a_decode,
        a_xor_key=a_xor_key,
        ens_text_key=ens_text_key,
        ens_node=ens_node,
        ens_resolver=ens_resolver,
        ens_decode=ens_decode,
        sns_decode=sns_decode,
        ens_xor_byte=ens_xor_byte,
        ens_options=ens_options,
        sns_options=sns_options,
        a_decode_active=a_decode_active,
        include_vt=include_vt,
        analyze_decoders=analyze_decoders,
        decoder_top_n=decoder_top_n,
        vt_lookup_budget=vt_lookup_budget,
        vt_workers=vt_workers,
        vt_mode=vt_mode,
    ), None


def _select_servers(data, request, shared_config, config_lock, deps):
    req_servers = data.get('servers')
    if isinstance(req_servers, list):
        dns_servers = [str(x).strip() for x in req_servers if str(x).strip()]
    elif isinstance(req_servers, str):
        dns_servers = [s.strip() for s in req_servers.split(',') if s.strip()]
    else:
        with config_lock:
            dns_servers = [str(x).strip() for x in (shared_config.get('servers', []) or []) if str(x).strip()]
    if not dns_servers:
        dns_servers = ['8.8.8.8', '1.1.1.1']

    req_ens_rpc = data.get('ens_rpc_url')
    if isinstance(req_ens_rpc, str) and req_ens_rpc.strip():
        ens_rpc_url = req_ens_rpc.strip()
    else:
        with config_lock:
            ens_rpc_url = str(shared_config.get('ens_rpc_url') or '').strip()

    if request.requested_type == 'ENS':
        label = 'ens:1' if request.ens_decode in (WATCH_METHOD, evidence.METHOD) else ens_rpc_url
        servers = [label] if ens_rpc_url else ['(missing ens_rpc_url)']
    elif request.requested_type == 'SNS':
        with config_lock:
            proxy_hosts = list(shared_config.get('DEFAULT_SOLAR_PROXY_HOSTS') or deps.default_sns_hosts)
        servers = [str(x).strip() for x in proxy_hosts if str(x).strip()] or ['(missing sns_proxy_host)']
    else:
        servers = dns_servers
    return servers, ens_rpc_url


def _observe_ens(request, ens_rpc_url, deps):
    query_error = ""
    decoded_endpoints = []
    vals = []
    qstatus = 'error'
    method = f"ENS:{request.ens_text_key} / decode:{request.ens_decode}"
    opts_sig = deps.ens_options_signature(request.ens_options, legacy_xor_byte=request.ens_xor_byte)
    if opts_sig:
        method += f" / options:{opts_sig}"
    elif request.ens_xor_byte:
        method += f" / xor:{request.ens_xor_byte}"
    managed_ips = []
    if ens_rpc_url:
        try:
            raw_value = deps.fetch_ens_text_record(
                ens_rpc_url, request.domain, request.ens_text_key, ens_node=request.ens_node or None,
                resolver_address=request.ens_resolver or None,
                **({'watch_profile': True} if request.ens_decode == WATCH_METHOD else {}),
                **({'preserve_text': True} if request.ens_decode == evidence.METHOD else {}))
            if request.ens_decode == evidence.METHOD:
                try:
                    _, ips = evidence.interpret(raw_value, request.ens_options)
                except ValueError:
                    return [], 'error', [], [], method, 'invalid_ens_record'
                return [raw_value], 'ok', ips, [], method, ''
            vals = [str(raw_value)]
            managed_ips = deps.decode_ens_hidden_ips(raw_value, method=request.ens_decode, ens_options=request.ens_options,
                                                     domain=request.domain, text_key=request.ens_text_key)
            if request.ens_decode == WATCH_METHOD and not managed_ips:
                return [], 'error', [], [], method, 'invalid_watch_record: expected a four-byte public IPv4 candidate'
            decoded_endpoints = deps.decode_ens_endpoints(raw_value, managed_ips, method=request.ens_decode,
                suffix_is_port=request.ens_options.get('suffix_is_port', True), ens_options=request.ens_options)
            qstatus = 'ok'
        except Exception as e:
            if request.ens_decode in (WATCH_METHOD, evidence.METHOD):
                from monitor.diagnostics import diagnostic_reason
                return [], 'error', [], [], method, diagnostic_reason(e)
            query_error = deps.format_ens_error(e)
    else:
        query_error = 'ens_rpc_url_not_configured: ENS RPC URL is not configured'
    values = sorted({str(v).strip() for v in vals if str(v).strip()})
    managed_ips = sorted({str(v).strip() for v in managed_ips if _is_ipv4(v)})
    return values, qstatus, managed_ips, decoded_endpoints, method, query_error


def _observe_sns(request, srv, deps):
    query_error = ""
    decoded_endpoints = []
    values = []
    qstatus = 'error'
    method = f"SNS:TXT / decode:{request.sns_decode}"
    sns_opts_sig = deps.ens_options_signature(request.sns_options)
    if sns_opts_sig:
        method += f" / options:{sns_opts_sig}"
    managed_ips = []
    try:
        raw_value = deps.fetch_sns_txt_record(srv, request.domain, timeout=15, verify_tls=True)
        values = [str(raw_value)]
        managed_ips = deps.decode_ens_hidden_ips(
            raw_value, method=request.sns_decode, ens_options=request.sns_options,
            domain=request.domain, text_key='TXT',
        )
        qstatus = 'ok'
    except Exception as e:
        query_error = str(e)
    values = sorted({str(v).strip() for v in values if str(v).strip()})
    managed_ips = sorted({str(v).strip() for v in managed_ips if _is_ipv4(v)})
    return values, qstatus, managed_ips, decoded_endpoints, method, query_error


def _observe_dns(request, srv, rtype, deps):
    query_error = ""
    decoded_endpoints = []
    qret = deps.query_dns(srv, request.domain, rtype=rtype, with_meta=True)
    if isinstance(qret, dict):
        vals = qret.get('values') if isinstance(qret.get('values'), list) else []
        qstatus = str(qret.get('status') or 'error').lower()
    else:
        vals = qret if isinstance(qret, list) else []
        qstatus = 'ok' if isinstance(qret, list) else 'error'
    values = sorted({str(v).strip() for v in vals if str(v).strip()})
    managed_ips = []
    method = '-'

    if rtype == 'TXT':
        method = f"TXT:{request.txt_decode}"
        try:
            managed_ips = deps.decode_txt_hidden_ips(values, method=request.txt_decode, domain=request.domain) or []
        except Exception:
            managed_ips = []
    elif rtype == 'A':
        if request.a_decode_active:
            method = f"A:{request.a_decode}" + (f" ({request.a_xor_key})" if request.a_xor_key else '')
            try:
                managed_ips = deps.decode_a_hidden_ips(
                    values, method=request.a_decode, key_hex=request.a_xor_key, domain=request.domain,
                ) or []
            except Exception:
                managed_ips = []
        else:
            method = "A:none"
            managed_ips = list(values)

    managed_ips = sorted({str(v).strip() for v in managed_ips if _is_ipv4(v)})
    return values, qstatus, managed_ips, decoded_endpoints, method, query_error


def _observe_providers(request, servers, ens_rpc_url, deps):
    """Keep server-major probe order and legacy type scoring."""
    probe_types = ['TXT', 'A'] if request.requested_type == 'AUTO' else [request.requested_type]
    type_scores = {t: 0 for t in probe_types}
    type_value_counts = {t: 0 for t in probe_types}
    type_managed_counts = {t: 0 for t in probe_types}
    type_resolved_ip_sets = {t: set() for t in probe_types}
    type_managed_ip_sets = {t: set() for t in probe_types}
    type_decoded_endpoint_sets = {t: set() for t in probe_types}
    detected_types = set()
    by_server = []
    for srv in servers:
        for rtype in probe_types:
            if rtype == 'ENS':
                result = _observe_ens(request, ens_rpc_url, deps)
            elif rtype == 'SNS':
                result = _observe_sns(request, srv, deps)
            else:
                result = _observe_dns(request, srv, rtype, deps)
            values, qstatus, managed_ips, decoded_endpoints, method, query_error = result
            score = 0
            if qstatus == 'ok':
                score += 3 if values else 1
            elif qstatus == 'nxdomain':
                score -= 2
            elif qstatus == 'error':
                score -= 1
            if managed_ips:
                score += 2
            type_scores[rtype] = type_scores.get(rtype, 0) + score
            type_value_counts[rtype] = type_value_counts.get(rtype, 0) + len(values)
            type_managed_counts[rtype] = type_managed_counts.get(rtype, 0) + len(managed_ips)

            if qstatus == 'ok' and values:
                detected_types.add(rtype)
            if rtype == 'A':
                for ip in values:
                    if _is_ipv4(ip):
                        type_resolved_ip_sets[rtype].add(ip)
            for ip in managed_ips:
                type_managed_ip_sets[rtype].add(ip)
            for endpoint in decoded_endpoints:
                type_decoded_endpoint_sets[rtype].add(endpoint)

            by_server.append({
                'server': srv,
                'type': rtype,
                'status': qstatus,
                'values': values,
                'managed_ips': managed_ips,
                'decoded_endpoints': decoded_endpoints,
                'method': method,
                'error': query_error,
            })
    return Observations(
        probe_types=probe_types,
        type_scores=type_scores,
        type_value_counts=type_value_counts,
        type_managed_counts=type_managed_counts,
        type_resolved_ip_sets=type_resolved_ip_sets,
        type_managed_ip_sets=type_managed_ip_sets,
        type_decoded_endpoint_sets=type_decoded_endpoint_sets,
        raw_only_a=(type_resolved_ip_sets.get('A', set()).difference(*type_managed_ip_sets.values())
                    if request.a_decode_active else set()),
        detected_types=detected_types,
        by_server=by_server,
    )


def _select_results(request, observations):
    if request.requested_type == 'AUTO':
        ranked_types = sorted(
            observations.probe_types,
            key=lambda t: (
                int(observations.type_scores.get(t, 0)),
                int(observations.type_managed_counts.get(t, 0)),
                int(observations.type_value_counts.get(t, 0)),
                1 if t == 'A' else 0
            ),
            reverse=True
        )
        selected_type = ranked_types[0] if ranked_types else 'A'
    else:
        selected_type = request.requested_type

    resolved_ips = sorted(observations.type_resolved_ip_sets.get(selected_type, set()))
    managed_ips = sorted(observations.type_managed_ip_sets.get(selected_type, set()))
    decoded_endpoints = sorted(observations.type_decoded_endpoint_sets.get(selected_type, set()))
    return Selection(selected_type, resolved_ips, managed_ips, decoded_endpoints)


def _enrich_ips(request, selected, deps, raw_only_a):
    """Enrich selected IPs in a batch; candidate lookups have a separate budget."""
    role_map = {}
    for ip in selected.resolved_ips:
        role_map.setdefault(ip, set()).add('resolved')
    for ip in selected.managed_ips:
        role_map.setdefault(ip, set()).add('managed')

    vt_enabled = bool(request.include_vt and deps.get_ip_report)
    vt_unavailable_reason = None
    if request.include_vt and not deps.get_ip_report:
        vt_unavailable_reason = 'vt_lookup_not_available'

    ip_rows = []
    vt_batch_started = False
    if vt_enabled:
        deps.begin_cache_batch()
        vt_batch_started = True
    try:
        for ip in sorted(role_map.keys()):
            vt = None
            if vt_enabled and ip not in raw_only_a and deps.is_global_external_lookup_ip(ip):
                try:
                    rep = deps.get_ip_report(ip)
                except Exception:
                    rep = None
                if isinstance(rep, dict):
                    vt = {
                        'asn': rep.get('asn'),
                        'as_owner': rep.get('as_owner'),
                        'country': rep.get('country'),
                        'malicious': int(rep.get('malicious', 0) or 0),
                        'suspicious': int(rep.get('suspicious', 0) or 0),
                    }
            ip_rows.append({
                'ip': ip,
                'role': '+'.join(sorted(list(role_map.get(ip) or []))),
                'vt': vt,
            })
    finally:
        if vt_batch_started:
            deps.end_cache_batch(flush=True)
    return ip_rows, vt_enabled, vt_unavailable_reason


def _domain_object(request, selected):
    domain_obj = {'name': request.domain, 'type': selected.selected_type}
    if selected.selected_type == 'TXT':
        if request.txt_decode:
            domain_obj['txt_decode'] = request.txt_decode
    elif selected.selected_type == 'A':
        if request.a_decode_active:
            domain_obj['a_decode'] = request.a_decode
        if request.a_xor_key:
            domain_obj['a_xor_key'] = request.a_xor_key
    elif selected.selected_type == 'ENS':
        if request.ens_text_key:
            domain_obj['ens_text_key'] = request.ens_text_key
        if request.ens_decode:
            domain_obj['ens_decode'] = request.ens_decode
        if request.ens_node:
            domain_obj['ens_node'] = request.ens_node
        if request.ens_resolver:
            domain_obj['ens_resolver'] = request.ens_resolver
        if request.ens_options:
            domain_obj['ens_options'] = request.ens_options
        elif request.ens_xor_byte:
            # backward compatibility with old clients
            domain_obj['ens_options'] = {'xor_byte': request.ens_xor_byte}
    elif selected.selected_type == 'SNS':
        if request.sns_decode:
            domain_obj['sns_decode'] = request.sns_decode
        if request.sns_options:
            domain_obj['sns_options'] = request.sns_options
    return domain_obj


def _notes(request, observations, selected, ens_rpc_url, vt_unavailable_reason, deps):
    notes = []
    if request.requested_type == 'AUTO':
        notes.append(f"Auto-selected type: {selected.selected_type}")
    if selected.selected_type == 'A' and request.a_decode_active:
        notes.append("A decode enabled: managed IPs are transformed IPs only.")
    if selected.selected_type == 'TXT' and not selected.managed_ips:
        notes.append("TXT values were found but decoder did not produce IPv4 outputs.")
    if selected.selected_type == 'ENS' and not ens_rpc_url:
        hint = 'Set it in Settings.' if request.ens_decode in (WATCH_METHOD, evidence.METHOD) else 'Set it in Settings or pass ens_rpc_url.'
        notes.append('ENS RPC URL is not configured. ' + hint)
    if selected.selected_type == 'ENS':
        notes.append(f"ENS decode method: {request.ens_decode}")
        opts_sig = deps.ens_options_signature(request.ens_options, legacy_xor_byte=request.ens_xor_byte)
        if request.ens_node:
            notes.append(f"ENS node: {request.ens_node}")
        if request.ens_resolver:
            notes.append(f"ENS resolver: {request.ens_resolver}")
        if opts_sig:
            notes.append(f"ENS options: {opts_sig}")
        ens_errs = [
            str(item.get('error') or '').strip()
            for item in (observations.by_server or [])
            if str(item.get('type') or '').upper() == 'ENS' and str(item.get('error') or '').strip()
        ]
        if ens_errs:
            uniq_errs = sorted(set(ens_errs))
            preview = " | ".join(uniq_errs[:2])
            if len(uniq_errs) > 2:
                preview += f" | +{len(uniq_errs) - 2} more"
            notes.append(f"ENS query errors: {preview}")
    if selected.selected_type == 'SNS':
        notes.append(f"SNS decode method: {request.sns_decode}")
        sns_opts_sig = deps.ens_options_signature(request.sns_options)
        if sns_opts_sig:
            notes.append(f"SNS options: {sns_opts_sig}")
    if not selected.managed_ips and not selected.resolved_ips and selected.selected_type != 'ENS':
        notes.append("No IPv4 candidate found from current DNS responses.")
    if vt_unavailable_reason:
        notes.append("VT lookup module is unavailable in this runtime.")
    return notes


def _candidate_vt_reports(uniq_ips, vt_enabled, request, deps):
    vt_reports = {}
    vt_attempted = 0
    if vt_enabled and request.vt_lookup_budget > 0 and uniq_ips:
        lookup_ips = [
            ip for ip in uniq_ips if deps.is_global_external_lookup_ip(ip)
        ][:request.vt_lookup_budget]
        vt_attempted = len(lookup_ips)
        try:
            # best effort parallelization (IO-bound)
            if request.vt_workers <= 1 or len(lookup_ips) <= 1:
                for ip in lookup_ips:
                    try:
                        vt_reports[ip] = deps.get_ip_report(ip)
                    except Exception:
                        vt_reports[ip] = None
            else:
                import concurrent.futures as _cf

                def _lookup(ip_str):
                    try:
                        return deps.get_ip_report(ip_str)
                    except Exception:
                        return None

                with _cf.ThreadPoolExecutor(max_workers=request.vt_workers) as ex:
                    futs = {ex.submit(_lookup, ip): ip for ip in lookup_ips}
                    for fut in _cf.as_completed(futs):
                        ip = futs[fut]
                        vt_reports[ip] = fut.result()
        except Exception:
            pass
    return vt_reports, vt_attempted


def _topn(freq, n=3):
    return sorted(freq.items(), key=lambda x: (-x[1], x[0]))[:n]


def _calc_anomaly(vt_rows, total_ip_count):
    """Return (score:int, signals:dict)"""
    if total_ip_count <= 0:
        return (0, {'reason': 'no_ips'})
    mal_ips = 0
    sus_ips = 0
    mal_total = 0
    sus_total = 0
    asn_freq = {}
    ctry_freq = {}
    for rep in vt_rows:
        if not isinstance(rep, dict):
            continue
        m = int(rep.get('malicious', 0) or 0)
        s = int(rep.get('suspicious', 0) or 0)
        mal_total += m
        sus_total += s
        if m > 0:
            mal_ips += 1
        if s > 0:
            sus_ips += 1
        asn = rep.get('asn')
        ctry = rep.get('country')
        if asn is not None and str(asn).strip():
            k = str(asn).strip()
            asn_freq[k] = asn_freq.get(k, 0) + 1
        if ctry is not None and str(ctry).strip():
            k = str(ctry).strip()
            ctry_freq[k] = ctry_freq.get(k, 0) + 1

    # ratios use total_ip_count (not vt_rows count) to penalize low coverage
    mal_ratio = mal_ips / max(1, total_ip_count)
    sus_ratio = sus_ips / max(1, total_ip_count)
    top_asn = _topn(asn_freq, 3)
    top_country = _topn(ctry_freq, 3)
    top_asn_share = (top_asn[0][1] / max(1, sum(asn_freq.values()))) if top_asn else 0
    top_ctry_share = (top_country[0][1] / max(1, sum(ctry_freq.values()))) if top_country else 0

    # Simple composite score (interpretable, not ML):
    score = 0
    score += int(100 * mal_ratio) * 2
    score += int(100 * sus_ratio)
    score += int(mal_total) * 5
    score += int(sus_total) * 2
    score += int(10 * top_asn_share)
    score += int(8 * top_ctry_share)

    signals = {
        'malicious_ratio': round(mal_ratio, 3),
        'suspicious_ratio': round(sus_ratio, 3),
        'malicious_total': mal_total,
        'suspicious_total': sus_total,
        'unique_asn': len(asn_freq),
        'unique_country': len(ctry_freq),
        'top_asn': top_asn,
        'top_country': top_country,
    }
    return (int(score), signals)


def _append_txt_candidates(decoder_candidates, request, observations, vt_enabled, deps):
    sample_txt = ''
    for item in observations.by_server:
        if str(item.get('type') or '').upper() == 'TXT':
            vals = item.get('values') or []
            if isinstance(vals, list) and vals:
                sample_txt += ('|' if sample_txt else '') + '|'.join([str(v) for v in vals[:20]])
    if sample_txt:
        analysis = deps.analyze_domain_decoding(request.domain, sample_txt) or {}
        items = analysis.get('analysis') if isinstance(analysis, dict) else None
        if isinstance(items, dict):
            ranked = sorted(items.items(), key=lambda kv: (-(kv[1] or {}).get('score', 0), kv[0]))
            ranked = ranked[:request.decoder_top_n]

            # 1) Deduplicated VT lookups across candidates (budget shared)
            candidate_ips = {}
            all_ips = []
            for name, info in ranked:
                ips = [ip for ip in (info.get('ips') or []) if _is_ipv4(ip)]
                ips = ips[:200]
                candidate_ips[name] = ips
                all_ips.extend(ips)

            # Filter before spending the shared budget, preserving candidate order.
            uniq_ips = [ip for ip in dict.fromkeys(all_ips) if ip.strip() not in observations.raw_only_a]
            vt_reports, vt_attempted = _candidate_vt_reports(uniq_ips, vt_enabled, request, deps)
            for name, info in ranked:
                ips = candidate_ips.get(name, [])
                vt_rows = []
                if vt_enabled and vt_reports:
                    for ip in ips:
                        rep = vt_reports.get(ip)
                        if isinstance(rep, dict):
                            # Normalize keys used elsewhere
                            vt_rows.append({
                                'asn': rep.get('asn'),
                                'country': rep.get('country'),
                                'malicious': int(rep.get('malicious', 0) or 0),
                                'suspicious': int(rep.get('suspicious', 0) or 0),
                            })
                eligible_count = sum(ip.strip() not in observations.raw_only_a for ip in ips)
                anomaly_score, signals = _calc_anomaly(vt_rows, eligible_count)
                vt_summary = None
                if vt_enabled:
                    vt_summary = {
                        'malicious_total': signals.get('malicious_total', 0),
                        'suspicious_total': signals.get('suspicious_total', 0),
                        'top_asn': signals.get('top_asn', []),
                        'top_country': signals.get('top_country', []),
                        'malicious_ratio': signals.get('malicious_ratio', 0),
                        'suspicious_ratio': signals.get('suspicious_ratio', 0),
                        'unique_asn': signals.get('unique_asn', 0),
                        'unique_country': signals.get('unique_country', 0),
                        'vt_attempted_total': vt_attempted,
                    }

                decoder_candidates.append({
                    'decoder_type': 'TXT',
                    'name': name,
                    'score': (info or {}).get('score', 0),
                    'ip_count': len(ips),
                    'sample_ips': ips[:8],
                    'vt_summary': vt_summary,
                    'anomaly_score': anomaly_score,
                    **({'_vt_ips': ips} if request.vt_mode == 'prepare' else {}),
                })


def _append_a_candidates(decoder_candidates, request, observations, selected, deps):
    if selected.selected_type in ('AUTO', 'A') or request.requested_type in ('AUTO', 'A'):
        resolved_set = set(observations.type_resolved_ip_sets.get('A', set()))
        resolved_list = sorted([ip for ip in resolved_set if _is_ipv4(ip)])
        if resolved_list:
            a_names = sorted(list(deps.a_methods.keys()))
            # keep it small
            a_names = (
                [n for n in a_names if n in ('none', 'xor32_ipv4')]
                + [n for n in a_names if n not in ('none', 'xor32_ipv4')]
            )
            a_names = a_names[:min(10, len(a_names))]
            for name in a_names:
                if name == 'none':
                    ips = resolved_list
                else:
                    try:
                        ips = deps.decode_a_hidden_ips(
                            resolved_list, method=name, key_hex=request.a_xor_key, domain=request.domain,
                        ) or []
                    except Exception:
                        ips = []
                ips = sorted({ip for ip in ips if _is_ipv4(ip)})
                decoder_candidates.append({
                    'decoder_type': 'A',
                    'name': name,
                    'score': len(ips),
                    'ip_count': len(ips),
                    'sample_ips': ips[:8],
                    'vt_summary': None,
                    **({'_vt_ips': ips} if request.vt_mode == 'prepare' else {}),
                })


def _analyze_decoders(request, observations, selected, vt_enabled, deps):
    """Keep partial candidates when one analyzer fails, then apply the shared ranking."""
    decoder_candidates = []
    try:
        if request.analyze_decoders:
            try:
                _append_txt_candidates(decoder_candidates, request, observations, vt_enabled, deps)
            except Exception:
                pass
            try:
                _append_a_candidates(decoder_candidates, request, observations, selected, deps)
            except Exception:
                pass
            # Sort candidates: prefer anomaly_score (if present), then decoder score/ip_count.
            decoder_candidates.sort(key=lambda x: (
                -int(x.get('anomaly_score') or 0),
                -int(x.get('score') or 0),
                -int(x.get('ip_count') or 0),
                str(x.get('decoder_type') or ''),
                str(x.get('name') or ''),
            ))
            decoder_candidates = decoder_candidates[:max(1, request.decoder_top_n * 2)]
    except Exception:
        decoder_candidates = []
    return decoder_candidates


def _build_response(request, observations, selected, servers, ens_rpc_url, deps):
    ip_rows, vt_enabled, vt_unavailable_reason = _enrich_ips(request, selected, deps, observations.raw_only_a)
    domain_obj = _domain_object(request, selected)
    notes = _notes(request, observations, selected, ens_rpc_url, vt_unavailable_reason, deps)
    can_add = bool(selected.managed_ips or selected.resolved_ips or observations.detected_types)
    decoder_candidates = _analyze_decoders(request, observations, selected, vt_enabled, deps)
    extra = {}
    if selected.selected_type == 'ENS' and request.ens_decode == WATCH_METHOD:
        extra['ens_watch'] = ens_watch_target(request.domain, request.ens_text_key)
        notes.append('Only an IPv4 address is decoded. The record is not authenticated.')
    if selected.selected_type == 'ENS' and request.ens_decode == evidence.METHOD:
        row, = observations.by_server
        state = 'candidate' if row['managed_ips'] else 'parked'
        extra['record_state'] = row['record_state'] = state if row['status'] == 'ok' else 'invalid'
    return {
        **extra,
        'status': 'ok',
        'domain': request.domain,
        'requested_type': request.requested_type,
        'selected_type': selected.selected_type,
        'detected_types': sorted(list(observations.detected_types)),
        'servers': servers,
        'include_vt': request.include_vt,
        'decoder_candidates': decoder_candidates,
        'vt_enabled': vt_enabled,
        'vt_unavailable_reason': vt_unavailable_reason,
        'ens_decode': request.ens_decode,
        'ens_node': request.ens_node,
        'ens_resolver': request.ens_resolver,
        'ens_xor_byte': request.ens_xor_byte,
        'ens_options': request.ens_options,
        'resolved_ips': selected.resolved_ips,
        'managed_ips': selected.managed_ips,
        'decoded_endpoints': selected.decoded_endpoints,
        'by_server': observations.by_server,
        'ip_rows': ip_rows,
        'domain_object': domain_obj,
        'notes': notes,
        'can_add': can_add,
    }


def handle_domain_precheck(handler, shared_config, config_lock, deps):
    """Validate and observe one request without constructing an HTTP service."""
    body, body_413 = deps.get_request_body(handler, max_length=handler.max_body_bytes)
    if body_413:
        return
    try:
        data = json.loads(body.decode('utf-8')) if body else {}
    except Exception:
        return handler._send_json({'error': 'invalid json'}, 400)
    if not isinstance(data, dict):
        return handler._send_json({'error': 'JSON object required'}, 400)
    if any(key.startswith('resolver_') for key in data):
        return handler._send_json({'error': 'use /resolve for configured DNS views'}, 400)
    if str(data.get('type') or '').strip().upper() == 'RPC':
        from http_api.rpc_handlers import precheck_rpc
        return precheck_rpc(handler, data, shared_config)
    if str(data.get('type') or '').strip().upper() == 'DHT':
        from http_api.dht_handlers import precheck_dht
        return precheck_dht(handler, data, shared_config)

    request, rejection = _parse_request(handler, data, deps)
    if request is None:
        return rejection
    if request.vt_mode == 'prepare':
        from .domain_vt_plan import prepare_response
        return handler._send_json(prepare_response(request, data, shared_config, config_lock, deps))
    servers, ens_rpc_url = _select_servers(data, request, shared_config, config_lock, deps)
    observations = _observe_providers(request, servers, ens_rpc_url, deps)
    selected = _select_results(request, observations)
    return handler._send_json(_build_response(request, observations, selected, servers, ens_rpc_url, deps))
