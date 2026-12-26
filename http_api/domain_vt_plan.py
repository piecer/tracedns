"""Prepare optional VT work without admitting provider or cache operations."""
from dataclasses import replace
import time


def _milliseconds(start):
    return min(1_000_000_000, max(0, round((time.monotonic() - start) * 1000, 3)))


def _plan(result, request, deps, raw_only_a=frozenset()):
    enabled = bool(request.include_vt and deps.get_ip_report)
    plan = {'version': 1, 'ips': [], 'candidates': [], 'budget': request.vt_lookup_budget,
            'workers': request.vt_workers, 'status': 'ready' if enabled else 'disabled',
            'reason': None if enabled or not request.include_vt else 'vt_lookup_not_available'}
    cohorts = []
    overflow = False
    for index, candidate in enumerate(result['decoder_candidates']):
        ips = candidate.pop('_vt_ips', None)
        if enabled and not overflow and ips is not None:
            # Candidate previews describe the decoder; cohorts cover eligible work only.
            if raw_only_a:
                ips = [ip for ip in ips if ip.strip() not in raw_only_a]
            if len(ips) > 200 or len(cohorts) >= 100:
                overflow = True
            else:
                cohorts.append({'index': index, 'ips': ips, 'ip_count': len(ips)})
    if not enabled:
        return plan
    # Strip every private field above, but never publish a truncated cohort.
    if overflow:
        return dict(plan, status='unavailable', reason='plan_limit')
    targets = {}
    selected = (row['ip'] for row in result['ip_rows'] if row['ip'] not in raw_only_a)
    for group in (selected, *(item['ips'] for item in cohorts)):
        for ip in group:
            if deps.is_global_external_lookup_ip(ip):
                targets[ip] = None
                if len(targets) > 5000:
                    return dict(plan, status='unavailable', reason='plan_limit')
    plan.update(ips=list(targets), candidates=cohorts)
    return plan


def prepare_response(request, data, shared_config, config_lock, deps):
    # Import at invocation time: the feature remains definition-only and owns
    # the one provider observation. Polling the resulting VT job never repeats it.
    from . import domain_precheck as feature

    started = time.monotonic()
    servers, ens_rpc_url = feature._select_servers(request=request, data=data,
                                                  shared_config=shared_config, config_lock=config_lock, deps=deps)
    observations = feature._observe_providers(request, servers, ens_rpc_url, deps)
    selected = feature._select_results(request, observations)
    dns_ms = _milliseconds(started)
    analyzed = time.monotonic()
    result = feature._build_response(replace(request, include_vt=False), observations,
                                     selected, servers, ens_rpc_url, deps)
    analysis_ms = _milliseconds(analyzed)
    result['include_vt'] = request.include_vt
    result['vt_enabled'] = bool(request.include_vt and deps.get_ip_report)
    result['vt_unavailable_reason'] = ('vt_lookup_not_available'
                                        if request.include_vt and not deps.get_ip_report else None)
    result['vt_plan'] = _plan(result, request, deps, observations.raw_only_a)
    result['timings'] = {'dns_ms': dns_ms, 'analysis_ms': analysis_ms, 'total_ms': _milliseconds(started)}
    return result
