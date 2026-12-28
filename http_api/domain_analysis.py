"""Domain analysis over request snapshots, with optional per-IP AS context."""
from dataclasses import dataclass
import ipaddress
from typing import Callable


@dataclass(frozen=True)
class DomainAnalysisDependencies:
    """The facade owns source state and resolves replaceable hooks at use time."""
    snapshot_current: Callable[[], tuple[int, dict]]
    snapshot_history_meta: Callable[[], tuple[int, dict]]
    normalize_domains: Callable
    domain_storage_name: Callable[[dict], str]
    is_global_external_lookup_ip: Callable[[str], bool]
    canonical_ip: Callable[[str], str]
    report_provider: Callable[[], Callable | None]
    begin_cache_batch: Callable
    end_cache_batch: Callable


def _add_ips(target, values, *, ipv6_only=False):
    for value in values or []:
        ip = str(value or '').strip()
        if not ip:
            continue
        try:
            address = ipaddress.ip_address(ip)
            if ipv6_only and (address.version != 6 or '%' in ip):
                continue
            target.add(ip)  # Preserve observed spelling, including expanded IPv6.
        except Exception:
            continue


def build_domain_map(configured, current, history_meta, storage_name):
    """Combine configured targets and observed roles without running lookups."""
    types = {storage_name(item): item['type'] for item in configured}

    lifecycle = {}
    for name, meta in history_meta.items():
        try:
            lifecycle[name] = {
                'nxdomain_active': bool(meta.get('nxdomain_active', False)),
                'nxdomain_since': int(meta.get('nxdomain_since') or 0) if meta.get('nxdomain_since') else 0,
                'dns_error_only_active': bool(meta.get('dns_error_only_active', False)),
            }
        except Exception:
            continue

    def entry(name, record_types):
        life = lifecycle.get(name, {})
        return {
            'record_types': record_types, 'resolved_ips': set(), 'decoded_ips': set(), 'last_ts': 0,
            'has_answer': False,
            'nxdomain_active': bool(life.get('nxdomain_active', False)),
            'nxdomain_since': int(life.get('nxdomain_since') or 0),
            'dns_error_only_active': bool(life.get('dns_error_only_active', False)),
        }

    domains = {name: entry(name, {typ}) for name, typ in types.items()}
    for name, servers in current.items():
        if name not in domains:
            domains[name] = entry(name, set())
        row = domains[name]
        for _, info in (servers or {}).items():
            record_type = str(info.get('type') or 'A').upper()
            row['record_types'].add(record_type)
            row['last_ts'] = max(row['last_ts'], int(info.get('ts') or 0))
            if record_type == 'A':
                transformed = str(info.get('a_decode') or '').strip().lower() not in ('', 'none')
                _add_ips(row['decoded_ips' if transformed else 'resolved_ips'], info.get('values'))
                if transformed and (info.get('raw_a_values') or info.get('raw_a_omitted')):
                    row['has_answer'] = True
            elif record_type == 'AAAA':
                _add_ips(row['resolved_ips'], info.get('values'), ipv6_only=True)
            elif record_type in ('TXT', 'CNAME', 'MX', 'NS', 'SRV', 'CAA'):
                if any(str(v or '').strip() for v in info.get('values') or ()):
                    row['has_answer'] = True
            _add_ips(row['decoded_ips'], info.get('decoded_ips'))
    return domains


def domain_vt_eligible(row, role, ip):
    # Direct AAAA is local evidence. Legacy A and decoded rows keep their policy.
    return role != 'resolved' or ':' not in ip or 'AAAA' not in row['record_types']


def _background_reports(handler, qs, domains, service, deps):
    if service is None:
        return {}, {'status': 'unavailable'}
    ips = sorted({ip for row in domains.values()
                  for role in ('resolved', 'decoded') for ip in row[role + '_ips']
                  if domain_vt_eligible(row, role, ip) and deps.is_global_external_lookup_ip(ip)})
    try:
        budget = max(0, min(5000, int(qs.get('vt_budget', ['200'])[0])))
    except (ValueError, TypeError):
        budget = 200
    return service.request(
        ips, budget=budget, owner=str((getattr(handler, 'principal', None) or {}).get('id', 'local')),
    )


def _as_summary(ip_rows):
    counters = {}
    for row in ip_rows:
        vt = row.get('vt') or {}
        asn, owner, country = vt.get('asn'), vt.get('as_owner'), vt.get('country')
        if asn is None and not owner and not country:
            continue
        key = f'{asn}|{owner}|{country}'
        counter = counters.setdefault(key, {'asn': asn, 'as_owner': owner, 'country': country, 'count': 0})
        counter['count'] += 1
    return sorted(counters.values(), key=lambda x: (-x['count'], str(x.get('asn') or '')))


def _domain_row(name, row, report_for):
    resolved = sorted(row['resolved_ips'])
    decoded = sorted(row['decoded_ips'])
    ip_rows = []
    for ip in resolved:
        report = report_for(ip) if domain_vt_eligible(row, 'resolved', ip) else None
        ip_rows.append({'role': 'resolved', 'ip': ip, 'vt': report})
    for ip in decoded:
        ip_rows.append({'role': 'decoded', 'ip': ip, 'vt': report_for(ip)})
    return {
        'domain': name,
        'record_types': sorted(row['record_types']),
        'resolved_ips': resolved,
        'decoded_ips': decoded,
        'ip_rows': ip_rows,
        'as_summary': _as_summary(ip_rows),
        'resolving': bool(resolved or decoded or row['has_answer']),
        'last_ts': row['last_ts'],
        'nxdomain_active': row['nxdomain_active'],
        'nxdomain_since': row['nxdomain_since'],
        'dns_error_only_active': row['dns_error_only_active'],
    }


def project_domain_rows(domains, report_for):
    return [_domain_row(name, domains[name], report_for) for name in sorted(domains)]


def _enriched_rows(domains, include_vt, vt_mode, cache, deps):
    def report_for(ip):
        if not include_vt or not deps.report_provider() or not deps.is_global_external_lookup_ip(ip):
            return None
        if vt_mode == 'background':
            return cache.get(deps.canonical_ip(ip))
        if ip in cache:
            return cache[ip]
        try:
            lookup = deps.report_provider()
            report = lookup(ip) if lookup is not None else None
        except Exception:
            report = None
        brief = None
        if isinstance(report, dict):
            brief = {
                'asn': report.get('asn'),
                'as_owner': report.get('as_owner'),
                'country': report.get('country'),
                'malicious': int(report.get('malicious', 0) or 0),
                'suspicious': int(report.get('suspicious', 0) or 0),
            }
        cache[ip] = brief
        return brief

    batch_started = False
    if include_vt and deps.report_provider() and vt_mode != 'background':
        deps.begin_cache_batch()
        batch_started = True
    try:
        return project_domain_rows(domains, report_for)
    finally:
        if batch_started:
            deps.end_cache_batch(flush=True)


def handle_domain_analysis(handler, qs, shared_config, deps: DomainAnalysisDependencies, *,
                           read_model=None, background_enrichment=None):
    """Serve prepared reads directly; only live analysis uses source snapshots."""
    if qs.get('read_mode', ['sync'])[0] == 'background':
        from http_api.prepared_reads import serve_prepared
        return serve_prepared(handler, read_model, background_enrichment, 'domains', qs)
    try:
        vt_mode = qs.get('vt_mode', ['sync'])[0]
        if vt_mode not in ('sync', 'background'):
            return handler._send_json({'error': 'invalid vt_mode'}, 400)
        include_vt = True
        if qs.get('include_vt') is not None:
            try:
                include_vt = bool(int(qs.get('include_vt', ['1'])[0]))
            except Exception:
                include_vt = True

        configured = shared_config.get('domains', []) or []
        _, current = deps.snapshot_current()
        _, history_meta = deps.snapshot_history_meta()
        domains = build_domain_map(deps.normalize_domains(configured), current, history_meta, deps.domain_storage_name)
        cache = {}
        enrichment = {'status': 'disabled'}
        if vt_mode == 'background' and include_vt:
            cache, enrichment = _background_reports(handler, qs, domains, background_enrichment, deps)

        rows = _enriched_rows(domains, include_vt, vt_mode, cache, deps)
        payload = {'domains': rows, 'include_vt': include_vt}
        if vt_mode == 'background':
            payload['enrichment'] = enrichment
        handler._send_json(payload)
    except Exception as exc:
        handler._send_json({'error': str(exc)}, 500)
