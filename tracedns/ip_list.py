"""IP-list analysis with caller-supplied enrichment and cache ownership."""

import ipaddress
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Callable


MAX_TOKENS = 20_000
MAX_VALID_IPS = 10_000
AS_SUMMARY_LIMIT = 800
COUNTRY_SUMMARY_LIMIT = 400
AS_COUNTRY_SUMMARY_LIMIT = 800


@dataclass(frozen=True)
class IPListDependencies:
    # Resolve the provider at each lookup, including after a batch callback.
    report_provider: Callable[[], Callable | None]
    begin_cache_batch: Callable
    end_cache_batch: Callable


class IPListInputError(ValueError):
    """Bad IP-list input, as distinct from malformed provider data."""


@dataclass(frozen=True)
class IPListRequest:
    submitted_count: int
    unique_input_count: int
    invalid_inputs: list[str]
    scopes: dict[str, tuple[str, bool]]
    eligible_ips: list[str]
    include_vt: bool
    row_limit: int
    vt_lookup_budget: int
    vt_workers: int


def _bounded_int(value, default, minimum, maximum):
    try:
        number = int(value)
    except Exception:
        return default
    return min(maximum, max(minimum, number))


def _tokenize(raw_ips):
    if isinstance(raw_ips, str):
        raw_ips = [raw_ips]
    if not isinstance(raw_ips, list):
        raise IPListInputError('ips must be a string or list')
    tokens = []
    for item in raw_ips:
        if item is not None:
            tokens.extend(token for token in re.split(r'[\s,;|]+', str(item).strip()) if token)
    if not tokens:
        raise IPListInputError('no ip inputs')
    if len(tokens) > MAX_TOKENS:
        raise IPListInputError(f'too many inputs (max {MAX_TOKENS} tokens)')
    return tokens


def _ip_scope(addr):
    if addr.is_unspecified:
        return 'unspecified'
    if addr.is_loopback:
        return 'loopback'
    if addr.is_link_local:
        return 'link_local'
    if addr.is_multicast:
        return 'multicast'
    if addr.is_reserved:
        return 'reserved'
    if addr.is_private:
        return 'private'
    if addr.is_global:
        return 'global'
    return 'non_global'


def parse_ip_list(data: dict) -> IPListRequest:
    """Count distinct input spellings separately from canonical IPs, in first-seen order."""
    raw_ips = data.get('ips')
    include_vt_raw = data.get('include_vt', True)
    if isinstance(include_vt_raw, str):
        include_vt = include_vt_raw.strip().lower() not in ('0', 'false', 'off', 'no', 'n')
    else:
        include_vt = bool(include_vt_raw)
    row_limit = _bounded_int(data.get('row_limit'), 1500, 100, 5000)
    budget = _bounded_int(data.get('vt_lookup_budget'), 1200, 0, 5000)
    workers = _bounded_int(data.get('vt_workers'), 8, 1, 32)

    tokens = _tokenize(raw_ips)
    unique_tokens = dict.fromkeys(tokens)
    addresses = {}
    invalid = []
    for token in unique_tokens:
        try:
            addr = ipaddress.ip_address(token)
            addresses.setdefault(str(addr), addr)
        except Exception:
            invalid.append(token)
    if len(addresses) > MAX_VALID_IPS:
        raise IPListInputError(f'too many valid IPs (max {MAX_VALID_IPS})')

    # The display scope and permission to enrich are independent properties.
    scopes = {ip: (_ip_scope(addr), addr.is_global) for ip, addr in addresses.items()}
    return IPListRequest(
        submitted_count=len(tokens),
        unique_input_count=len(unique_tokens),
        invalid_inputs=invalid,
        scopes=scopes,
        eligible_ips=[ip for ip, (_, eligible) in scopes.items() if eligible],
        include_vt=include_vt,
        row_limit=row_limit,
        vt_lookup_budget=budget,
        vt_workers=workers,
    )


@dataclass
class _Lookups:
    enabled: bool
    unavailable: bool
    live: set[str] = field(default_factory=set)
    cache_only: set[str] = field(default_factory=set)
    reports: dict = field(default_factory=dict)

    def source(self, ip, eligible, report):
        if not self.enabled:
            return 'disabled'
        if not eligible:
            return 'skipped_non_global'
        if isinstance(report, dict):
            return 'report' if ip in self.live else 'cached_report'
        if ip in self.live:
            return 'unavailable'
        return 'cache_miss' if ip in self.cache_only else 'budget_exhausted'


def _lookup_parallel(ips, workers, deps, reports):
    import concurrent.futures as futures

    with futures.ThreadPoolExecutor(max_workers=workers) as executor:
        pending = {executor.submit(deps.report_provider(), ip): ip for ip in ips}
        for future in futures.as_completed(pending):
            ip = pending.get(future)
            if not ip:
                continue
            try:
                reports[ip] = future.result()
            except Exception:
                reports[ip] = None


def _collect_reports(request, deps, lookups):
    live = request.eligible_ips[: request.vt_lookup_budget]
    cache_only = request.eligible_ips[request.vt_lookup_budget :]
    lookups.live = set(live)
    lookups.cache_only = set(cache_only)
    reports = lookups.reports

    # Process the tail first. Older providers rejecting cache_only must never
    # receive a live retry for addresses outside the budget.
    for ip in cache_only:
        try:
            reports[ip] = deps.report_provider()(ip, cache_only=True)
        except Exception:
            reports[ip] = None

    if request.vt_workers > 1 and len(live) > 1:
        try:
            _lookup_parallel(live, request.vt_workers, deps, reports)
            return
        except Exception:
            # Preserve completed results, including failures, on pool failure.
            pass
    for ip in live:
        if ip not in reports:
            try:
                reports[ip] = deps.report_provider()(ip)
            except Exception:
                reports[ip] = None


def _classify_csp(as_owner):
    owner_txt = str(as_owner or '').strip()
    ltxt = owner_txt.lower()
    if not ltxt:
        return {'csp': 'other', 'csp_label': 'Other/Unknown', 'csp_major': False}

    csp_rules = [
        ('amazon', 'Amazon AWS', True, ('amazon', 'amazon.com', 'aws')),
        ('google', 'Google Cloud', True, ('google', 'gcp', 'google cloud')),
        ('microsoft', 'Microsoft Azure', True, ('microsoft', 'azure')),
        ('cloudflare', 'Cloudflare', True, ('cloudflare',)),
        ('oracle', 'Oracle Cloud', True, ('oracle', 'oci')),
        ('alibaba', 'Alibaba Cloud', True, ('alibaba', 'aliyun')),
        ('tencent', 'Tencent Cloud', True, ('tencent',)),
        ('akamai', 'Akamai/Linode', False, ('akamai', 'linode')),
        ('digitalocean', 'DigitalOcean', False, ('digitalocean',)),
        ('ovh', 'OVHcloud', False, ('ovh', 'ovhcloud')),
    ]
    for csp_id, label, major, needles in csp_rules:
        if any(n in ltxt for n in needles):
            return {'csp': csp_id, 'csp_label': label, 'csp_major': bool(major)}
    return {'csp': 'other', 'csp_label': 'Other/Unknown', 'csp_major': False}


def _extract_vt_attrs(rep):
    if not isinstance(rep, dict):
        return {}
    raw = rep.get('raw')
    if not isinstance(raw, dict):
        return {}
    data = raw.get('data')
    if not isinstance(data, dict):
        return {}
    attrs = data.get('attributes')
    return attrs if isinstance(attrs, dict) else {}


def _normalize_hash(value):
    s = str(value or '').strip().lower()
    if not s:
        return ''
    return re.sub(r'[^0-9a-f]', '', s)


def _short_hash(value, head=10, tail=6):
    s = str(value or '').strip()
    if len(s) <= (head + tail + 2):
        return s or '-'
    return f'{s[:head]}..{s[-tail:]}'


def _ipv4_prefix24(ip):
    s = str(ip or '').strip()
    if ':' in s:
        return None
    parts = s.split('.')
    if len(parts) != 4:
        return None
    return f'{parts[0]}.{parts[1]}.{parts[2]}.0/24'


def _project_row(ip, scope, eligible, rep, source):
    asn = rep.get('asn') if isinstance(rep, dict) else None
    as_owner = rep.get('as_owner') if isinstance(rep, dict) else None
    country = rep.get('country') if isinstance(rep, dict) else None
    malicious = int(rep.get('malicious', 0) or 0) if isinstance(rep, dict) else 0
    suspicious = int(rep.get('suspicious', 0) or 0) if isinstance(rep, dict) else 0
    csp_info = _classify_csp(as_owner)

    return {
        'ip': ip,
        'scope': scope,
        'vt_eligible': eligible,
        'vt_source': source,
        'asn': str(asn) if asn is not None else '-',
        'as_owner': str(as_owner) if as_owner else '-',
        **csp_info,
        'country': str(country) if country else '-',
        'malicious': malicious,
        'suspicious': suspicious,
        'vt': {
            'asn': asn,
            'as_owner': as_owner,
            'country': country,
            'malicious': malicious,
            'suspicious': suspicious,
        }
        if isinstance(rep, dict)
        else None,
    }


@dataclass
class _Signals:
    enriched_count: int = 0
    positive_engine_rows: int = 0
    network: Counter = field(default_factory=Counter)
    prefix24: Counter = field(default_factory=Counter)
    jarm: Counter = field(default_factory=Counter)
    cert_sha256: Counter = field(default_factory=Counter)
    rdap_name: Counter = field(default_factory=Counter)
    rir: Counter = field(default_factory=Counter)
    vt_engine: Counter = field(default_factory=Counter)

    def observe(self, ip, attrs):
        self.enriched_count += 1
        network = str(attrs.get('network') or '').strip()
        jarm = _normalize_hash(attrs.get('jarm'))
        cert_sha256 = ''
        cert_obj = attrs.get('last_https_certificate')
        if isinstance(cert_obj, dict):
            cert_sha256 = _normalize_hash(cert_obj.get('thumbprint_sha256'))
        rir = str(attrs.get('regional_internet_registry') or '').strip().upper()
        rdap = attrs.get('rdap')
        rdap_name = ''
        if isinstance(rdap, dict):
            rdap_name = str(rdap.get('name') or '').strip()
        p24 = _ipv4_prefix24(ip)
        if p24:
            self.prefix24[p24] += 1
        if network and network not in ('-', 'N/A'):
            self.network[network] += 1
        if jarm:
            self.jarm[jarm] += 1
        if cert_sha256:
            self.cert_sha256[cert_sha256] += 1
        if rdap_name and rdap_name not in ('-', 'N/A'):
            self.rdap_name[rdap_name] += 1
        if rir and rir not in ('-', 'N/A'):
            self.rir[rir] += 1

        lar = attrs.get('last_analysis_results')
        if isinstance(lar, dict):
            row_positive_engines = set()
            for eng_name, eng_obj in lar.items():
                if not isinstance(eng_obj, dict):
                    continue
                cat = str(eng_obj.get('category') or '').strip().lower()
                if cat in ('malicious', 'suspicious'):
                    eng_key = str(eng_name or '').strip()
                    if eng_key:
                        row_positive_engines.add(eng_key)
            if row_positive_engines:
                self.positive_engine_rows += 1
                self.vt_engine.update(row_positive_engines)

    def characteristics(self):
        return {
            'vt_enriched_count': self.enriched_count,
            'network': _top_signal(self.network),
            'prefix24': _top_signal(self.prefix24),
            'jarm': _top_signal(self.jarm, shorten=True),
            'cert_sha256': _top_signal(self.cert_sha256, shorten=True),
            'rdap_name': _top_signal(self.rdap_name),
            'rir': _top_signal(self.rir),
            'vt_engine': {**_top_signal(self.vt_engine), 'rows': self.positive_engine_rows},
        }


def _top_signal(counter, *, shorten=False):
    # Signal ties use the lexicographically greatest key, unlike ASN hints.
    value, count = max(counter.items(), key=lambda item: (item[1], item[0]), default=(None, 0))
    if value and shorten:
        value = _short_hash(value)
    return {'value': value, 'count': count}


@dataclass
class _Groups:
    by_as: dict = field(default_factory=dict)
    by_country: dict = field(default_factory=dict)
    by_as_country: dict = field(default_factory=dict)
    by_csp: dict = field(default_factory=dict)

    def observe(self, row):
        vt = row['vt']
        asn = str(vt['asn']) if vt['asn'] is not None else 'N/A'
        owner = str(vt['as_owner']) if vt['as_owner'] else '-'
        country = str(vt['country']) if vt['country'] else 'N/A'
        csp = {key: row[key] for key in ('csp', 'csp_label', 'csp_major')}
        counts = {'ip_count': 0, 'malicious_ips': 0, 'suspicious_ips': 0}

        as_group = self.by_as.setdefault(
            f'{asn}|{owner}',
            {
                'asn': asn,
                'as_owner': owner,
                **csp,
                **counts,
                'countries': set(),
            },
        )
        country_group = self.by_country.setdefault(
            country,
            {
                'country': country,
                **counts,
                'asns': set(),
            },
        )
        pair_group = self.by_as_country.setdefault(
            f'{asn}|{country}|{owner}',
            {
                'asn': asn,
                'country': country,
                'as_owner': owner,
                **csp,
                **counts,
            },
        )
        csp_group = self.by_csp.setdefault(
            row['csp'],
            {
                **csp,
                **counts,
                'asns': set(),
                'countries': set(),
            },
        )
        for group in (as_group, country_group, pair_group, csp_group):
            group['ip_count'] += 1
            if row['malicious'] > 0:
                group['malicious_ips'] += 1
            if row['suspicious'] > 0:
                group['suspicious_ips'] += 1
        as_group['countries'].add(country)
        country_group['asns'].add(asn)
        csp_group['asns'].add(asn)
        csp_group['countries'].add(country)

    def summaries(self):
        as_summary = [{**v, 'countries': sorted(v['countries'])} for v in self.by_as.values()]
        as_summary.sort(key=lambda x: (-x['ip_count'], -x['malicious_ips'], x['asn']))

        country_summary = []
        for entry in self.by_country.values():
            item = entry.copy()
            item['asn_count'] = len(item.pop('asns'))
            country_summary.append(item)
        country_summary.sort(key=lambda x: (-x['ip_count'], -x['malicious_ips'], x['country']))

        as_country_summary = list(self.by_as_country.values())
        as_country_summary.sort(key=lambda x: (-x['ip_count'], -x['malicious_ips'], x['asn'], x['country']))

        csp_summary = []
        for entry in self.by_csp.values():
            item = entry.copy()
            item['asn_count'] = len(item.pop('asns'))
            item['country_count'] = len(item.pop('countries'))
            csp_summary.append(item)
        csp_summary.sort(key=lambda x: (-x['ip_count'], -x['malicious_ips'], not x['csp_major'], x['csp_label']))
        return as_summary, country_summary, as_country_summary, csp_summary


@dataclass
class _Profile:
    rows: list = field(default_factory=list)
    missing_count: int = 0
    groups: _Groups = field(default_factory=_Groups)
    signals: _Signals = field(default_factory=_Signals)


def _profile_rows(request, lookups):
    profile = _Profile()
    for ip, (scope, eligible) in request.scopes.items():
        report = lookups.reports.get(ip)
        if lookups.enabled and eligible and not isinstance(report, dict):
            profile.missing_count += 1
        source = lookups.source(ip, eligible, report)
        row = _project_row(ip, scope, eligible, report, source)
        profile.rows.append(row)
        if isinstance(report, dict):
            profile.signals.observe(ip, _extract_vt_attrs(report))
            profile.groups.observe(row)
    return profile


def _add_hint(hints, level, title, detail, signal=None):
    item = {'level': level, 'title': title, 'detail': detail}
    if signal:
        item['signal'] = signal
    hints.append(item)


def _add_infrastructure_hints(hints, known_rows, csp_summary):
    known_n = len(known_rows)
    as_counter = {}
    country_counter = {}
    mal_n = 0
    susp_n = 0
    for r in known_rows:
        asn = r.get('asn')
        country = r.get('country')
        if asn and asn not in ('-', 'N/A'):
            as_counter[asn] = as_counter.get(asn, 0) + 1
        if country and country not in ('-', 'N/A'):
            country_counter[country] = country_counter.get(country, 0) + 1
        if int(r.get('malicious', 0) or 0) > 0:
            mal_n += 1
        if int(r.get('suspicious', 0) or 0) > 0:
            susp_n += 1

    if as_counter:
        top_asn, top_as_count = max(as_counter.items(), key=lambda kv: kv[1])
        top_as_ratio = top_as_count / known_n
        if top_as_ratio >= 0.60:
            _add_hint(
                hints, 'high', 'AS Concentration', f'Top ASN {top_asn} accounts for {top_as_ratio:.0%} of enriched IPs.'
            )
        elif top_as_ratio <= 0.25 and len(as_counter) >= 4:
            _add_hint(hints, 'mid', 'AS Distribution', f'IPs are distributed across many ASNs ({len(as_counter)}).')

    if country_counter:
        top_country, top_country_count = max(country_counter.items(), key=lambda kv: kv[1])
        top_country_ratio = top_country_count / known_n
        if top_country_ratio >= 0.60:
            _add_hint(
                hints,
                'mid',
                'Country Concentration',
                f'Top country {top_country} accounts for {top_country_ratio:.0%} of enriched IPs.',
            )
        if len(country_counter) >= 5 and (len(country_counter) / known_n) >= 0.35:
            _add_hint(hints, 'mid', 'Multi-country Spread', f'IPs span many countries ({len(country_counter)}).')

    mal_ratio = mal_n / known_n
    if mal_ratio >= 0.30:
        _add_hint(hints, 'high', 'High Malicious Ratio', f'{mal_ratio:.0%} of enriched IPs have malicious detections.')
    elif mal_n > 0:
        _add_hint(hints, 'mid', 'Malicious Presence', f'{mal_n}/{known_n} enriched IPs have malicious detections.')
    elif susp_n > 0:
        _add_hint(hints, 'mid', 'Suspicious Presence', f'{susp_n}/{known_n} enriched IPs have suspicious detections.')

    as_diversity = len(as_counter) / known_n
    if as_diversity >= 0.70:
        _add_hint(
            hints,
            'mid',
            'High AS Diversity',
            f'AS diversity ratio is {as_diversity:.0%}, suggesting distributed infrastructure.',
        )

    major_csp_entries = [x for x in csp_summary if x.get('csp_major')]
    if major_csp_entries:
        major_total = sum(int(x.get('ip_count', 0) or 0) for x in major_csp_entries)
        major_ratio = major_total / known_n
        if major_ratio >= 0.40:
            _add_hint(
                hints,
                'warn',
                'Major CSP Footprint',
                f'{major_total}/{known_n} enriched IPs are on major CSP infrastructure. Scope blocking carefully.',
                signal='csp_major',
            )
        else:
            _add_hint(
                hints,
                'info',
                'CSP Footprint',
                f'{major_total}/{known_n} enriched IPs map to major CSP providers.',
                signal='csp_major',
            )


def _signal_pair(signal):
    return signal['value'], signal['count']


def _add_signal_hints(hints, characteristics, valid_count):
    vt_attrs_count = characteristics['vt_enriched_count']
    positive_engine_rows = characteristics['vt_engine']['rows']
    top_network, top_network_count = _signal_pair(characteristics['network'])
    if top_network and top_network_count >= 3:
        top_network_ratio = top_network_count / max(1, vt_attrs_count)
        if top_network_ratio >= 0.50:
            _add_hint(
                hints,
                'high',
                'Network Block Concentration',
                f'{top_network_count}/{vt_attrs_count} VT-enriched IPs share network {top_network}.',
                signal='network',
            )
        else:
            _add_hint(
                hints,
                'mid',
                'Shared Network Block',
                f'{top_network_count}/{vt_attrs_count} VT-enriched IPs share network {top_network}.',
                signal='network',
            )

    top_p24, top_p24_count = _signal_pair(characteristics['prefix24'])
    if top_p24 and top_p24_count >= 3:
        p24_ratio = top_p24_count / max(1, valid_count)
        if p24_ratio >= 0.35:
            _add_hint(
                hints,
                'mid',
                'Prefix Reuse',
                f'{top_p24_count}/{valid_count} valid IPs fall in {top_p24}.',
                signal='prefix24',
            )

    top_jarm, top_jarm_count = _signal_pair(characteristics['jarm'])
    if top_jarm and top_jarm_count >= 3:
        _add_hint(hints, 'high', 'TLS Fingerprint Reuse', f'{top_jarm_count} IPs share JARM {top_jarm}.', signal='jarm')
    elif top_jarm and top_jarm_count == 2:
        _add_hint(hints, 'mid', 'TLS Fingerprint Reuse', f'2 IPs share JARM {top_jarm}.', signal='jarm')

    top_cert, top_cert_count = _signal_pair(characteristics['cert_sha256'])
    if top_cert and top_cert_count >= 2:
        level = 'high' if top_cert_count >= 3 else 'mid'
        _add_hint(
            hints,
            level,
            'Certificate Reuse',
            f'{top_cert_count} IPs share certificate SHA256 {top_cert}.',
            signal='cert_sha256',
        )

    top_rdap_name, top_rdap_count = _signal_pair(characteristics['rdap_name'])
    if top_rdap_name and top_rdap_count >= 3:
        _add_hint(
            hints,
            'mid',
            'Shared RDAP Entity',
            f'{top_rdap_count} IPs map to RDAP name "{top_rdap_name}".',
            signal='rdap_name',
        )

    top_rir, top_rir_count = _signal_pair(characteristics['rir'])
    if top_rir and top_rir_count >= 4:
        rir_ratio = top_rir_count / max(1, vt_attrs_count)
        if rir_ratio >= 0.70:
            _add_hint(
                hints,
                'mid',
                'RIR Concentration',
                f'{top_rir_count}/{vt_attrs_count} VT-enriched IPs are in {top_rir}.',
                signal='rir',
            )

    top_engine, top_engine_count = _signal_pair(characteristics['vt_engine'])
    if top_engine and positive_engine_rows >= 3:
        engine_ratio = top_engine_count / max(1, positive_engine_rows)
        if engine_ratio >= 0.50:
            _add_hint(
                hints,
                'info',
                'Detector Consensus',
                f'Engine "{top_engine}" flags {top_engine_count}/{positive_engine_rows} positive-engine IPs.',
                signal='vt_engine',
            )


def _analysis_hints(request, lookups, profile, characteristics, csp_summary):
    hints = []
    valid_count = len(profile.rows)
    if not valid_count:
        _add_hint(hints, 'high', 'No Valid IP', 'All submitted values are invalid IP format.')
        return hints

    if not request.include_vt:
        _add_hint(hints, 'info', 'VT Disabled', 'AS/Country enrichment is disabled by request.')
    elif lookups.unavailable:
        _add_hint(hints, 'warn', 'VT Unavailable', 'VT lookup module is not available in this runtime.')
    elif profile.missing_count == valid_count:
        _add_hint(hints, 'warn', 'No VT Coverage', 'No VT context was returned for submitted valid IPs.')

    known_rows = [row for row in profile.rows if row['asn'] not in ('-', 'N/A') or row['country'] not in ('-', 'N/A')]
    if known_rows:
        _add_infrastructure_hints(hints, known_rows, csp_summary)
    elif request.include_vt and not lookups.unavailable:
        _add_hint(hints, 'warn', 'Limited Context', 'No ASN/Country fields available to profile infrastructure.')
    if profile.signals.enriched_count:
        _add_signal_hints(hints, characteristics, valid_count)
    if lookups.cache_only:
        _add_hint(
            hints,
            'warn',
            'VT Lookup Budget Applied',
            f'Live VT lookups were limited to {request.vt_lookup_budget}; remaining IPs were processed in cache-only mode.',
        )
    return hints


def _build_response(request, lookups, profile):
    as_summary, country_summary, as_country_summary, csp_summary = profile.groups.summaries()
    characteristics = profile.signals.characteristics()
    hints = _analysis_hints(request, lookups, profile, characteristics, csp_summary)
    rows = profile.rows
    rows_total = len(rows)
    shown_rows = rows[: request.row_limit]
    rows_truncated = rows_total > len(shown_rows)
    if rows_truncated:
        _add_hint(
            hints,
            'info',
            'UI Row Limit Applied',
            f'Per-IP details are limited to {len(shown_rows)} rows for UI performance.',
        )

    as_summary_total = len(as_summary)
    country_summary_total = len(country_summary)
    as_country_summary_total = len(as_country_summary)

    shown_as_summary = as_summary[:AS_SUMMARY_LIMIT]
    shown_country_summary = country_summary[:COUNTRY_SUMMARY_LIMIT]
    shown_as_country_summary = as_country_summary[:AS_COUNTRY_SUMMARY_LIMIT]

    if as_summary_total > len(shown_as_summary):
        _add_hint(
            hints, 'info', 'AS Summary Limited', f'AS summary output is limited to top {len(shown_as_summary)} rows.'
        )
    if country_summary_total > len(shown_country_summary):
        _add_hint(
            hints,
            'info',
            'Country Summary Limited',
            f'Country summary output is limited to top {len(shown_country_summary)} rows.',
        )
    if as_country_summary_total > len(shown_as_country_summary):
        _add_hint(
            hints,
            'info',
            'AS×Country Summary Limited',
            f'AS×Country summary output is limited to top {len(shown_as_country_summary)} rows.',
        )

    return {
        'submitted_count': request.submitted_count,
        'unique_input_count': request.unique_input_count,
        'valid_count': len(request.scopes),
        'invalid_count': len(request.invalid_inputs),
        'invalid_inputs': request.invalid_inputs[:200],
        'include_vt': request.include_vt,
        'vt_enabled': lookups.enabled,
        'vt_missing_count': profile.missing_count,
        'vt_lookup_budget': request.vt_lookup_budget,
        'vt_lookup_attempted': len(lookups.live),
        'vt_eligible_count': len(request.eligible_ips),
        'vt_skipped_non_global': len(request.scopes) - len(request.eligible_ips),
        'vt_workers': request.vt_workers,
        'ips_total_count': rows_total,
        'ips_displayed_count': len(shown_rows),
        'ips_truncated': rows_truncated,
        'row_limit': request.row_limit,
        'as_summary_total': as_summary_total,
        'as_summary_displayed_count': len(shown_as_summary),
        'as_summary_truncated': as_summary_total > len(shown_as_summary),
        'country_summary_total': country_summary_total,
        'country_summary_displayed_count': len(shown_country_summary),
        'country_summary_truncated': country_summary_total > len(shown_country_summary),
        'as_country_summary_total': as_country_summary_total,
        'as_country_summary_displayed_count': len(shown_as_country_summary),
        'as_country_summary_truncated': as_country_summary_total > len(shown_as_country_summary),
        'ips': shown_rows,
        'as_summary': shown_as_summary,
        'country_summary': shown_country_summary,
        'as_country_summary': shown_as_country_summary,
        'csp_summary': csp_summary,
        'characteristics': characteristics,
        'hints': hints,
    }


def analyze_ip_list(request: IPListRequest, deps: IPListDependencies) -> dict:
    """Enrich and profile the full input before limiting any presentation rows."""
    lookups = _Lookups(
        enabled=bool(request.include_vt and deps.report_provider()),
        unavailable=request.include_vt and not deps.report_provider(),
    )
    if lookups.enabled:
        deps.begin_cache_batch()
    try:
        if lookups.enabled:
            _collect_reports(request, deps, lookups)
        profile = _profile_rows(request, lookups)
    finally:
        if lookups.enabled:
            deps.end_cache_batch(flush=True)
    return _build_response(request, lookups, profile)
