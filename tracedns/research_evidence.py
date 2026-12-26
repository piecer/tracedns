"""Pure, bounded comparison of source claims and retained provider snapshots."""
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from datetime import date
import ipaddress
import re


class Invalid(ValueError):
    def __init__(self, code, source='-', row=0):
        super().__init__(code, source, row)


# Only reviewed codes cross the publication boundary. A method is never a role.
TYPES = set('c2_relay c2 stun scanner_report connectivity_check c2_tor'.split())
ROLES = set('''c2 c2_dns_txt delivery c2_ens_txt c2_ens director c2_loader dropper c2_dns_decoy
    c2_real c2_fallback c2_director datacenter_pool staging_http mesh_peer mining_proxy payload_delivery
    badbox-c2-t1 payload c2_table_entry_0 c2_table_entry_1 c2_table_entry_2 staging relay_director c2_parent
    xc-portal badbox-c2-a1 badbox-c2-pdns distribution panel ssh report relay_broker loader staging_nc
    c2-middle badbox-loader badbox-proxy-relay payload_distribution c2_go staging+c2'''.split())
ALIASES = {
    'dns resolver (custom)': 'resolver', 'stun server': 'stun', 'c2 resolution': 'c2_resolution',
    'c2 resolution + embedded': 'c2_resolution_embedded', 'embedded in binary': 'embedded',
    'c2 (active)': 'c2_active', 'c2 (hardcoded fallback)': 'c2_hardcoded_fallback',
    **{f'adb staging ({v})': 'adb_staging_' + v.replace(' ', '_') for v in
       ('primary', 'secondary', 'inactive', 'apk', 'elf', 'fallback', 'apk fallback', 'elf fallback')},
}
METHODS = set('''tls-relay-6000 dns_then_tcp xor_encoded_dns_a doh_rc4 dns_txt dns_then_http dns tls-director
    opennic dns_a http-getdomainlist http-xc-portal http http-dexloader ens_xor sns_txt badbox-a1-config
    badbox-t1-cpc operator_infra ens_txt connectivity_check nc_shell_c2 dns_xtea ens_text_record relay_director
    http_loader_c2 relay_broker hardcoded_encrypted ens_plaintext scan_reportback http-cpc-activate
    http-dexdescriptor tor http_delivery https-regdev'''.split())
STATUSES = set('''active unknown inactive nxdomain down degraded decoy sinkholed unconfirmed dead parked
    intermittent observed'''.split())
REVISION = 'added changed unchanged not_listed unmatched_input not_compared'.split()
MATCH = 'endpoint_match ip_only name_only raw_only insufficient_evidence not_in_snapshot not_compared'.split()


@dataclass(frozen=True)
class Claim:
    public: dict
    key: tuple
    version: tuple


def domain(text):
    if text.endswith('.'):
        text = text[:-1]
    if not text.isascii() or len(text) > 253 or '.' not in text:
        return None
    if not all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', label)
               for label in text.split('.')):
        return None
    return text.lower()


def address(text):
    if not isinstance(text, str) or '%' in text:
        raise ValueError
    return str(ipaddress.ip_address(text))


def parse_ports(text):
    if not text:
        return 'absent', []
    if not re.fullmatch(r'[0-9,\s]+', text):
        if ',' in text or re.fullmatch(r'[+-]\d+|\d+\.\d+', text):
            raise ValueError
        return 'description', []
    parts = [part.strip() for part in text.split(',')]
    if len(parts) > 16 or any(not part.isdigit() or not 1 <= int(part) <= 65535 for part in parts):
        raise ValueError
    return 'numeric', sorted(set(map(int, parts)))


def normalize(raw, source, line):
    family, _, name = source.split('/')
    kind = {'domains.csv': 'domain', 'ips.csv': 'ip', 'relays.csv': 'relay'}[name]
    issue = value = label = None
    if kind == 'domain':
        text = raw['domain'].strip()
        if not text or re.fullmatch(r'\[[^\]]+\](?:\..*)?', text):
            issue = 'masked' if text else 'empty_domain'
        elif (value := domain(text)) is None:
            raise Invalid('domain', source, line)
    else:
        if not raw['ip'].strip():
            issue = 'empty_ip'
        elif raw['ip'].strip().lower() in ('[masked]', '[redacted]'):
            issue = 'masked'
        else:
            try:
                value = address(raw['ip'].strip())
            except ValueError:
                raise Invalid('ip', source, line) from None
    if kind == 'relay':
        label = raw['label'].strip()
        if not re.fullmatch(r'[A-Za-z]?[0-9]{1,32}', label):
            raise Invalid('label', source, line)

    # Keep unrecognized tokens private but distinct. In particular a literal
    # status of 'unknown' is not the same claim as an unrecognized status.
    private = {}

    def code(field, known):
        nonlocal issue
        token = raw.get(field, '').strip().lower()
        if field == 'role' and token in ALIASES:
            return ALIASES[token]
        if field == 'role' and re.fullmatch(r'c2 \(hardcoded; unresponsive [0-9]{4}-[0-9]{2}-[0-9]{2}\)', token):
            return 'c2_hardcoded_unresponsive'
        if token and token not in known:
            issue = issue or 'unknown_code'
            private[field] = token
            return 'unknown'
        return token or None

    role = code('type', TYPES) if 'type' in raw else code('role', ROLES)
    if kind == 'relay':
        role = 'relay'
    method = code('c2_method', METHODS)
    status = code('status', STATUSES)
    port = raw.get('port', '').strip()
    try:
        port_kind, ports = parse_ports(port)
    except ValueError:
        raise Invalid('port', source, line) from None
    date_kind = next((k for k in ('first_seen', 'observed', 'registered') if k in raw), None)
    stamp = raw.get(date_kind, '').strip() or None
    if stamp:
        try:
            if not re.fullmatch(r'[0-9]{4}-[0-9]{2}(-[0-9]{2})?', stamp):
                raise ValueError
            date.fromisoformat(stamp + '-01' if len(stamp) == 7 else stamp)
        except ValueError:
            raise Invalid('date', source, line) from None
    public = dict(family=family, source_file=source, row=line, kind=kind, value=value, role=role,
                  method=method, port_kind=port_kind, ports=ports, date_kind=date_kind, date=stamp,
                  status=status, label=label, issue=issue)
    key = (family, source, kind, value, label, role, method, port_kind,
           private.get('role'), private.get('type'), private.get('c2_method'),
           raw['port'] if port_kind == 'description' else tuple(ports))
    return Claim(public, key, ((status, private.get('status')), date_kind, stamp))


def exclusion(current, previous, baseline):
    if not baseline:
        return 'no_baseline'
    if current is None or previous is None:
        return 'file_missing'
    if not current or not previous:
        return 'header_only'
    if not all(any(c.public['value'] for c in group) for group in (current, previous)):
        return 'no_usable_rows'
    return None


def pair(current, previous):
    # First consume exact occurrences. Then rebuild queues in original source
    # order: grouping residuals by status would change which occurrence pairs.
    exact, remaining = defaultdict(deque), defaultdict(deque)
    used, paired = set(), {}
    for i, old in enumerate(previous):
        if old.public['value']:
            exact[old.key, old.version].append(i)
    for i, item in enumerate(current):
        if queue := exact.get((item.key, item.version)):
            paired[i] = queue.popleft()
            used.add(paired[i])
    for i, old in enumerate(previous):
        if i not in used and old.public['value']:
            remaining[old.key].append(i)
    for i, item in enumerate(current):
        if i not in paired and remaining.get(item.key):
            paired[i] = remaining[item.key].popleft()
            used.add(paired[i])
    return paired, used


def comparisons(current, previous, reason):
    paired, used = ({}, set()) if reason else pair(current, previous)
    for side, items in [('current', current), ('previous', previous)]:
        for i, item in enumerate(items):
            if side == 'previous' and i in used:
                continue
            old = None
            if not item.public['value']:
                state = 'unmatched_input'
            elif reason:
                state = 'not_compared'
            elif side == 'previous':
                state = 'not_listed'
            elif i not in paired:
                state = 'added'
            else:
                old = previous[paired[i]]
                state = 'unchanged' if item.version == old.version else 'changed'
            refs = {f'previous_{k}': old.public[k] if old else None for k in ('row', 'status', 'date', 'date_kind')}
            issue = item.public['issue'] or (old.public['issue'] if old else None)
            status_changed = item.version[0] != old.version[0] if old else None
            yield dict(item.public, **refs, issue=issue, side=side, revision_state=state, status_changed=status_changed)


def counts(rows, field, codes):
    totals = Counter(row[field] for row in rows)
    return {key: totals[key] for key in codes}


RECORDS = set('A AAAA CNAME MX NS SRV CAA TXT SOA ENS SNS DHT RPC'.split())
RAW_FIELDS = {'raw_a_values', 'raw_a_ts', 'raw_a_omitted', 'raw_a_count'}


def require(condition):
    if not condition:
        raise Invalid('results')


def timestamp(value):
    require(value is None or (type(value) is int and 0 <= value <= 253402300799))
    return value


def strings(values):
    require(isinstance(values, list) and all(isinstance(v, str) and v.strip() for v in values))
    return values


def raw_coverage(item, kind, coverage):
    decoder = item.get('a_decode', '')
    require(isinstance(decoder, str))
    transformed = kind == 'A' and decoder.strip().lower() not in ('', 'none')
    if not RAW_FIELDS.intersection(item):
        if transformed:
            coverage['legacy_missing'] += 1
        return []
    require(transformed)
    omitted = item.get('raw_a_omitted', False)
    require(type(omitted) is bool and omitted != ('raw_a_values' in item))
    timestamp(item.get('raw_a_ts'))
    values = [] if omitted else strings(item['raw_a_values'])
    require(len(values) <= 256)
    if omitted or 'raw_a_count' in item:
        count = item.get('raw_a_count')
        require(type(count) is int and (count > 256 if omitted else count == len(values)))
    coverage['omitted_limit' if omitted else 'complete'] += 1
    if not omitted and not values:
        coverage['empty'] += 1
    return values


def endpoint(text):
    match = re.fullmatch(r'(?:\[([0-9a-fA-F:.]+)\]|([0-9.]+)):([0-9]{1,5})', text)
    if match is None:
        raise Invalid('results')
    ip, port = address(match[1] or match[2]), int(match[3])
    require(1 <= port <= 65535 and (':' in ip) == bool(match[1]))
    return ip, port


def target_name(target, kind):
    # Runtime ENS/SNS identifiers may carry a text key and resolver suffix.
    # Only compare their name; RPC/DHT labels need not be names at all.
    if kind in ('RPC', 'DHT'):
        return None
    if kind in ('A', 'AAAA', 'TXT'):
        name, marker, suffix = target.partition(f' [DNS:{kind}:')
        if marker and re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,31}\]', suffix):
            target = name
    if kind in ('ENS', 'SNS'):
        name, marker, suffix = target.partition(f' [{kind}:')
        if marker and suffix.endswith(']') and len(suffix) > 1:
            target = name  # the opaque text key may itself contain brackets
    return domain(target)


class SnapshotIndex:
    def __init__(self, doc):
        self.snapshots = self.items = 0
        self.coverage = dict(complete=0, empty=0, legacy_missing=0, omitted_limit=0)
        self.names, self.ips, self.raw, self.endpoints = {}, {}, {}, {}
        require(isinstance(doc, dict) and doc.keys() == {'results', 'results_agg', 'domain_meta'})
        require(all(isinstance(group, dict) and all(isinstance(v, dict) for v in group.values())
                    for group in doc.values()))
        require(doc['results'].keys() == doc['results_agg'].keys())
        for target, providers in doc['results'].items():
            require(target.strip())
            aggregate = doc['results_agg'][target]
            require(aggregate.get('servers') == sorted(providers)
                    and type(aggregate.get('server_count')) is int and aggregate['server_count'] == len(providers))
            for server, item in providers.items():
                require(server.strip() and isinstance(item, dict))
                self.add(target, item)

    @staticmethod
    def record(table, key, ts, mask=None):
        count, latest = table.get(key, (0, None))
        if ts is not None and (latest is None or ts > latest):
            latest = ts
        table[key] = (count + 1 if mask is None else count | mask, latest)

    def add(self, target, item):
        self.snapshots += 1
        if self.snapshots > 10000:
            raise Invalid('snapshot_limit')
        kind = item.get('type')
        require(isinstance(kind, str) and kind in RECORDS)
        ts = timestamp(item.get('ts'))
        values = strings(item.get('values'))
        decoded = strings(item.get('decoded_ips'))
        endpoints = strings(item.get('decoded_endpoints'))
        raw = raw_coverage(item, kind, self.coverage)
        if kind not in ('A', 'AAAA'):
            values = []
        self.items += 1 + len(values) + len(decoded) + len(endpoints) + len(raw)
        if self.items > 50000:
            raise Invalid('item_limit')
        name = target_name(target, kind)
        if name:
            self.record(self.names, name, ts)
        ips = {address(v) for v in values}
        require(all((':' in ip) == (kind == 'AAAA') for ip in ips))
        ips.update(address(v) for v in decoded)
        for pair in {endpoint(v) for v in endpoints}:
            ips.add(pair[0])
            # A bit per provider snapshot makes multi-port unions exact without
            # traversing matching providers for each input row.
            self.record(self.endpoints, pair, ts, 1 << (self.snapshots - 1))
        for ip in ips:
            self.record(self.ips, ip, ts)
        for ip in {address(v) for v in raw}:
            require(':' not in ip)
            self.record(self.raw, ip, item.get('raw_a_ts'))

    def match(self, row):
        value = row['value']
        if not value or value.endswith('.onion'):
            return
        row['match_state'] = 'not_in_snapshot'
        if row['kind'] == 'domain':
            if value in self.names:
                row['match_state'] = 'name_only'
                row['snapshot_count'], row['snapshot_ts'] = self.names[value]
            return
        mask, times = 0, []
        for port in row['ports']:
            if result := self.endpoints.get((value, port)):
                mask |= result[0]
                row['matched_ports'].append(port)
                if result[1] is not None:
                    times.append(result[1])
        if mask:
            row.update(match_state='endpoint_match', snapshot_count=mask.bit_count(), snapshot_ts=max(times, default=None))
        elif value in self.ips or value in self.raw:
            row['match_state'] = 'ip_only' if value in self.ips else 'raw_only'
            row['snapshot_count'], row['snapshot_ts'] = self.ips.get(value) or self.raw[value]
        elif self.coverage['legacy_missing'] or self.coverage['omitted_limit']:
            row['match_state'] = 'insufficient_evidence'


def compare(current, previous, revision, baseline, index=None):
    files, rows = [], []
    for source in sorted(current.keys() | previous.keys()):
        digest, new = current.get(source, (None, None))
        old_digest, old = previous.get(source, (None, None))
        reason = exclusion(new, old, baseline is not None)
        files.append(dict(source_file=source, current_sha256=digest, previous_sha256=old_digest, reason=reason,
                          current_rows=len(new) if new is not None else None,
                          previous_rows=len(old) if old is not None else None))
        rows.extend(comparisons(new or [], old or [], reason))
    for row in rows:
        row.update(match_state='not_compared', snapshot_ts=None, snapshot_count=0, matched_ports=[])
        if index:
            index.match(row)
    compared = sum(f['reason'] is None for f in files)
    states = counts(rows, 'revision_state', REVISION)
    changes = sum(states[k] for k in ('added', 'changed', 'not_listed')) if compared else None
    summary = dict(compared_files=compared, changes=changes, revision_states=states,
                   match_states=counts(rows, 'match_state', MATCH),
                   issues=counts(rows, 'issue', ['empty_ip', 'empty_domain', 'masked', 'unknown_code']))
    return dict(version='research-evidence/v1', current=revision, previous=baseline, files=files, rows=rows,
                snapshots=index.snapshots if index else None, raw_coverage=index.coverage if index else None,
                summary=summary)
