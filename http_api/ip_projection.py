"""Pure current/history snapshot projection; cache and locks stay with callers."""
from collections import defaultdict
import ipaddress


_DECODER_FIELDS = {
    'TXT': 'txt_decode',
    'A': 'a_decode',
    'ENS': 'ens_decode',
    'SNS': 'sns_decode',
    'RPC': 'rpc_profile',
}


def _new_entry():
    return {
        'domains': set(),
        'record_types': set(),
        'decoders': set(),
        'change_timestamps': set(),
        'count': 0,
        'last_ts': 0,
    }


def history_ip_fields(event):
    """Yield managed fields in observation order with each side's own provenance."""
    if 'new' in event or 'old' in event:
        sources = (event.get('new'), event.get('old'))
    elif 'values' in event:
        sources = (event,)
    else:
        return
    for source in sources:
        if not isinstance(source, dict):
            continue
        kind = source.get('type') or event.get('type', 'A')
        if kind == 'A':
            yield source, kind, 'values'
        if kind in ('TXT', 'A', 'ENS', 'SNS', 'DHT', 'RPC'):
            yield source, kind, 'decoded_ips'


def ip_window(rows, offset, limit, cutoff):
    """Count matching cached IPs but keep only the requested row references."""
    end = offset + limit
    if cutoff is None:
        return rows[offset:end], len(rows)
    window = []
    total = 0
    for row in rows:
        if row.get('last_ts', 0) >= cutoff:
            if offset <= total < end:
                window.append(row)
            total += 1
    return window, total


def project_ip_rows(current_snapshot, history_snapshot):
    ip_map = defaultdict(_new_entry)

    def observe(ip, domain, ts, source, record_type=None):
        entry = ip_map[ip]
        entry['domains'].add(domain)
        entry['count'] += 1
        entry['last_ts'] = max(entry['last_ts'], ts)
        if not isinstance(source, dict):
            source = {}
        rtype = str(record_type or source.get('type') or '').strip().upper()
        if rtype:
            entry['record_types'].add(rtype)
        decoder_field = _DECODER_FIELDS.get(rtype)
        decoder = str(source.get(decoder_field) or '').strip() if decoder_field else ''
        if decoder and decoder.lower() != 'none':
            entry['decoders'].add(f'{rtype}:{decoder}')

    for domain, servers in current_snapshot.items():
        for _, info in servers.items():
            ts = info.get('ts', 0)
            if info.get('type') == 'A':
                for ip in info.get('values', []):
                    observe(ip, domain, ts, info, 'A')
            for ip in info.get('decoded_ips', []):
                observe(ip, domain, ts, info)

    for domain, hist_obj in history_snapshot.items():
        events = hist_obj.get('events', []) if isinstance(hist_obj, dict) else []
        for ev in events:
            ts = ev.get('ts', 0)
            # Legacy flat events are observations, not change timestamps.
            changed_ips = set() if 'new' in ev or 'old' in ev else None
            for source, rtype, field in history_ip_fields(ev):
                for ip in source.get(field) or ():
                    observe(ip, domain, ts, source, rtype)
                    if changed_ips is not None:
                        changed_ips.add(ip)
            if changed_ips is not None and int(ts or 0) > 0:
                for ip in changed_ips:
                    ip_map[ip]['change_timestamps'].add(int(ts))

    rows = []
    for ip, v in ip_map.items():
        valid = True
        try:
            ipaddress.ip_address(ip)
        except Exception:
            valid = False
        rows.append({
            'ip': ip,
            'domains': sorted(v['domains']),
            'record_types': sorted(v['record_types']),
            'decoders': sorted(v['decoders']),
            'change_timestamps': sorted(v['change_timestamps'], reverse=True)[:16],
            'count': v['count'],
            'last_ts': v['last_ts'],
            'valid': valid,
        })
    rows.sort(key=lambda x: (-x['count'], -x['last_ts']))
    return rows
