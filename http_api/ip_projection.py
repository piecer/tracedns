"""Pure current/history snapshot projection; cache and locks stay with callers."""

def project_ip_rows(current_snapshot, history_snapshot):
    ip_map = {}
    def _ip_entry(ip):
        return ip_map.setdefault(ip, {
            'domains': set(),
            'record_types': set(),
            'decoders': set(),
            'change_timestamps': set(),
            'count': 0,
            'last_ts': 0,
        })
    def _add_dns_provenance(entry, source, record_type=None):
        if not isinstance(source, dict):
            source = {}
        rtype = str(record_type or source.get('type') or '').strip().upper()
        if rtype:
            entry['record_types'].add(rtype)
        decoder_field = {
            'TXT': 'txt_decode',
            'A': 'a_decode',
            'ENS': 'ens_decode',
            'SNS': 'sns_decode',
            'RPC': 'rpc_profile',
        }.get(rtype)
        decoder = str(source.get(decoder_field) or '').strip() if decoder_field else ''
        if decoder and decoder.lower() != 'none':
            entry['decoders'].add(f'{rtype}:{decoder}')
    for d, m in current_snapshot.items():
        for _srv, info in m.items():
            for ip in info.get('values', []) if info.get('type') == 'A' else []:
                ent = _ip_entry(ip)
                ent['domains'].add(d)
                ent['count'] += 1
                ent['last_ts'] = max(ent['last_ts'], info.get('ts', 0))
                _add_dns_provenance(ent, {}, 'A')
            for ip in info.get('decoded_ips', []):
                ent = _ip_entry(ip)
                ent['domains'].add(d)
                ent['count'] += 1
                ent['last_ts'] = max(ent['last_ts'], info.get('ts', 0))
                _add_dns_provenance(ent, info)
    for d, hist_obj in history_snapshot.items():
        events = hist_obj.get('events', []) if isinstance(hist_obj, dict) else []
        for ev in events:
            ts = ev.get('ts', 0)
            if 'new' in ev or 'old' in ev:
                changed_ips = set()
                for side in ('new', 'old'):
                    side_obj = ev.get(side, {})
                    for ip in side_obj.get('values', []) if ev.get('type', 'A') == 'A' else []:
                        changed_ips.add(ip)
                        ent = _ip_entry(ip)
                        ent['domains'].add(d)
                        ent['count'] += 1
                        ent['last_ts'] = max(ent['last_ts'], ts)
                        _add_dns_provenance(ent, {}, ev.get('type', 'A'))
                    for ip in side_obj.get('decoded_ips', []) if ev.get('type', 'A') in ('TXT', 'A', 'ENS', 'SNS', 'DHT', 'RPC') else []:
                        changed_ips.add(ip)
                        ent = _ip_entry(ip)
                        ent['domains'].add(d)
                        ent['count'] += 1
                        ent['last_ts'] = max(ent['last_ts'], ts)
                        _add_dns_provenance(ent, side_obj, ev.get('type', 'A'))
                if int(ts or 0) > 0:
                    for ip in changed_ips:
                        _ip_entry(ip)['change_timestamps'].add(int(ts))
            elif 'values' in ev:
                if ev.get('type', 'A') == 'A':
                    for ip in ev.get('values', []):
                        ent = _ip_entry(ip)
                        ent['domains'].add(d)
                        ent['count'] += 1
                        ent['last_ts'] = max(ent['last_ts'], ts)
                        _add_dns_provenance(ent, {}, ev.get('type', 'A'))
                if ev.get('type', 'A') in ('TXT', 'A', 'ENS', 'SNS', 'DHT', 'RPC'):
                    for ip in ev.get('decoded_ips', []):
                        ent = _ip_entry(ip)
                        ent['domains'].add(d)
                        ent['count'] += 1
                        ent['last_ts'] = max(ent['last_ts'], ts)
                        _add_dns_provenance(ent, ev, ev.get('type', 'A'))
    rows = []
    for ip, v in ip_map.items():
        valid = True
        try:
            import ipaddress as _ip
            _ip.ip_address(ip)
        except Exception:
            valid = False
        rows.append({
            'ip': ip,
            'domains': sorted(list(v['domains'])),
            'record_types': sorted(list(v['record_types'])),
            'decoders': sorted(list(v['decoders'])),
            'change_timestamps': sorted(v['change_timestamps'], reverse=True)[:16],
            'count': v['count'],
            'last_ts': v['last_ts'],
            'valid': valid,
        })
    rows.sort(key=lambda x: (-x['count'], -x['last_ts']))
    return rows
