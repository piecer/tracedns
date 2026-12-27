from __future__ import annotations

from typing import Any, Dict
from copy import deepcopy
import hashlib
import re

from config_manager import domain_identity, normalize_domains
from ens_decoder import RECORD_METHOD, WATCH_METHOD, ens_options_signature, record_options
from models import raw_a_evidence
from monitor.ens_watch import valid_watch_attempt, valid_watch_evidence
from monitor.runtime_state import get_state_version, snapshot_results_inputs

from .context import HttpContext
from .utils import send_json, qs_bool


def handle_config(ctx: HttpContext, handler) -> None:
    from monitor.config_service import get_config_service
    send_json(handler, config_payload(get_config_service(ctx).snapshot()))


def _public_target(target):
    # Do not let redaction or form defaults turn an invalid saved profile
    # into an executable one on an unrelated full-list save.
    if isinstance(target, dict) and str(target.get('ens_decode')).strip() == RECORD_METHOD:
        try:
            record_options(target)
        except ValueError:
            return dict(target, ens_options={'invalid_record': True})
    return target


def _config_domain_rows(domains):
    """Expose one name per string, without migrating saved decoder options."""
    rows = []
    items = domains if isinstance(domains, list) else [domains]
    for item in items:
        if isinstance(item, str):
            rows.extend(target['name'] for target in normalize_domains(item))
        elif item is not None:
            rows.append(_public_target(item))
    return rows


def _domain_dates(domains, metadata):
    # These keys are identities (including e.g. _dmarc), not config fields.
    # Only expose dates for actual targets, never arbitrary private entries.
    result = {}
    if isinstance(metadata, dict) and metadata:
        for target in normalize_domains(domains):
            key = domain_identity(target)
            dates = metadata.get(key)
            if isinstance(dates, dict):
                result[key] = {field: dates[field] for field in ('created_at', 'updated_at')
                               if isinstance(dates.get(field), str)}
    return result


def config_payload(snapshot):
    """The existing HTTP projection, not the complete persistent bootstrap file."""
    from .settings_handlers import redacted_config
    domains = snapshot.get('domains', [])
    cfg = {
        'revision': snapshot.get('config_revision', 0),
        'domains': _config_domain_rows(domains),
        'servers': snapshot.get('servers', []),
        'interval': snapshot.get('interval'),
        'max_workers': snapshot.get('max_workers', 8),
        'ens_rpc_url': snapshot.get('ens_rpc_url', ''),
        'DEFAULT_SNS_PROXY_HOSTS': snapshot.get('DEFAULT_SNS_PROXY_HOSTS', snapshot.get('DEFAULT_SOLAR_PROXY_HOSTS', [])) or [],
    }
    if 'alerts' in snapshot:
        cfg['alerts'] = snapshot['alerts']
    public = redacted_config(cfg)
    public['domain_metadata'] = _domain_dates(cfg['domains'], snapshot.get('domain_metadata'))
    return public


def _build_results_payload(current_results: Dict[str, Any], history_meta_map: Dict[str, Any], include_raw: bool) -> Dict[str, Any]:
    data = {} if include_raw else None
    data_agg: Dict[str, Any] = {}

    sources = dict(current_results)
    for domain, meta in (history_meta_map or {}).items():
        if isinstance(meta, dict) and (valid_watch_attempt(meta) or any(
                isinstance(meta.get(key), dict) for key in ('dht_observation', 'rpc_observation'))):
            sources.setdefault(domain, {})
    for d, m in sources.items():
        if include_raw:
            data[d] = {}

        managed_a = set()
        managed_aaaa = set()
        agg_entry = {
            'record_types': set(),
            'values': set(),
            'decoded_ips': set(),
            'decoded_endpoints': set(),
            'servers': set(),
            'ts': 0,
            'txt_decodes': set(),
            'a_decodes': set(),
            'a_xor_keys': set(),
            'ens_text_keys': set(),
            'ens_decodes': set(),
            'ens_xor_bytes': set(),
            'ens_options': set(),
            'sns_record_keys': set(),
            'sns_decodes': set(),
            'sns_options': set(),
            'dht_public_keys': set(),
            'dht_targets': set(),
            'dht_sequences': set(),
        }

        for srv, info in m.items():
            if not valid_watch_evidence(d, info):
                continue
            rtype = str(info.get('type') or 'A').upper()
            values = [str(v) for v in (info.get('values', []) or []) if str(v or '').strip()]
            decoded_ips = [str(v) for v in (info.get('decoded_ips', []) or []) if str(v or '').strip()]
            decoded_endpoints = [
                str(v) for v in (info.get('decoded_endpoints', []) or []) if str(v or '').strip()
            ]

            entry = None
            if include_raw:
                entry = {
                    'type': rtype,
                    'values': values,
                    'decoded_ips': decoded_ips,
                    'decoded_endpoints': decoded_endpoints,
                    'ts': info.get('ts'),
                }

            if rtype == 'TXT' and info.get('txt_decode'):
                if entry is not None:
                    entry['txt_decode'] = info.get('txt_decode')
                agg_entry['txt_decodes'].add(str(info.get('txt_decode')))

            if rtype == 'A' and info.get('a_decode'):
                if entry is not None:
                    entry['a_decode'] = info.get('a_decode')
                    entry.update(raw_a_evidence(info))
                agg_entry['a_decodes'].add(str(info.get('a_decode')))

            if rtype == 'A' and info.get('a_xor_key'):
                if entry is not None:
                    entry['a_xor_key'] = info.get('a_xor_key')
                agg_entry['a_xor_keys'].add(str(info.get('a_xor_key')))

            if rtype == 'ENS' and info.get('ens_text_key'):
                if entry is not None:
                    entry['ens_text_key'] = info.get('ens_text_key')
                agg_entry['ens_text_keys'].add(str(info.get('ens_text_key')))
            if rtype == 'ENS' and info.get('ens_decode'):
                if entry is not None:
                    entry['ens_decode'] = info.get('ens_decode')
                    if info['ens_decode'] == RECORD_METHOD:
                        entry['record_state'] = info['record_state']
                    if info['ens_decode'] == WATCH_METHOD and isinstance(info.get('ens_watch'), dict):
                        entry['ens_watch'] = deepcopy(info['ens_watch'])
                agg_entry['ens_decodes'].add(str(info.get('ens_decode')))
            if rtype == 'ENS' and info.get('ens_xor_byte') is not None and str(info.get('ens_xor_byte')).strip() != '':
                if entry is not None:
                    entry['ens_xor_byte'] = info.get('ens_xor_byte')
                agg_entry['ens_xor_bytes'].add(str(info.get('ens_xor_byte')))
            if rtype == 'ENS':
                opts_sig = ens_options_signature(info.get('ens_options'), legacy_xor_byte=info.get('ens_xor_byte'))
                if opts_sig:
                    if entry is not None:
                        entry['ens_options'] = info.get('ens_options') if isinstance(info.get('ens_options'), dict) else opts_sig
                    agg_entry['ens_options'].add(opts_sig)
            if rtype == 'SNS':
                sns_key = str(info.get('ens_text_key') or 'TXT')
                sns_decode = str(info.get('sns_decode') or '')
                sns_options = ens_options_signature(info.get('sns_options'))
                if entry is not None:
                    entry['ens_text_key'] = sns_key
                    if sns_decode:
                        entry['sns_decode'] = sns_decode
                    if isinstance(info.get('sns_options'), dict):
                        entry['sns_options'] = info.get('sns_options')
                agg_entry['sns_record_keys'].add(sns_key)
                if sns_decode:
                    agg_entry['sns_decodes'].add(sns_decode)
                if sns_options:
                    agg_entry['sns_options'].add(sns_options)

            if rtype == 'DHT':
                if entry is not None:
                    for key in ('dht_public_key', 'dht_options', 'dht_record'):
                        if info.get(key) is not None:
                            entry[key] = deepcopy(info[key])
                record = info.get('dht_record') or {}
                if info.get('dht_public_key'):
                    agg_entry['dht_public_keys'].add(str(info['dht_public_key']))
                if record.get('target'):
                    agg_entry['dht_targets'].add(str(record['target']))
                if record.get('seq') is not None:
                    agg_entry['dht_sequences'].add(str(record['seq']))

            if rtype == 'RPC' and entry is not None:
                for key in ('rpc_profile', 'rpc_record'):
                    if info.get(key) is not None:
                        entry[key] = deepcopy(info[key])

            if include_raw:
                data[d][srv] = entry

            agg_entry['record_types'].add(rtype)
            if rtype == 'A':
                managed_a.update(values)
            elif rtype == 'AAAA':
                managed_aaaa.update(values)
            agg_entry['values'].update(values)
            agg_entry['decoded_ips'].update(decoded_ips)
            agg_entry['decoded_endpoints'].update(decoded_endpoints)
            agg_entry['servers'].add(str(srv))
            try:
                agg_entry['ts'] = max(int(agg_entry['ts']), int(info.get('ts') or 0))
            except Exception:
                pass

        meta = (history_meta_map or {}).get(d) or {}
        if not agg_entry['record_types'] and valid_watch_attempt(meta):
            agg_entry['record_types'].add('ENS')
        if not agg_entry['record_types'] and isinstance(meta.get('rpc_observation'), dict):
            agg_entry['record_types'].add('RPC')
        if not agg_entry['record_types'] and isinstance(meta.get('dht_observation'), dict):
            agg_entry['record_types'].add('DHT')
            key = (meta.get('dht_state') or {}).get('public_key')
            if isinstance(key, str) and re.fullmatch(r'[0-9a-f]{64}', key):
                agg_entry['dht_public_keys'].add(key)
                agg_entry['dht_targets'].add(hashlib.sha1(bytes.fromhex(key)).hexdigest())
        record_types = sorted(list(agg_entry['record_types']))
        if len(record_types) == 1:
            domain_type = record_types[0]
        elif not record_types:
            domain_type = 'A'
        else:
            domain_type = 'MIXED'

        method_parts = []
        if agg_entry['txt_decodes']:
            method_parts.append('TXT:' + ','.join(sorted(agg_entry['txt_decodes'])))
        if agg_entry['a_decodes']:
            a_method = 'A:' + ','.join(sorted(agg_entry['a_decodes']))
            if agg_entry['a_xor_keys']:
                a_method += f" ({','.join(sorted(agg_entry['a_xor_keys']))})"
            method_parts.append(a_method)
        if agg_entry['ens_text_keys']:
            ens_method = 'ENS:' + ','.join(sorted(agg_entry['ens_text_keys']))
            if agg_entry['ens_decodes']:
                ens_method += f" / decode:{','.join(sorted(agg_entry['ens_decodes']))}"
            if agg_entry['ens_options']:
                ens_method += f" / options:{'|'.join(sorted(agg_entry['ens_options']))}"
            elif agg_entry['ens_xor_bytes']:
                ens_method += f" / xor:{','.join(sorted(agg_entry['ens_xor_bytes']))}"
            method_parts.append(ens_method)
        if agg_entry['sns_record_keys']:
            sns_method = 'SNS:' + ','.join(sorted(agg_entry['sns_record_keys']))
            if agg_entry['sns_decodes']:
                sns_method += f" / decode:{','.join(sorted(agg_entry['sns_decodes']))}"
            if agg_entry['sns_options']:
                sns_method += f" / options:{'|'.join(sorted(agg_entry['sns_options']))}"
            method_parts.append(sns_method)

        if 'DHT' in record_types:
            method_parts.append('DHT: signed DNS (BEP44)')
        if 'RPC' in record_types:
            method_parts.append('RPC: Polygon / AES-128-GCM')
        data_agg[d] = {
            'type': domain_type,
            'record_types': record_types,
            'values': sorted(list(agg_entry['values'])),
            'decoded_ips': sorted(list(agg_entry['decoded_ips'])),
            'decoded_endpoints': sorted(list(agg_entry['decoded_endpoints'])),
            'servers': sorted(list(agg_entry['servers'])),
            'server_count': len(agg_entry['servers']),
            'ts': int(agg_entry['ts'] or 0),
            'txt_decodes': sorted(list(agg_entry['txt_decodes'])),
            'a_decodes': sorted(list(agg_entry['a_decodes'])),
            'a_xor_keys': sorted(list(agg_entry['a_xor_keys'])),
            'ens_text_keys': sorted(list(agg_entry['ens_text_keys'])),
            'ens_decodes': sorted(list(agg_entry['ens_decodes'])),
            'ens_xor_bytes': sorted(list(agg_entry['ens_xor_bytes'])),
            'ens_options': sorted(list(agg_entry['ens_options'])),
            'sns_record_keys': sorted(list(agg_entry['sns_record_keys'])),
            'sns_decodes': sorted(list(agg_entry['sns_decodes'])),
            'sns_options': sorted(list(agg_entry['sns_options'])),
            'method_summary': ' / '.join(method_parts) if method_parts else '-',
        }
        if domain_type == 'MIXED' and 'A' in record_types:
            # The combined values array can include arbitrary TXT strings.
            data_agg[d]['managed_a_ips'] = sorted(managed_a)
        if domain_type == 'MIXED' and 'AAAA' in record_types:
            data_agg[d]['managed_aaaa_ips'] = sorted(managed_aaaa)
        if domain_type == 'ENS' and len(m) == 1 and agg_entry['ens_decodes'] == {RECORD_METHOD}:
            data_agg[d]['record_state'] = next(iter(m.values()))['record_state']
        if domain_type == 'ENS' and agg_entry['ens_decodes'] == {WATCH_METHOD}:
            # Don't attribute other providers' older, differently decoded IPs.
            watch = next(iter(m.values())).get('ens_watch')
            if isinstance(watch, dict) and all(s.get('ens_decode') == WATCH_METHOD and s.get('ens_watch') == watch
                                               for s in m.values()):
                data_agg[d]['ens_watch'] = deepcopy(watch)
        if 'DHT' in record_types:
            for key in ('dht_public_keys', 'dht_targets', 'dht_sequences'):
                data_agg[d][key] = sorted(agg_entry[key])
            records = [info['dht_record'] for info in m.values()
                       if isinstance(info, dict) and isinstance(info.get('dht_record'), dict)]
            if len(records) == 1:
                data_agg[d]['dht_record'] = deepcopy(records[0])

        if 'RPC' in record_types:
            records = [info['rpc_record'] for info in m.values()
                       if isinstance(info, dict) and isinstance(info.get('rpc_record'), dict)]
            if len(records) == 1:
                data_agg[d]['rpc_record'] = deepcopy(records[0])
                data_agg[d]['rpc_profile'] = records[0].get('profile')

    domain_meta = {}
    for d, meta in (history_meta_map or {}).items():
        if not isinstance(meta, dict) or not meta:
            continue
        domain_meta[d] = {
            'dns_error_only_active': bool(meta.get('dns_error_only_active', False)),
            'nxdomain_active': bool(meta.get('nxdomain_active', False)),
            'nxdomain_since': int(meta.get('nxdomain_since') or 0) if meta.get('nxdomain_since') else 0,
            'nxdomain_first_seen': int(meta.get('nxdomain_first_seen') or 0) if meta.get('nxdomain_first_seen') else 0,
            'nxdomain_cleared_ts': int(meta.get('nxdomain_cleared_ts') or 0) if meta.get('nxdomain_cleared_ts') else 0,
        }
        if isinstance(meta.get('dht_observation'), dict):
            domain_meta[d]['dht_observation'] = deepcopy(meta['dht_observation'])
        if isinstance(meta.get('rpc_observation'), dict):
            domain_meta[d]['rpc_observation'] = deepcopy(meta['rpc_observation'])
        if valid_watch_attempt(meta):
            domain_meta[d]['ens_watch_attempt'] = deepcopy(meta['ens_watch_attempt'])

    payload = {'results_agg': data_agg, 'domain_meta': domain_meta}
    if include_raw:
        payload['results'] = data
    return payload


def handle_results(ctx: HttpContext, handler, qs: Dict[str, Any]) -> None:
    try:
        agg_only = qs_bool(qs, 'aggregate', default=False)
        include_raw = qs_bool(qs, 'include_raw', default=(not agg_only))
        cache_key = 'raw' if include_raw else 'agg'
        version = get_state_version()

        cached_payload = None
        if ctx.cache_lock is not None:
            with ctx.cache_lock:
                cached = ctx.results_cache.get(cache_key)
                if isinstance(cached, dict) and int(cached.get('version') or 0) == version:
                    cached_payload = cached.get('payload', {})
        # Cached payloads are replaced, never mutated. Serialization, security
        # projection and socket writes must not own a lock shared with readers.
        if cached_payload is not None:
            return send_json(handler, cached_payload)

        snap_version, current_snapshot, history_meta_snapshot = snapshot_results_inputs(ctx.current_results, ctx.history)
        payload = _build_results_payload(current_snapshot, history_meta_snapshot, include_raw=include_raw)

        if ctx.cache_lock is not None:
            with ctx.cache_lock:
                ctx.results_cache[cache_key] = {
                    'version': snap_version,
                    'payload': payload,
                }

        send_json(handler, payload)
    except Exception as e:
        send_json(handler, {'error': str(e)}, 500)


def handle_decoders(ctx: HttpContext, handler) -> None:
    from monitor.config_service import get_config_service
    send_json(handler, get_config_service(ctx).catalog())
