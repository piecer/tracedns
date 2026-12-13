#!/usr/bin/env python3
"""HTTP API handler attachment utilities.

This module contains the web API handler methods extracted from http_server.py.
"""

import ipaddress
import json
import mimetypes
import os
import threading
import time
from urllib.parse import parse_qs, urlparse

from a_decoder import A_DECODE_METHODS, decode_a_hidden_ips
from config_manager import domain_identity, domain_storage_name, normalize_domains, read_config, write_config  # noqa: F401
from dns_query import query_dns
from ens_decoder import (
    ENS_DECODE_METHODS,
    decode_ens_endpoints,
    decode_ens_hidden_ips,
    ens_options_signature,
    parse_ens_options,
)
from ens_query import EnsQueryError, fetch_ens_text_record, format_ens_error
from sns_query import DEFAULT_SOLAR_PROXY_HOSTS, fetch_sns_txt_record
from txt_decoder import TXT_DECODE_METHODS, analyze_domain_decoding, decode_txt_hidden_ips

# Refactor: move common handlers into smaller modules.
from http_api.context import HttpContext
from http_api.ip_projection import project_ip_rows
from http_api.domain_precheck import PrecheckDependencies, handle_domain_precheck as _handle_domain_precheck_feature
from http_api.basic_handlers import handle_config as _handle_config_basic
from http_api.basic_handlers import handle_results as _handle_results_basic
from http_api.basic_handlers import handle_decoders as _handle_decoders_basic
from http_api.utils import send_json as _send_json_basic
from http_api.request_limits import (
    get_request_body,
    resolve_max_body_length,
)
from http_api.misp_context import normalize_misp_event, redact_misp_context_for_export
from http_api.settings_handlers import handle_settings_get as _handle_settings_get_basic
from http_api.settings_handlers import handle_settings_post as _handle_settings_post_basic
from http_api.relationship_handlers import (
    RelationshipJobCapacityError,
    RelationshipJobStoppedError,
    RelationshipRequestError,
    cancel_ip_relationship_job as _cancel_ip_relationship_job,
    ensure_ip_relationship_job_capacity as _ensure_ip_relationship_job_capacity,
    get_ip_relationship_job as _get_ip_relationship_job,
    handle_ip_relationship_analysis as _handle_ip_relationship_analysis,
    start_ip_relationship_job as _start_ip_relationship_job,
    _validate_relationship_request,
)
from monitor.runtime_state import (
    get_state_version,
    snapshot_current_and_history_events,
    snapshot_current_results_only,
    snapshot_history_domain,
    snapshot_history_meta_only,
)


def _is_global_external_lookup_ip(value):
    """Return whether an address is safe to send to third-party enrichment."""
    try:
        return bool(ipaddress.ip_address(str(value or '').strip()).is_global)
    except ValueError:
        return False


try:
    from vt_lookup import (
        get_ip_report,
        begin_cache_batch,
        end_cache_batch,
        set_cache_ttl_days,
        get_cache_ttl_days,
    )
except Exception:
    get_ip_report = None

    def begin_cache_batch():
        return 0

    def end_cache_batch(flush=True):
        return False

    def set_cache_ttl_days(days):
        return None

    def get_cache_ttl_days():
        return 1


ALLOWED_STATIC_FILES = {
    "dns_frontend.html",
    "dns_dashboard.html",
    "settings.html",
    "dns_frontend.css",
    "dns_frontend.js",
    "delivery_health.js",
    "static/history_view.js",
    "domain_verify_vt.js",
    "ai_settings.js",
    "local_ai_frontend.js",
    "local_ai_frontend.css",
    "view_feedback.js",
    "delivery_diagnostics.js",
    "teams_test.js",
    "delivery_resend.js",
    "country_centroids.json",
    "cytoscape.min.js",
    "world_countries_110m.geojson",
}


def attach_api_handlers(
    handler_cls,
    *,
    frontend_html,
    shared_config,
    config_lock,
    config_path,
    history_dir,
    current_results,
    history,
    purge_removed_domains_state,
    max_body_bytes: int | None = None,
    background_enrichment=None,
    read_model=None,
    state_repository=None,
    relationship_jobs=None,
    config_service=None,
    delivery_health=None,
    delivery_diagnostics=None,
    local_ai_settings=None,
    local_ai_security_store=None,
):
    cache_lock = threading.RLock()
    if max_body_bytes is None:
        max_body_bytes = resolve_max_body_length()
    ctx = HttpContext(
        frontend_html=frontend_html,
        shared_config=shared_config,
        config_lock=config_lock,
        config_path=config_path,
        history_dir=history_dir,
        current_results=current_results,
        history=history,
        purge_removed_domains_state=purge_removed_domains_state,
        cache_lock=cache_lock,
        results_cache={},
        max_body_bytes=max_body_bytes,
        read_model=read_model,
        state_repository=state_repository,
        config_service=config_service,
        delivery_health=delivery_health,
        delivery_diagnostics=delivery_diagnostics,
    )
    from monitor.config_service import get_config_service
    config_owner = get_config_service(ctx)
    from local_ai.engine import AssistantEngine
    from local_ai.service import LocalAIService
    handler_cls.local_ai = LocalAIService(
        local_ai_settings, local_ai_security_store, AssistantEngine(ctx, relationship_jobs))
    config_owner.local_ai = handler_cls.local_ai
    ips_cache = {'version': 0, 'rows': []}

    # Expose shared_config on the handler instance for specialized endpoints
    # (e.g. GeoIP mmdb path used by relationship/similarity analysis).
    try:
        handler_cls.shared_config = shared_config
    except Exception:
        pass

    # Per-request body size limit enforced by ``get_request_body``. Stored on
    # the handler class so POST/PUT/DELETE handlers can read it without
    # threading it through every call. See ``http_api.request_limits``.
    handler_cls.max_body_bytes = max_body_bytes

    def _send_json(self, obj, code=200):
        return _send_json_basic(self, obj, code=code)

    # ---- Handlers extracted for readability ----
    def _handle_config(self):
        return _handle_config_basic(ctx, self)

    def _handle_results(self, qs=None):
        if (qs or {}).get('read_mode', ['sync'])[0] == 'background':
            from http_api.prepared_reads import serve_prepared
            return serve_prepared(self, read_model, background_enrichment, 'results', qs or {})
        return _handle_results_basic(ctx, self, qs or {})

    def _handle_decoders(self):
        return _handle_decoders_basic(ctx, self)

    # (Other handlers remain in this module for now; they will be moved in follow-up refactors.)

    def _handle_settings_get(self):
        return _handle_settings_get_basic(ctx, self)

    def _handle_settings_post(self):
        return _handle_settings_post_basic(ctx, self)
    
    def _gather_ip_rows(self):
        version = get_state_version()
        with cache_lock:
            cached_version = int(ips_cache.get('version') or 0)
            cached_rows = ips_cache.get('rows')
            if cached_version == version and isinstance(cached_rows, list):
                return cached_rows

        snap_version, current_snapshot, history_snapshot = snapshot_current_and_history_events(current_results, history)
        rows = project_ip_rows(current_snapshot, history_snapshot)
        with cache_lock:
            ips_cache['version'] = snap_version
            ips_cache['rows'] = rows
        return rows

    def _gather_ip_map(self):
        ip_map = {}
        for row in self._gather_ip_rows():
            ip = str(row.get('ip') or '').strip()
            if not ip:
                continue
            ip_map[ip] = {
                'domains': list(row.get('domains') or []),
                'record_types': list(row.get('record_types') or []),
                'decoders': list(row.get('decoders') or []),
                'change_timestamps': list(row.get('change_timestamps') or []),
                'count': int(row.get('count') or 0),
                'last_ts': int(row.get('last_ts') or 0),
            }
        return ip_map
    
    def _handle_domains(self):
        """Return configured domains with a lightweight resolving status and last-seen info.
    
        Uses `current_results` and `history` to determine whether a domain is currently resolving.
        """
        try:
            domains = []
            # shared_config stores domains as list (name or dict)
            cfg_domains = shared_config.get('domains', []) or []
            _, current_snapshot = snapshot_current_results_only(current_results)
            _, history_meta_snapshot = snapshot_history_meta_only(history)
            seen_map = {}
            lifecycle_map = {}
            # determine last_ts per domain from current_results
            for d, m in current_snapshot.items():
                maxts = 0
                servers = []
                samples = []
                for srv, info in m.items():
                    servers.append(srv)
                    ts = info.get('ts', 0) or 0
                    maxts = max(maxts, ts)
                    if info.get('type') == 'A':
                        samples.extend(info.get('values', []) or [])
                    elif info.get('type') in ('TXT', 'ENS', 'SNS', 'DHT', 'RPC'):
                        samples.extend(info.get('decoded_ips', []) or [])
                seen_map[d] = {'last_ts': maxts, 'servers': servers, 'samples': samples}
    
            # also check history meta last_changed/first_seen
            for d, meta in history_meta_snapshot.items():
                try:
                    last_changed = meta.get('last_changed') or meta.get('first_seen') or 0
                    entry = seen_map.setdefault(d, {'last_ts': 0, 'servers': [], 'samples': []})
                    entry['last_ts'] = max(entry.get('last_ts', 0), int(last_changed or 0))
                    lifecycle_map[d] = {
                        'nxdomain_active': bool(meta.get('nxdomain_active', False)),
                        'nxdomain_since': int(meta.get('nxdomain_since') or 0) if meta.get('nxdomain_since') else 0,
                        'nxdomain_first_seen': int(meta.get('nxdomain_first_seen') or 0) if meta.get('nxdomain_first_seen') else 0,
                        'nxdomain_cleared_ts': int(meta.get('nxdomain_cleared_ts') or 0) if meta.get('nxdomain_cleared_ts') else 0,
                    }
                except Exception:
                    continue
    
            for d in cfg_domains:
                name = d.get('name') if isinstance(d, dict) else d
                name = name or ''
                storage_name = domain_storage_name(d) if isinstance(d, dict) else str(name).strip().rstrip('.')
                info = seen_map.get(storage_name, seen_map.get(name, {'last_ts': 0, 'servers': [], 'samples': []}))
                life = lifecycle_map.get(storage_name, lifecycle_map.get(name, {}))
                # resolving if there is a non-empty sample or last_ts present
                resolving = False
                if info.get('samples'):
                    resolving = True
                elif info.get('last_ts', 0) and info.get('last_ts', 0) > 0:
                    resolving = True
                domains.append({
                    'name': storage_name if storage_name != name else name,
                    'type': (d.get('type') if isinstance(d, dict) else 'A'),
                    'resolving': bool(resolving),
                    'last_ts': info.get('last_ts', 0),
                    'servers': info.get('servers', []),
                    'samples': info.get('samples', []),
                    'nxdomain_active': bool(life.get('nxdomain_active', False)),
                    'nxdomain_since': int(life.get('nxdomain_since', 0) or 0),
                })
    
            # also include any domains present in current_results but not in config (likely ephemeral)
            for d, v in seen_map.items():
                if d and not any(x['name'] == d for x in domains):
                    life = lifecycle_map.get(d, {})
                    domains.append({
                        'name': d,
                        'type': 'A',
                        'resolving': bool(v.get('samples') or v.get('last_ts')),
                        'last_ts': v.get('last_ts', 0),
                        'servers': v.get('servers', []),
                        'samples': v.get('samples', []),
                        'nxdomain_active': bool(life.get('nxdomain_active', False)),
                        'nxdomain_since': int(life.get('nxdomain_since', 0) or 0),
                    })
    
            # sort domains by resolving (resolving first) then newest last_ts
            domains.sort(key=lambda x: (not x.get('resolving', False), -(x.get('last_ts') or 0)))
            self._send_json({'domains': domains})
        except Exception as e:
            self._send_json({'error': str(e)}, 500)
    
    def _handle_domain_analysis(self, qs):
        """Return per-domain resolving/decoded IP view with optional AS context."""
        if qs.get('read_mode', ['sync'])[0] == 'background':
            from http_api.prepared_reads import serve_prepared
            return serve_prepared(self, read_model, background_enrichment, 'domains', qs)
        try:
            import ipaddress as _ip
            vt_mode = qs.get('vt_mode', ['sync'])[0]
            if vt_mode not in ('sync', 'background'):
                return self._send_json({'error': 'invalid vt_mode'}, 400)
            include_vt = True
            if qs.get('include_vt') is not None:
                try:
                    include_vt = bool(int(qs.get('include_vt', ['1'])[0]))
                except Exception:
                    include_vt = True
    
            cfg_domains = shared_config.get('domains', []) or []
            _, current_snapshot = snapshot_current_results_only(current_results)
            _, history_meta_snapshot = snapshot_history_meta_only(history)
            cfg_type_map = {}
            lifecycle_map = {}
            for d in cfg_domains:
                if isinstance(d, dict):
                    name = domain_storage_name(d)
                    typ = str(d.get('type') or 'A').upper()
                else:
                    name = str(d or '').strip()
                    typ = 'A'
                if name:
                    cfg_type_map[name] = typ
    
            for d, meta in history_meta_snapshot.items():
                try:
                    lifecycle_map[d] = {
                        'nxdomain_active': bool(meta.get('nxdomain_active', False)),
                        'nxdomain_since': int(meta.get('nxdomain_since') or 0) if meta.get('nxdomain_since') else 0,
                        'dns_error_only_active': bool(meta.get('dns_error_only_active', False)),
                    }
                except Exception:
                    continue
    
            domain_map = {}
            # seed with configured domains
            for name, typ in cfg_type_map.items():
                life = lifecycle_map.get(name, {})
                domain_map[name] = {
                    'domain': name,
                    'record_types': {typ},
                    'resolved_ips': set(),
                    'decoded_ips': set(),
                    'last_ts': 0,
                    'nxdomain_active': bool(life.get('nxdomain_active', False)),
                    'nxdomain_since': int(life.get('nxdomain_since') or 0),
                    'dns_error_only_active': bool(life.get('dns_error_only_active', False)),
                }
    
            for d, m in current_snapshot.items():
                life = lifecycle_map.get(d, {})
                ent = domain_map.setdefault(d, {
                    'domain': d,
                    'record_types': set(),
                    'resolved_ips': set(),
                    'decoded_ips': set(),
                    'last_ts': 0,
                    'nxdomain_active': bool(life.get('nxdomain_active', False)),
                    'nxdomain_since': int(life.get('nxdomain_since') or 0),
                    'dns_error_only_active': bool(life.get('dns_error_only_active', False)),
                })
                for _srv, info in (m or {}).items():
                    rtype = str(info.get('type') or 'A').upper()
                    ent['record_types'].add(rtype)
                    ts = int(info.get('ts') or 0)
                    ent['last_ts'] = max(ent['last_ts'], ts)
    
                    if rtype == 'A':
                        for ip in (info.get('values') or []):
                            ip_s = str(ip or '').strip()
                            if not ip_s:
                                continue
                            try:
                                _ip.ip_address(ip_s)
                                ent['resolved_ips'].add(ip_s)
                            except Exception:
                                continue
    
                    for ip in (info.get('decoded_ips') or []):
                        ip_s = str(ip or '').strip()
                        if not ip_s:
                            continue
                        try:
                            _ip.ip_address(ip_s)
                            ent['decoded_ips'].add(ip_s)
                        except Exception:
                            continue
    
            vt_cache = {}
            enrichment = {'status': 'disabled'}
            if vt_mode == 'background' and include_vt:
                enrichment = {'status': 'unavailable'}
                if background_enrichment is not None:
                    ips = sorted({ip for ent in domain_map.values()
                                  for ip in ent['resolved_ips'] | ent['decoded_ips']
                                  if _is_global_external_lookup_ip(ip)})
                    try:
                        budget = max(0, min(5000, int(qs.get('vt_budget', ['200'])[0])))
                    except (ValueError, TypeError):
                        budget = 200
                    vt_cache, enrichment = background_enrichment.request(
                        ips, budget=budget, owner=str((getattr(self, 'principal', None) or {}).get('id', 'local')))
    
            def _vt_brief(ip):
                if not include_vt or not get_ip_report or not _is_global_external_lookup_ip(ip):
                    return None
                if vt_mode == 'background':
                    return vt_cache.get(str(ipaddress.ip_address(ip)))
                if ip in vt_cache:
                    return vt_cache[ip]
                rep = None
                try:
                    rep = get_ip_report(ip)
                except Exception:
                    rep = None
                brief = None
                if isinstance(rep, dict):
                    brief = {
                        'asn': rep.get('asn'),
                        'as_owner': rep.get('as_owner'),
                        'country': rep.get('country'),
                        'malicious': int(rep.get('malicious', 0) or 0),
                        'suspicious': int(rep.get('suspicious', 0) or 0),
                    }
                vt_cache[ip] = brief
                return brief
    
            out = []
            vt_batch_started = False
            if include_vt and get_ip_report and vt_mode != 'background':
                begin_cache_batch()
                vt_batch_started = True
            try:
                for d in sorted(domain_map.keys()):
                    ent = domain_map[d]
                    resolved_ips = sorted(list(ent['resolved_ips']))
                    decoded_ips = sorted(list(ent['decoded_ips']))
    
                    ip_rows = []
                    for ip in resolved_ips:
                        ip_rows.append({'role': 'resolved', 'ip': ip, 'vt': _vt_brief(ip)})
                    for ip in decoded_ips:
                        ip_rows.append({'role': 'decoded', 'ip': ip, 'vt': _vt_brief(ip)})
    
                    as_counter = {}
                    for row in ip_rows:
                        vt = row.get('vt') or {}
                        asn = vt.get('asn')
                        owner = vt.get('as_owner')
                        country = vt.get('country')
                        if asn is None and not owner and not country:
                            continue
                        key = f"{asn}|{owner}|{country}"
                        e = as_counter.setdefault(key, {'asn': asn, 'as_owner': owner, 'country': country, 'count': 0})
                        e['count'] += 1
                    as_summary = sorted(as_counter.values(), key=lambda x: (-x['count'], str(x.get('asn') or '')))
    
                    out.append({
                        'domain': d,
                        'record_types': sorted(list(ent['record_types'])),
                        'resolved_ips': resolved_ips,
                        'decoded_ips': decoded_ips,
                        'ip_rows': ip_rows,
                        'as_summary': as_summary,
                        'resolving': bool(resolved_ips or decoded_ips),
                        'last_ts': ent.get('last_ts', 0),
                        'nxdomain_active': bool(ent.get('nxdomain_active', False)),
                        'nxdomain_since': int(ent.get('nxdomain_since') or 0),
                        'dns_error_only_active': bool(ent.get('dns_error_only_active', False)),
                    })
            finally:
                if vt_batch_started:
                    end_cache_batch(flush=True)
    
            payload = {'domains': out, 'include_vt': include_vt}
            if vt_mode == 'background':
                payload['enrichment'] = enrichment
            self._send_json(payload)
        except Exception as e:
            self._send_json({'error': str(e)}, 500)

    def _handle_domain_precheck(self):
        """Resolve legacy monkeypatch seams for each request, not at attachment."""
        deps = PrecheckDependencies(
            query_dns=query_dns,
            fetch_ens_text_record=fetch_ens_text_record,
            fetch_sns_txt_record=fetch_sns_txt_record,
            decode_txt_hidden_ips=decode_txt_hidden_ips,
            decode_a_hidden_ips=decode_a_hidden_ips,
            decode_ens_hidden_ips=decode_ens_hidden_ips,
            decode_ens_endpoints=decode_ens_endpoints,
            analyze_domain_decoding=analyze_domain_decoding,
            parse_ens_options=parse_ens_options,
            ens_options_signature=ens_options_signature,
            format_ens_error=format_ens_error,
            get_ip_report=get_ip_report,
            begin_cache_batch=begin_cache_batch,
            end_cache_batch=end_cache_batch,
            get_request_body=get_request_body,
            ens_query_error=EnsQueryError,
            txt_methods=TXT_DECODE_METHODS,
            a_methods=A_DECODE_METHODS,
            ens_methods=ENS_DECODE_METHODS,
            default_sns_hosts=DEFAULT_SOLAR_PROXY_HOSTS,
            is_global_external_lookup_ip=_is_global_external_lookup_ip,
        )
        return _handle_domain_precheck_feature(self, shared_config, config_lock, deps)
    
    def _handle_ip_list_analysis(self):
        """Read the request here; resolve replaceable VT hooks only when used."""
        try:
            import tracedns.ip_list as ip_list
        except ModuleNotFoundError as exc:
            # The legacy repo-root package is also named tracedns when imported
            # from its parent directory. Do not mask missing dependencies.
            if exc.name != 'tracedns.ip_list':
                raise
            from importlib import import_module
            ip_list = import_module('tracedns.tracedns.ip_list')

        body, body_413 = get_request_body(self, max_length=self.max_body_bytes)
        if body_413:
            return
        try:
            data = json.loads(body.decode('utf-8')) if body else {}
        except Exception:
            return self._send_json({'error': 'invalid json'}, 400)
        try:
            request = ip_list.parse_ip_list(data)
        except ip_list.IPListInputError as exc:
            return self._send_json({'error': str(exc)}, 400)

        deps = ip_list.IPListDependencies(
            report_provider=lambda: get_ip_report,
            begin_cache_batch=lambda: begin_cache_batch(),
            end_cache_batch=lambda *, flush: end_cache_batch(flush=flush),
        )
        response = ip_list.analyze_ip_list(request, deps)
        return self._send_json(response)
    
    def _init_misp_client(self):
        # Prefer already-initialized MISP client from alerts runtime.
        misp_client = None
        misp_mod = None
        try:
            import mispupdate_code as _misp_mod
            misp_mod = _misp_mod
            misp_client = getattr(_misp_mod, 'misp', None)
        except Exception:
            misp_mod = None

        if misp_client is None:
            # Try runtime re-init from current alerts config.
            try:
                from alerts import init_from_alerts as _alerts_init_from_dict
                with config_lock:
                    alerts_cfg = shared_config.get('alerts', {}) if isinstance(shared_config, dict) else {}
                if isinstance(alerts_cfg, dict) and alerts_cfg:
                    _alerts_init_from_dict(alerts_cfg)
                    if misp_mod is None:
                        import mispupdate_code as _misp_mod2
                        misp_mod = _misp_mod2
                    misp_client = getattr(misp_mod, 'misp', None) if misp_mod else None
            except Exception:
                misp_client = None
        return misp_client

    def _handle_misp_event_ips(self):
        """Load ip-src attributes from a MISP event."""
        body, body_413 = get_request_body(self, max_length=self.max_body_bytes)
        if body_413:
            return
        try:
            data = json.loads(body.decode('utf-8')) if body else {}
        except Exception:
            return self._send_json({'error': 'invalid json'}, 400)
    
        event_id = data.get('event_id')
        if event_id in (None, ''):
            with config_lock:
                alerts_cfg = shared_config.get('alerts', {}) if isinstance(shared_config, dict) else {}
            if isinstance(alerts_cfg, dict):
                event_id = alerts_cfg.get('push_event_id')
    
        if event_id in (None, ''):
            return self._send_json({'error': 'event_id required (or configure alerts.push_event_id)'}, 400)
    
        try:
            event_id_int = int(str(event_id).strip())
        except Exception:
            return self._send_json({'error': 'invalid event_id'}, 400)

        misp_client = _init_misp_client(self)
        if misp_client is None:
            return self._send_json({'error': 'misp client not initialized; check MISP URL/API key settings'}, 400)
    
        try:
            evt = misp_client.get_event(event_id_int)
        except Exception as e:
            return self._send_json({'error': f'failed to fetch event: {e}'}, 500)
    
        normalized_misp_context = normalize_misp_event(evt)
        export_misp_context = redact_misp_context_for_export(normalized_misp_context)
        # This endpoint explicitly loads the event's normalized source IOCs into
        # the analyst input. Keep the remaining MISP context behind export
        # redaction so restricted metadata is not exposed to the browser.
        event_context = export_misp_context.get('event', {})
        ips = normalized_misp_context.get('ips', [])
        invalid_values = export_misp_context.get('invalid_values', [])
    
        return self._send_json({
            'status': 'ok',
            'event_id': event_id_int,
            'event_info': event_context.get('info'),
            'attribute_count': export_misp_context.get('attribute_count', 0),
            'count': len(ips),
            'ips': ips,
            'invalid_values': invalid_values[:200],
            'misp_context': export_misp_context,
        })

    def _handle_misp_search(self, qs=None):
        qs = qs or {}
        value = ''
        try:
            value = (qs.get('value') or [''])[0]
        except Exception:
            value = ''
        value = str(value or '').strip()
        if not value:
            return self._send_json({'error': 'value required'}, 400)

        with config_lock:
            alerts_cfg = shared_config.get('alerts', {}) if isinstance(shared_config, dict) else {}
        if not isinstance(alerts_cfg, dict):
            alerts_cfg = {}
        misp_url = str(alerts_cfg.get('misp_url') or '').strip()
        api_key = str(alerts_cfg.get('api_key') or '').strip()
        if not misp_url or not api_key:
            return self._send_json({'error': 'misp_url/api_key missing in alerts config'}, 400)

        import ipaddress as _ip
        type_attr = None
        try:
            _ip.ip_address(value)
            type_attr = 'ip-src'
        except Exception:
            type_attr = None

        import requests as _requests
        payload = {'value': value, 'returnFormat': 'json'}
        if type_attr:
            payload['type'] = ['ip-src', 'ip-dst', 'ip-src|port', 'ip-dst|port']
        url = misp_url.rstrip('/') + '/attributes/restSearch'
        try:
            from monitor.delivery_adapters import validated_tls_verify
            verify = validated_tls_verify(alerts_cfg.get('misp_ca_bundle'))
            resp = _requests.post(
                url,
                json=payload,
                headers={'Authorization': api_key, 'Accept': 'application/json', 'Content-Type': 'application/json'},
                verify=verify,
                allow_redirects=False,
                timeout=20
            )
        except Exception:
            return self._send_json({'error': 'misp search transport failed'}, 500)

        if not 200 <= resp.status_code < 300:
            return self._send_json({'error': 'misp search upstream rejected request'}, 500)

        try:
            result = resp.json()
        except Exception:
            return self._send_json({'error': 'misp search returned non-json'}, 500)

        attrs = []
        if isinstance(result, dict):
            if isinstance(result.get('response'), dict):
                attrs = result.get('response', {}).get('Attribute', []) or []
            else:
                attrs = result.get('Attribute', []) or []
        if not isinstance(attrs, list):
            attrs = []

        out = []
        for a in attrs:
            if not isinstance(a, dict):
                continue
            out.append({
                'id': a.get('id'),
                'event_id': a.get('event_id'),
                'type': a.get('type'),
                'category': a.get('category'),
                'value': a.get('value'),
                'comment': a.get('comment') or '',
                'timestamp': a.get('timestamp') or a.get('first_seen') or '',
                'to_ids': a.get('to_ids'),
            })

        return self._send_json({
            'status': 'ok',
            'query': value,
            'type_attribute': type_attr,
            'count': len(out),
            'attributes': out
        })
    
    def _handle_ips(self, qs):
        """Return IP list aggregated from current+history.

        Performance notes:
        - Supports pagination so VT lookups only run on the visible page.
        - VT lookups can be parallelized via vt_workers.
        """
        if qs.get('read_mode', ['sync'])[0] == 'background':
            from http_api.prepared_reads import serve_prepared
            return serve_prepared(self, read_model, background_enrichment, 'ips', qs)
        try:
            vt_mode = qs.get('vt_mode', ['sync'])[0]
            if vt_mode not in ('sync', 'background'):
                return self._send_json({'error': 'invalid vt_mode'}, 400)
            base_rows = self._gather_ip_rows()

            # apply 'since' filter if requested (seconds)
            since_val = qs.get('since', [None])[0]
            cutoff = None
            if since_val is not None:
                try:
                    s = int(since_val)
                    cutoff = int(time.time()) - s
                except Exception:
                    cutoff = None

            def _qs_int(name, default, min_v=None, max_v=None):
                raw = qs.get(name, [None])[0]
                if raw is None:
                    return default
                try:
                    n = int(str(raw).strip())
                except Exception:
                    return default
                if min_v is not None and n < min_v:
                    n = min_v
                if max_v is not None and n > max_v:
                    n = max_v
                return n

            include_vt = bool(int(qs.get('include_vt', ['0'])[0]) if qs.get('include_vt') else False)
            limit = _qs_int('limit', 500, 1, 5000)
            offset = _qs_int('offset', 0, 0, 10_000_000)
            vt_workers = _qs_int('vt_workers', 8, 1, 32)
            vt_budget = _qs_int('vt_budget', limit, 0, 5000)

            out = [dict(row) for row in base_rows if cutoff is None or row.get('last_ts', 0) >= cutoff]
            total = len(out)
            page = [dict(row) for row in out[offset: offset + limit]]
            truncated = (offset + limit) < total

            enrichment = {'status': 'disabled'}
            if vt_mode == 'background' and include_vt:
                enrichment = {'status': 'unavailable'}
                if background_enrichment is not None:
                    reports, enrichment = background_enrichment.request(
                        [row['ip'] for row in page if _is_global_external_lookup_ip(row['ip'])],
                        budget=vt_budget,
                        owner=str((getattr(self, 'principal', None) or {}).get('id', 'local')))
                    for row in page:
                        row['vt'] = (reports.get(str(ipaddress.ip_address(row['ip'])))
                                     if _is_global_external_lookup_ip(row['ip']) else None)

            # Synchronous mode is retained for existing API clients only.
            if vt_mode != 'background' and include_vt and get_ip_report and vt_budget > 0 and page:
                begin_cache_batch()
                try:
                    from concurrent.futures import ThreadPoolExecutor, as_completed

                    vt_eligible_rows = [
                        row for row in page
                        if _is_global_external_lookup_ip(row.get('ip'))
                    ]
                    budgeted = vt_eligible_rows[: min(len(vt_eligible_rows), vt_budget)]
                    if vt_workers <= 1 or len(budgeted) <= 1:
                        for row in budgeted:
                            try:
                                row['vt'] = get_ip_report(row['ip'])
                            except Exception:
                                row['vt'] = None
                    else:
                        def _lookup(ip_str):
                            try:
                                return get_ip_report(ip_str)
                            except Exception:
                                return None

                        with ThreadPoolExecutor(max_workers=vt_workers) as ex:
                            futs = {ex.submit(_lookup, row['ip']): row for row in budgeted}
                            for fut in as_completed(futs):
                                row = futs[fut]
                                row['vt'] = fut.result()
                finally:
                    end_cache_batch(flush=True)

            self._send_json({
                'ips': page,
                **({'enrichment': enrichment} if vt_mode == 'background' else {}),
                'ips_total_count': total,
                'ips_displayed_count': len(page),
                'ips_offset': offset,
                'ips_limit': limit,
                'ips_truncated': bool(truncated),
                'include_vt': bool(include_vt),
                'vt_budget': vt_budget,
                'vt_workers': vt_workers,
                'vt_eligible_count': sum(
                    1 for row in page if _is_global_external_lookup_ip(row.get('ip'))
                ),
                'vt_skipped_non_global': sum(
                    1 for row in page if not _is_global_external_lookup_ip(row.get('ip'))
                ),
            })
        except Exception as e:
            self._send_json({'error': str(e)}, 500)
    
    def _handle_history(self, domain):
        if not domain:
            return self._send_json({'error': 'domain required'}, 400)
        _version, h_obj = snapshot_history_domain(history, domain)
        return self._send_json({'domain': domain, 'history': h_obj})
    
    def _handle_ip_query(self, ip):
        if not ip:
            return self._send_json({'error': 'ip required'}, 400)
        _version, current_snapshot, history_snapshot = snapshot_current_and_history_events(current_results, history)
        matches = []
        # current results
        for d, m in current_snapshot.items():
            for srv, info in m.items():
                if info.get('type') == 'A' and ip in info.get('values', []):
                    matches.append({
                        'domain': d,
                        'server': srv,
                        'type': 'current',
                        'rtype': 'A',
                        'ts': info.get('ts'),
                        'values': list(info.get('values', []))
                    })
                if info.get('decoded_ips') and ip in info.get('decoded_ips', []):
                    matches.append({
                        'domain': d,
                        'server': srv,
                        'type': 'current',
                        'rtype': f"{info.get('type', 'A')}-derived",
                        'ts': info.get('ts'),
                        'decoded_ips': list(info.get('decoded_ips', [])),
                        'values': list(info.get('values', []))
                    })
    
        # history
        for d, hist_obj in history_snapshot.items():
            events = hist_obj.get('events', []) if isinstance(hist_obj, dict) else (hist_obj or [])
            for ev in events:
                rtype = ev.get('type', 'A')
                ts = ev.get('ts', 0)
                if 'new' in ev:
                    if rtype == 'A' and (ip in ev.get('new', {}).get('values', []) or ip in ev.get('old', {}).get('values', [])):
                        matches.append({
                            'domain': d,
                            'server': ev.get('server'),
                            'type': 'history',
                            'rtype': rtype,
                            'ts': ts,
                            'old': ev.get('old'),
                            'new': ev.get('new')
                        })
                    if rtype in ('TXT', 'A', 'ENS', 'SNS', 'DHT', 'RPC') and (ip in ev.get('new', {}).get('decoded_ips', []) or ip in ev.get('old', {}).get('decoded_ips', [])):
                        matches.append({
                            'domain': d,
                            'server': ev.get('server'),
                            'type': 'history',
                            'rtype': rtype,
                            'ts': ts,
                            'old': ev.get('old'),
                            'new': ev.get('new')
                        })
                elif 'values' in ev:
                    if rtype == 'A' and ip in ev.get('values', []):
                        matches.append({
                            'domain': d,
                            'server': ev.get('server'),
                            'type': 'history',
                            'rtype': rtype,
                            'ts': ts,
                            'values': ev.get('values')
                        })
                    if rtype in ('TXT', 'A', 'ENS', 'SNS', 'DHT', 'RPC') and ip in ev.get('decoded_ips', []):
                        matches.append({
                            'domain': d,
                            'server': ev.get('server'),
                            'type': 'history',
                            'rtype': rtype,
                            'ts': ts,
                            'values': ev.get('values'),
                            'decoded_ips': ev.get('decoded_ips')
                        })
        return self._send_json({'ip': ip, 'matches': matches})
    
    def do_GET(self):
        """Handle GET requests (simple routing)."""
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)

        if parsed.path.startswith('/domain-precheck/vt-jobs/'):
            from http_api.domain_vt_http import handle_domain_vt
            return handle_domain_vt(self)

        if parsed.path.startswith('/ai/'):
            from http_api.local_ai import handle_local_ai
            return handle_local_ai(ctx, self)
    
        if parsed.path == '/config':
            return self._handle_config()
        if parsed.path == '/delivery-diagnostics':
            from http_api.delivery_diagnostics import handle_delivery_diagnostics
            return handle_delivery_diagnostics(ctx, self)
        if parsed.path == '/delivery-health':
            from http_api.delivery_health import handle_delivery_health
            return handle_delivery_health(ctx, self)
        if parsed.path == '/results':
            return self._handle_results(qs)
        if parsed.path == '/decoders':
            return self._handle_decoders()
        if parsed.path == '/settings':
            return self._handle_settings_get()
        if parsed.path == '/decoders/custom':
            # simple GET support to list allowed ops
            try:
                ops = ['regex', 'base64', 'urlsafe_b64', 'xor_hex', 'xor32_ipv4', 'extract_ip_prefix', 'ascii']
                return self._send_json({'allowed_ops': ops, 'decoder_types': ['TXT', 'A']})
            except Exception:
                return self._send_json({'error': 'unable to list ops'}, 500)
        if parsed.path == '/history':
            domain = qs.get('domain', [None])[0]
            return self._handle_history(domain)
        if parsed.path == '/ip':
            ip = qs.get('ip', [None])[0]
            return self._handle_ip_query(ip)
        if parsed.path == '/ips':
            return self._handle_ips(qs)
        if parsed.path == '/domains':
            return self._handle_domains()
        if parsed.path == '/domain-analysis':
            return self._handle_domain_analysis(qs)
        if parsed.path.startswith('/ip-relationship-jobs/'):
            parts = [p for p in parsed.path.split('/') if p]
            if len(parts) >= 2:
                include_result = bool(qs.get('result', ['0'])[0] in ('1', 'true', 'yes', 'on'))
                payload, status = _get_ip_relationship_job(parts[1], service=relationship_jobs, include_result=include_result,
                                                          principal=getattr(self, 'principal', None))
                return self._send_json(payload, status)
        if parsed.path == '/misp/search':
            return self._handle_misp_search(qs)
        if parsed.path == '/':
            b = frontend_html.encode('utf-8')
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(b)))
            self.end_headers()
            self.wfile.write(b)
            return
    
        # Serve only a strict allowlist of static frontend files from this package directory.
        try:
            base = os.path.dirname(__file__)
            rel = parsed.path.removeprefix('/')
            # Exact file paths only. Neither the directory nor arbitrary children are exposed.
            if rel in ALLOWED_STATIC_FILES:
                fs_path = os.path.join(base, rel)
                if not os.path.isfile(fs_path):
                    raise FileNotFoundError(fs_path)
                ctype, _ = mimetypes.guess_type(fs_path)
                if not ctype:
                    ctype = 'application/octet-stream'
                with open(fs_path, 'rb') as fh:
                    data = fh.read()
                self.send_response(200)
                self.send_header('Content-Type', ctype + ('; charset=utf-8' if ctype.startswith('text/') else ''))
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
        except Exception:
            # fall through to 404
            pass
    
        self.send_response(404)
        self.end_headers()
    
    def do_POST(self):
        """Handle POST requests (simple routing)."""
        parsed = urlparse(self.path)

        if parsed.path == '/domain-precheck/vt-jobs' or parsed.path.startswith('/domain-precheck/vt-jobs/'):
            from http_api.domain_vt_http import handle_domain_vt
            return handle_domain_vt(self)

        if parsed.path.startswith('/ai/'):
            from http_api.local_ai import handle_local_ai
            return handle_local_ai(ctx, self)
        if parsed.path == '/teams/test':
            from http_api.teams_test import handle_teams_test
            return handle_teams_test(ctx, self)
        if parsed.path in ('/delivery-resend/preview', '/delivery-resend'):
            from http_api.delivery_resend import handle_delivery_resend
            return handle_delivery_resend(ctx, self, parsed.path.endswith('/preview'))
        if parsed.path == '/domain-precheck':
            return self._handle_domain_precheck()
        if parsed.path == '/ip-list-analysis':
            return self._handle_ip_list_analysis()
        if parsed.path == '/ip-relationship-jobs':
            _body, _body_413 = get_request_body(self, max_length=self.max_body_bytes)
            if _body_413:
                return
            body = _body
            try:
                data = json.loads(body.decode('utf-8')) if body else {}
            except Exception:
                return self._send_json({'error': 'invalid json'}, 400)
            try:
                _validate_relationship_request(data)
                _ensure_ip_relationship_job_capacity(service=relationship_jobs, principal=getattr(self, 'principal', None))
            except RelationshipRequestError as exc:
                return self._send_json(exc.payload, exc.status_code)
            except RelationshipJobStoppedError as exc:
                return self._send_json({'error': str(exc)}, 503)
            except RelationshipJobCapacityError as exc:
                return self._send_json({'error': str(exc)}, 429)
            ai_source_stamp = None
            if handler_cls.local_ai.source_admission_enabled():
                from local_ai.contracts import AIError
                from local_ai.sources import capture_relationship_stamp, validate_relationship_stamp
                try:
                    ai_source_stamp = capture_relationship_stamp(ctx, getattr(self, 'principal', None), data)
                except AIError:
                    # Auxiliary AI proof failure cannot disable ordinary analysis.
                    # Unstamped results remain permanently ineligible for AI.
                    pass
            misp_context = None
            misp_event_id = data.get('misp_event_id') if isinstance(data, dict) else None
            if misp_event_id not in (None, ''):
                try:
                    misp_event_id = int(str(misp_event_id).strip())
                except Exception:
                    return self._send_json({'error': 'invalid misp_event_id'}, 400)
                misp_client = _init_misp_client(self)
                if misp_client is None:
                    return self._send_json({
                        'error': 'misp client not initialized; check MISP URL/API key settings'
                    }, 400)
                try:
                    # The normalized context is already resource bounded. Keep it intact for
                    # trusted worker-side scoring; relationship responses redact it at export.
                    misp_context = normalize_misp_event(misp_client.get_event(misp_event_id))
                except Exception as exc:
                    return self._send_json({'error': f'failed to fetch MISP event: {exc}'}, 502)
            try:
                local_dns_context = self._gather_ip_map()
                if ai_source_stamp is not None:
                    try:
                        validate_relationship_stamp(ctx, ai_source_stamp)
                    except AIError:
                        ai_source_stamp = None
                job = _start_ip_relationship_job(
                    data,
                    shared_config,
                    local_dns_context=local_dns_context,
                    misp_context=misp_context,
                    principal=getattr(self, 'principal', None),
                    security_store=getattr(self, 'security_store', None),
                    request_id=getattr(self, 'request_id', ''),
                    source_ip=getattr(self, 'source_ip', ''),
                    service=relationship_jobs,
                    ai_source_stamp=ai_source_stamp,
                )
            except RelationshipRequestError as exc:
                return self._send_json(exc.payload, exc.status_code)
            except RelationshipJobStoppedError as exc:
                return self._send_json({'error': str(exc)}, 503)
            except RelationshipJobCapacityError as exc:
                return self._send_json({'error': str(exc)}, 429)
            return self._send_json(job, 202)
        if parsed.path.startswith('/ip-relationship-jobs/'):
            parts = [p for p in parsed.path.split('/') if p]
            if len(parts) >= 3 and parts[2] == 'cancel':
                payload, status = _cancel_ip_relationship_job(parts[1], service=relationship_jobs, principal=getattr(self, 'principal', None))
                return self._send_json(payload, status)
        if parsed.path == '/ip-relationship-analysis':
            body, body_error = get_request_body(self, max_length=self.max_body_bytes)
            if body_error:
                return
            return _handle_ip_relationship_analysis(
                self,
                gather_ip_map_fn=self._gather_ip_map,
                body=body,
            )
        if parsed.path == '/misp/search':
            body, rejected = get_request_body(self, max_length=self.max_body_bytes)
            if rejected:
                return
            try:
                data = json.loads(body) if body else {}
            except (ValueError, UnicodeError):
                return self._send_json({'error': 'invalid json'}, 400)
            if not isinstance(data, dict) or not isinstance(data.get('value'), str):
                return self._send_json({'error': 'value must be a string'}, 400)
            return self._handle_misp_search({'value': [data['value']]})
        if parsed.path == '/misp/event-ips':
            return self._handle_misp_event_ips()
        if parsed.path == '/settings':
            return _handle_settings_post_basic(ctx, self)

        # --- P1-6: delegated POST handlers ---
        if parsed.path in ('/config', '/resolve', '/ip', '/analyze', '/verify'):
            from http_api import config_post
            return config_post.get_handler(parsed.path)(ctx, self)
        if parsed.path in ('/decoders/custom', '/decoders/custom/preview'):
            from http_api import decoder_crud
            return decoder_crud.get_handler(parsed.path)(ctx, self)

        self.send_response(404)
        self.end_headers()

    def do_PUT(self):
        parsed = urlparse(self.path)
        if parsed.path == '/decoders/custom':
            from http_api.decoder_crud import handle_decoders_custom_put
            return handle_decoders_custom_put(ctx, self)
        self.send_response(404)
        self.end_headers()

    def do_DELETE(self):
        parsed = urlparse(self.path)
        if parsed.path == '/decoders/custom':
            from http_api.decoder_crud import handle_decoders_custom_delete
            return handle_decoders_custom_delete(ctx, self)
        self.send_response(404)
        self.end_headers()

    handler_cls._handle_config = _handle_config
    handler_cls._handle_results = _handle_results
    handler_cls._handle_decoders = _handle_decoders
    handler_cls._send_json = _send_json
    handler_cls._handle_settings_get = _handle_settings_get
    handler_cls._handle_settings_post = _handle_settings_post
    handler_cls._gather_ip_rows = _gather_ip_rows
    handler_cls._gather_ip_map = _gather_ip_map
    handler_cls._handle_domains = _handle_domains
    handler_cls._handle_domain_analysis = _handle_domain_analysis
    handler_cls._handle_domain_precheck = _handle_domain_precheck
    handler_cls._handle_ip_list_analysis = _handle_ip_list_analysis
    handler_cls._handle_misp_event_ips = _handle_misp_event_ips
    handler_cls._handle_misp_search = _handle_misp_search
    handler_cls._handle_ips = _handle_ips
    handler_cls._handle_history = _handle_history
    handler_cls._handle_ip_query = _handle_ip_query
    handler_cls.do_GET = do_GET
    handler_cls.do_POST = do_POST
    handler_cls.do_PUT = do_PUT
    handler_cls.do_DELETE = do_DELETE
    return handler_cls
