from __future__ import annotations

import time
from dataclasses import dataclass
from typing import List, Optional

from a_decoder import decode_a_hidden_ips
from ens_decoder import (
    WATCH_METHOD, canonical_ens_method, decode_ens_endpoints, decode_ens_hidden_ips,
    parse_ens_options, watch_target_from_config, record_options,
)
from tracedns import ens_record_evidence as evidence
from ens_query import EnsQueryError, fetch_ens_text_record
from lookup_context import checkpoint, lookup_scope as lookup_scope, owned_lookup, transport_timeout
from monitor.diagnostics import query_error
from sns_query import fetch_sns_record
from dns_query import query_dns
from models import RAW_A_LIMIT, DomainSpec, Snapshot, QueryResult
from txt_decoder import decode_txt_hidden_ips


@dataclass
class Collected:
    query: QueryResult
    snapshot: Optional[Snapshot]
    dht_observation: Optional[dict] = None
    rpc_observation: Optional[dict] = None



def collect_snapshot(domain: DomainSpec, server: str, *, cancelled=None) -> Collected:
    checkpoint()
    result = _collect_snapshot(domain, server, cancelled=cancelled)
    # DHT carries its explicit discarded-evidence cancellation acknowledgment.
    if str(domain.type).upper() != 'DHT':
        checkpoint()
    return result


def _collect_snapshot(domain: DomainSpec, server: str, *, cancelled=None) -> Collected:
    """Query DNS for one (domain, server) and decode into a Snapshot.

    - Returns snapshot=None on transport errors (status == 'error'), matching legacy behavior.
    - For A record post-processing, we store transformed managed IPs in snapshot.values.
    """
    name = domain.name
    rtype = str(domain.type or 'A').upper()

    if rtype == 'RPC':
        from rpc_query import PROFILE, PROVIDER, fetch_rpc_config
        from config_manager import validate_rpc_domain
        try:
            profile = PROFILE if domain.rpc_profile is None else domain.rpc_profile
            validate_rpc_domain({'name': name, 'rpc_profile': profile})
            record = fetch_rpc_config(profile)
            checkpoint()
            snap = Snapshot(type='RPC', values=[record['raw_result']],
                            decoded_ips=record['decoded_ips'], decoded_endpoints=record['decoded_endpoints'],
                            rpc_profile=profile, rpc_record=record, ts=int(time.time()))
            return Collected(QueryResult(server=PROVIDER, domain=name, rtype='RPC',
                                         status='ok', values=snap.values), snap,
                             rpc_observation={'status': 'authenticated', 'observed_at': snap.ts,
                                              'attempts': record['attempts']})
        except Exception as error:
            return Collected(QueryResult(server=PROVIDER, domain=name, rtype='RPC',
                                         status='error', values=[], error=query_error(error)), None,
                             rpc_observation={'status': 'error', 'observed_at': int(time.time()),
                                              'reason': query_error(error)})

    if rtype == 'DHT':
        from dht_query import fetch_dht_records, reconcile_dht
        from monitor.dht_support import record_snapshot, failure_reason
        ts = int(time.time())
        try:
            from config_manager import validate_dht_domain
            # DomainSpec represents an omitted optional object as None; it is
            # not the raw JSON admission surface (which rejects explicit null).
            config = vars(domain).copy()
            if domain.dht_options is None:
                config.pop('dht_options', None)
            validate_dht_domain(config)
            observation = fetch_dht_records(domain.dht_public_key, domain.dht_options, cancelled=cancelled)
            if cancelled is not None and cancelled():
                observation = {'records': [], 'status': 'cancelled', 'coverage': {'termination': 'cancelled'}}
            outcome = reconcile_dht(None, observation, domain.dht_public_key)
            snap = record_snapshot(domain, outcome['record'], ts)
            # Fetch is not the last cancellation boundary: verification and
            # snapshot projection can complete after the owner stops.
            if cancelled is not None and cancelled():
                snap = None
                observation = {'records': [], 'status': 'cancelled',
                               'coverage': {'termination': 'cancelled'}}
            return Collected(QueryResult(server='DHT', domain=name, rtype='DHT',
                                         status='ok' if snap is not None else 'error',
                                         values=snap.values if snap is not None else []), snap, observation)
        except Exception as error:
            return Collected(QueryResult(server='DHT', domain=name, rtype='DHT',
                                         status='error', values=[], error=query_error(error)), None,
                             {'records': [], 'coverage': {}, 'error_code': failure_reason(error)})

    # ENS queries are not DNS queries; handle them before query_dns().
    if rtype == 'ENS':
        ts = int(time.time())
        ens_decode = canonical_ens_method((domain.ens_decode or 'ipv6_5to8_xor').strip() or 'ipv6_5to8_xor')
        ens_xor_byte = domain.ens_xor_byte
        ens_node = getattr(domain, 'ens_node', None)
        ens_resolver = getattr(domain, 'ens_resolver', None)
        try:
            watch = watch_target_from_config(vars(domain)) if ens_decode == WATCH_METHOD else None
            ens_key = (domain.ens_text_key or 'ipv6').strip() or 'ipv6'
            strict_record = ens_decode == evidence.METHOD
            if strict_record:
                ens_options = record_options(domain.config_fields())
            else:
                ens_options = {} if watch else parse_ens_options(
                    getattr(domain, 'ens_options', None), legacy_xor_byte=ens_xor_byte, strict=False)
            raw_value = fetch_ens_text_record(str(server), name, ens_key, ens_node=ens_node,
                                              resolver_address=ens_resolver, **({'watch_profile': True} if watch else {}),
                                              **({'preserve_text': True} if strict_record else {}))
            checkpoint()
            record_state = None
            if strict_record:
                try:
                    record_state, decoded = evidence.interpret(raw_value, ens_options)
                except ValueError:
                    raise EnsQueryError('invalid_ens_record', 'Invalid ENS text record') from None
            else:
                decoded = decode_ens_hidden_ips(raw_value, method=ens_decode, ens_options=ens_options,
                                                domain=name, text_key=ens_key)
            snap_values = [str(raw_value)]
            checkpoint()
            if watch and not decoded:
                raise EnsQueryError('invalid_watch_record', 'Expected a four-byte public IPv4 candidate')
            decoded_endpoints = decode_ens_endpoints(
                raw_value,
                decoded,
                suffix_is_port=ens_options.get('suffix_is_port', True),
                method=ens_decode,
                ens_options=ens_options,
            )
            checkpoint()
            snap = Snapshot(
                type='ENS',
                values=snap_values,
                decoded_ips=decoded,
                decoded_endpoints=decoded_endpoints,
                ts=ts,
                ens_text_key=ens_key,
                ens_decode=ens_decode,
                ens_xor_byte=ens_xor_byte,
                ens_node=ens_node,
                ens_resolver=ens_resolver,
                ens_options=ens_options,
                ens_watch=watch,
                record_state=record_state,
            )
            return Collected(
                query=QueryResult(server=str(server), domain=name, rtype='ENS', status='ok', values=snap_values),
                snapshot=snap,
            )
        except EnsQueryError as e:
            return Collected(
                query=QueryResult(
                    server=str(server),
                    domain=name,
                    rtype='ENS',
                    status='error',
                    values=[],
                    error=query_error(e, ens_name=name if isinstance(e, EnsQueryError) else None),
                ),
                snapshot=None,
            )
        except Exception as e:
            return Collected(
                query=QueryResult(
                    server=str(server),
                    domain=name,
                    rtype='ENS',
                    status='error',
                    values=[],
                    error=query_error(e, ens_name=name if isinstance(e, EnsQueryError) else None),
                ),
                snapshot=None,
            )

    if rtype == 'SNS':
        ts = int(time.time())
        sns_key = (domain.ens_text_key or 'TXT').strip() or 'TXT'
        sns_decode = (getattr(domain, 'sns_decode', None) or domain.ens_decode or 'ROL3210_decode').strip() or 'ROL3210_decode'
        sns_options = parse_ens_options(getattr(domain, 'sns_options', None) or getattr(domain, 'ens_options', None), strict=False)
        try:
            if (canonical_ens_method(sns_decode) in (WATCH_METHOD, evidence.METHOD)
                    or str(domain.ens_decode).strip() == evidence.METHOD):
                raise ValueError('This decoder is ENS-only')
            raw_value = fetch_sns_record(str(server), name, sns_key, timeout=15, verify_tls=True)
            checkpoint()
            snap_values = [str(raw_value)]
            decoded = decode_ens_hidden_ips(raw_value, method=sns_decode, ens_options=sns_options, domain=name, text_key=sns_key)
            snap = Snapshot(type='SNS', values=snap_values, decoded_ips=decoded, ts=ts, ens_text_key=sns_key, sns_decode=sns_decode, sns_options=sns_options)
            return Collected(query=QueryResult(server=str(server), domain=name, rtype='SNS', status='ok', values=snap_values), snapshot=snap)
        except Exception as e:
            return Collected(
                query=QueryResult(server=str(server), domain=name, rtype='SNS', status='error', values=[], error=query_error(e)),
                snapshot=None,
            )

    options = {'timeout': transport_timeout(2)} if owned_lookup() else {}
    qret = query_dns(server, name, rtype=rtype, with_meta=True, **options)
    checkpoint()
    status = 'error'
    values: List[str] = []
    if isinstance(qret, dict):
        status = str(qret.get('status') or 'error').lower()
        values = qret.get('values', []) if isinstance(qret.get('values'), list) else []
    query = QueryResult(server=str(server), domain=name, rtype=rtype, status=status, values=[str(v) for v in values])

    if status == 'error':
        return Collected(query=query, snapshot=None)

    ts = int(time.time())

    # decode / post-process
    snap_values = [str(v) for v in (values or []) if str(v or '').strip()]
    decoded: List[str] = []


    if rtype == 'TXT':
        method = domain.txt_decode or 'cafebabe_xor_base64'
        decoded = decode_txt_hidden_ips(snap_values, method=method, domain=name)
        snap = Snapshot(type='TXT', values=snap_values, decoded_ips=decoded, ts=ts, txt_decode=method)
        return Collected(query=query, snapshot=snap)

    if rtype != 'A':
        snap = Snapshot(type=rtype, values=snap_values, decoded_ips=[], ts=ts)
        return Collected(query=query, snapshot=snap)

    # A record
    a_decode = (domain.a_decode or 'none')
    a_decode_active = str(a_decode).strip().lower() not in ('', 'none')
    if a_decode_active:
        # Preserve the response as a set before handing it to a custom decoder.
        raw = set(snap_values)
        transformed = decode_a_hidden_ips(snap_values, method=a_decode, key_hex=domain.a_xor_key, domain=name)
        snap_values = sorted(set([str(v) for v in (transformed or []) if str(v or '').strip()]))
        snap = Snapshot(type='A', values=snap_values, ts=ts, a_decode=a_decode, a_xor_key=domain.a_xor_key,
                        raw_a_ts=ts)
        if len(raw) <= RAW_A_LIMIT:
            snap.raw_a_values = sorted(raw)
        else:
            snap.raw_a_omitted = True
            snap.raw_a_count = len(raw)
        return Collected(query=query, snapshot=snap)

    snap = Snapshot(type='A', values=snap_values, decoded_ips=[], ts=ts)
    return Collected(query=query, snapshot=snap)
