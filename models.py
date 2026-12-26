#!/usr/bin/env python3
"""TraceDNS data models.

Goal: replace "anonymous dicts" passed across modules with explicit, typed
structures. Keep these models lightweight and JSON-serializable.

We intentionally avoid pydantic to keep dependencies minimal.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from copy import deepcopy
from typing import Any, Dict, List, Optional, Set

from config_manager import dns_view_bindings, domain_identity
from rpc_query import PROFILE as DEFAULT_RPC_PROFILE


RecordType = str  # 'A' | 'TXT' | 'ENS' | 'SNS' | 'DHT' | 'RPC' | 'MIXED'
RAW_A_LIMIT = 256
RAW_A_FIELDS = ('raw_a_values', 'raw_a_ts', 'raw_a_count', 'raw_a_omitted')


def raw_a_evidence(snapshot: dict) -> dict:
    """Copy only retained evidence. An observed empty set is not a legacy omission."""
    return {key: deepcopy(snapshot[key]) for key in RAW_A_FIELDS if snapshot.get(key) is not None}


@dataclass(frozen=True)
class DomainSpec:
    name: str
    type: RecordType = 'A'
    txt_decode: Optional[str] = None
    a_decode: Optional[str] = None
    a_xor_key: Optional[str] = None
    ens_text_key: Optional[str] = None
    ens_decode: Optional[str] = None
    ens_xor_byte: Optional[str] = None
    ens_node: Optional[str] = None
    ens_resolver: Optional[str] = None
    ens_options: Optional[Dict[str, Any]] = None
    sns_decode: Optional[str] = None
    sns_options: Optional[Dict[str, Any]] = None
    dht_public_key: Optional[str] = None
    dht_options: Optional[Dict[str, Any]] = None
    rpc_profile: Optional[str] = DEFAULT_RPC_PROFILE

    def config_fields(self):
        """Optional fields absent from configuration have None defaults in memory."""
        return {key: value for key, value in vars(self).items() if value is not None}


@dataclass(frozen=True, kw_only=True)
class DnsViewSpec(DomainSpec):
    # Do not add nullable fields to legacy vars(DomainSpec): that exact map
    # participates in persisted delivery and recovery signatures.
    resolver_group_id: str
    resolver_servers: tuple[str, ...]

    def config_fields(self):
        return dict(super().config_fields(), resolver_servers=list(self.resolver_servers))


@dataclass
class Snapshot:
    type: RecordType
    values: List[str] = field(default_factory=list)
    decoded_ips: List[str] = field(default_factory=list)
    ts: int = 0
    txt_decode: Optional[str] = None
    a_decode: Optional[str] = None
    a_xor_key: Optional[str] = None
    ens_text_key: Optional[str] = None
    ens_decode: Optional[str] = None
    ens_xor_byte: Optional[str] = None
    ens_node: Optional[str] = None
    ens_resolver: Optional[str] = None
    ens_options: Optional[Dict[str, Any]] = None
    sns_decode: Optional[str] = None
    sns_options: Optional[Dict[str, Any]] = None
    decoded_endpoints: List[str] = field(default_factory=list)
    dht_public_key: Optional[str] = None
    dht_options: Optional[Dict[str, Any]] = None
    dht_record: Optional[Dict[str, Any]] = None
    rpc_profile: Optional[str] = None
    rpc_record: Optional[Dict[str, Any]] = None
    ens_watch: Optional[Dict[str, Any]] = None
    record_state: Optional[str] = None
    raw_a_values: Optional[List[str]] = None
    raw_a_ts: Optional[int] = None
    raw_a_count: Optional[int] = None
    raw_a_omitted: Optional[bool] = None

    def managed_ips(self) -> Set[str]:
        r = str(self.type or '').upper()
        if r in ('TXT', 'ENS', 'SNS', 'DHT', 'RPC'):
            return {str(x).strip() for x in (self.decoded_ips or []) if str(x or '').strip()}
        if r == 'A':
            # A-type with post-process enabled stores transformed IPs in values.
            return {str(x).strip() for x in (self.values or []) if str(x or '').strip()}
        return set()

    def to_dict(self) -> Dict[str, Any]:
        """Serialize for JSON output / persistence."""
        d = asdict(self)
        # keep output compact and compatible with legacy snapshots
        out = {
            'type': d.get('type'),
            'values': d.get('values') or [],
            'decoded_ips': d.get('decoded_ips') or [],
            'decoded_endpoints': d.get('decoded_endpoints') or [],
            'ts': int(d.get('ts') or 0),
        }
        if self.txt_decode:
            out['txt_decode'] = self.txt_decode
        if self.a_decode is not None:
            out['a_decode'] = self.a_decode
        if self.type == 'A' and str(self.a_decode or '').strip().lower() not in ('', 'none'):
            out.update({key: d[key] for key in RAW_A_FIELDS if d[key] is not None})
        if self.a_xor_key:
            out['a_xor_key'] = self.a_xor_key
        if self.ens_text_key:
            out['ens_text_key'] = self.ens_text_key
        if self.ens_decode:
            out['ens_decode'] = self.ens_decode
        if self.ens_xor_byte is not None and str(self.ens_xor_byte).strip() != '':
            out['ens_xor_byte'] = self.ens_xor_byte
        if self.ens_node:
            out['ens_node'] = self.ens_node
        if self.ens_resolver:
            out['ens_resolver'] = self.ens_resolver
        if isinstance(self.ens_options, dict) and self.ens_options:
            out['ens_options'] = self.ens_options
        if self.sns_decode:
            out['sns_decode'] = self.sns_decode
        if isinstance(self.sns_options, dict) and self.sns_options:
            out['sns_options'] = self.sns_options
        for key in ('dht_public_key', 'dht_options', 'dht_record', 'rpc_profile', 'rpc_record', 'ens_watch', 'record_state'):
            if d.get(key) is not None:
                out[key] = d[key]
        return out

    @staticmethod
    def from_legacy(obj: Any) -> 'Snapshot':
        """Create a Snapshot from legacy dicts used in current_results/history."""
        if not isinstance(obj, dict):
            return Snapshot(type='A')
        snap = Snapshot(
            type=str(obj.get('type') or 'A').upper(),
            values=[str(v) for v in (obj.get('values') or []) if str(v or '').strip()],
            decoded_ips=[str(v) for v in (obj.get('decoded_ips') or []) if str(v or '').strip()],
            decoded_endpoints=[str(v) for v in (obj.get('decoded_endpoints') or []) if str(v or '').strip()],
            ts=int(obj.get('ts') or 0),
            txt_decode=obj.get('txt_decode'),
            a_decode=obj.get('a_decode'),
            a_xor_key=obj.get('a_xor_key'),
            ens_text_key=obj.get('ens_text_key'),
            ens_decode=obj.get('ens_decode'),
            ens_xor_byte=obj.get('ens_xor_byte'),
            ens_node=obj.get('ens_node'),
            ens_resolver=obj.get('ens_resolver'),
            ens_options=obj.get('ens_options') if isinstance(obj.get('ens_options'), dict) else None,
            sns_decode=obj.get('sns_decode'),
            sns_options=obj.get('sns_options') if isinstance(obj.get('sns_options'), dict) else None,
            dht_public_key=obj.get('dht_public_key'),
            dht_options=deepcopy(obj.get('dht_options')),
            dht_record=deepcopy(obj.get('dht_record')),
            rpc_profile=obj.get('rpc_profile'),
            rpc_record=deepcopy(obj.get('rpc_record')),
            ens_watch=deepcopy(obj.get('ens_watch')),
            record_state=obj.get('record_state'),
            **raw_a_evidence(obj),
        )
        return snap


@dataclass
class HistoryMeta:
    first_seen: int = 0
    last_changed: int = 0

    # NXDOMAIN lifecycle fields
    nxdomain_active: bool = False
    nxdomain_since: int = 0
    nxdomain_first_seen: int = 0
    nxdomain_cleared_ts: int = 0

    # Per-cycle stats
    dns_cycle_total: int = 0
    dns_cycle_success_count: int = 0
    dns_cycle_nxdomain_count: int = 0
    dns_cycle_error_count: int = 0

    dns_error_only_active: bool = False
    dns_last_success_ts: int = 0


@dataclass
class HistoryEvent:
    ts: int
    server: str
    type: RecordType
    old: Dict[str, Any]
    new: Dict[str, Any]


@dataclass
class DomainHistory:
    meta: HistoryMeta = field(default_factory=HistoryMeta)
    events: List[Dict[str, Any]] = field(default_factory=list)  # keep legacy dict events
    current: Dict[str, Dict[str, Any]] = field(default_factory=dict)  # srv -> snapshot dict


@dataclass
class MonitorConfig:
    domains: List[Any] = field(default_factory=list)  # legacy domains list (dict or str)
    servers: List[str] = field(default_factory=list)
    interval: int = 60
    http_port: int = 8000
    max_workers: int = 8  # performance: parallel DNS queries per domain

    custom_decoders: List[Dict[str, Any]] = field(default_factory=list)
    custom_a_decoders: List[Dict[str, Any]] = field(default_factory=list)
    alerts: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CycleStats:
    query_total: int = 0
    success_count: int = 0
    nxdomain_count: int = 0
    error_count: int = 0


@dataclass
class QueryResult:
    server: str
    domain: str
    rtype: RecordType
    status: str
    values: List[str]
    error: Optional[str] = None


@dataclass
class SnapshotChange:
    domain: str
    server: str
    rtype: RecordType
    prev: Optional[Snapshot]
    new: Optional[Snapshot]
    ts: int

    def is_initial(self) -> bool:
        return self.prev is None and self.new is not None

    def is_changed(self) -> bool:
        if self.prev is None or self.new is None:
            return False
        return (
            (self.prev.values or []) != (self.new.values or [])
            or (self.prev.decoded_ips or []) != (self.new.decoded_ips or [])
            or (self.prev.decoded_endpoints or []) != (self.new.decoded_endpoints or [])
            or self.prev.dht_record != self.new.dht_record
            or self.prev.dht_public_key != self.new.dht_public_key
            or str(self.prev.type).upper() != str(self.new.type).upper()
        )


def coerce_domains(domains: List[Any]) -> List[DomainSpec]:
    """Convert normalize_domains()-like structures into DomainSpec list."""
    groups = dns_view_bindings(domains)
    out: List[DomainSpec] = []
    for d in domains or []:
        if isinstance(d, DomainSpec):
            out.append(d)
            continue
        if isinstance(d, dict):
            name = str(d.get('name') or '').strip()
            if not name:
                continue
            view: dict[str, Any] = {}
            if 'resolver_group_id' in d:
                view = dict(resolver_group_id=d['resolver_group_id'],
                            resolver_servers=groups[d['resolver_group_id']])
            out.append(
                (DnsViewSpec if view else DomainSpec)(
                    name=name,
                    type=str(d.get('type') or 'A').upper(),
                    txt_decode=d.get('txt_decode'),
                    a_decode=d.get('a_decode'),
                    a_xor_key=d.get('a_xor_key'),
                    ens_text_key=d.get('ens_text_key'),
                    ens_decode=d.get('ens_decode'),
                    ens_xor_byte=d.get('ens_xor_byte'),
                    ens_node=d.get('ens_node'),
                    ens_resolver=d.get('ens_resolver'),
                    ens_options=d.get('ens_options') if isinstance(d.get('ens_options'), dict) else None,
                    sns_decode=d.get('sns_decode'),
                    sns_options=d.get('sns_options') if isinstance(d.get('sns_options'), dict) else None,
                    dht_public_key=d.get('dht_public_key'),
                    dht_options=deepcopy(d.get('dht_options')),
                    rpc_profile=d.get('rpc_profile', DEFAULT_RPC_PROFILE),
                    **view,
                )
            )
        else:
            s = str(d or '').strip()
            if s:
                out.append(DomainSpec(name=s, type='A'))
    # De-duplicate by configured target identity. ENS may monitor multiple
    # records on the same name, so include the ENS text key for those targets.
    seen = set()
    uniq = []
    for ds in out:
        ident = domain_identity(vars(ds))
        if ident in seen:
            continue
        seen.add(ident)
        uniq.append(ds)
    return uniq
