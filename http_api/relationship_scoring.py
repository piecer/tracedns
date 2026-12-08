"""Pure relationship scoring shared by HTTP analysis and local AI facts."""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple


def _ipv4_prefix24(ip: str) -> Optional[str]:
    if ":" in str(ip):
        return None
    parts = str(ip).split(".")
    if len(parts) != 4:
        return None
    return ".".join(parts[:3]) + ".0/24"


def _is_missing_feature_value(value: Any, *, csp: bool = False) -> bool:
    normalized = str(value or "").strip().lower()
    if normalized in ("", "-", "n/a", "unknown", "none", "null", "other/unknown"):
        return True
    return csp and normalized in ("other", "unknown", "other/unknown")


def _normalize_hash(value: Any, *, expected_length: int) -> str:
    s = str(value or "").strip().lower()
    if len(s) != expected_length or re.fullmatch(r"[0-9a-f]+", s) is None:
        return ""
    return s


def _short_token(value: Any, *, head: int = 12, tail: int = 8) -> str:
    s = str(value or "").strip()
    if not s:
        return "-"
    if len(s) <= (head + tail + 2):
        return s
    return f"{s[:head]}..{s[-tail:]}"


def _pair_gate_decision(
    score: int,
    evidence: List[Dict[str, Any]],
    min_score: int,
    *,
    enabled: bool = True,
    strong_min: int = 1,
    mid_min: int = 2,
    fallback_score: Optional[int] = None,
) -> Tuple[bool, str]:
    if not enabled:
        return True, "gate_disabled"

    strong_types = {
        "same_jarm",
        "same_cert_sha256",
        "same_network_exact",
        "shared_observed_domain",
    }
    mid_types = {
        "same_asn",
        "same_owner",
        "same_csp",
        "same_rdap_name",
        "vt_detector_overlap",
        "same_prefix24",
        "same_network_overlap",
    }
    e_types = [str((x or {}).get("type") or "").strip() for x in (evidence or [])]
    strong_n = sum(1 for t in e_types if t in strong_types)
    mid_n = sum(1 for t in e_types if t in mid_types)
    strong_min_n = max(0, int(strong_min or 0))
    mid_min_n = max(0, int(mid_min or 0))
    fallback_n = int(fallback_score if fallback_score is not None else max(int(min_score or 0), 55))

    if strong_n >= strong_min_n and strong_min_n > 0:
        return True, "strong_signal"
    if mid_n >= mid_min_n and mid_min_n > 0:
        return True, "multi_mid_signals"
    if int(score or 0) >= fallback_n:
        return True, "high_score_fallback"
    return False, "weak_pair_filtered"


def _compare_features(
    a_ip: str,
    b_ip: str,
    fa: Dict[str, Any],
    fb: Dict[str, Any],
    *,
    ca: Optional[Dict[str, Any]] = None,
    cb: Optional[Dict[str, Any]] = None,
) -> Tuple[int, List[Dict[str, Any]]]:
    """Return (score, evidence list). Score is capped to 100."""

    ca = ca or {}
    cb = cb or {}
    score = 0
    ev: List[Dict[str, Any]] = []

    a_asn = str(fa.get("asn") or "").strip()
    b_asn = str(fb.get("asn") or "").strip()
    a_owner_n = str(fa.get("as_owner_norm") or "").strip()
    b_owner_n = str(fb.get("as_owner_norm") or "").strip()
    a_csp = str(fa.get("csp") or "").strip()
    b_csp = str(fb.get("csp") or "").strip()
    a_country = str(fa.get("country") or "").strip().upper()
    b_country = str(fb.get("country") or "").strip().upper()
    a_network = str(fa.get("network") or "").strip()
    b_network = str(fb.get("network") or "").strip()
    a_rir = str(fa.get("rir") or "").strip().upper()
    b_rir = str(fb.get("rir") or "").strip().upper()
    a_jarm = _normalize_hash(fa.get("jarm"), expected_length=62)
    b_jarm = _normalize_hash(fb.get("jarm"), expected_length=62)
    a_cert = _normalize_hash(fa.get("cert_sha256"), expected_length=64)
    b_cert = _normalize_hash(fb.get("cert_sha256"), expected_length=64)
    a_rdap_name = str(fa.get("rdap_name_norm") or "").strip()
    b_rdap_name = str(fb.get("rdap_name_norm") or "").strip()
    a_rdap_type = str(fa.get("rdap_type") or "").strip()
    b_rdap_type = str(fb.get("rdap_type") or "").strip()
    a_net_obj = ca.get("network_obj")
    b_net_obj = cb.get("network_obj")

    a_local_raw = fa.get("local_dns")
    b_local_raw = fb.get("local_dns")
    a_local: Dict[str, Any] = a_local_raw if isinstance(a_local_raw, dict) else {}
    b_local: Dict[str, Any] = b_local_raw if isinstance(b_local_raw, dict) else {}
    shared_domains = sorted(
        set(a_local.get("domains") or []).intersection(b_local.get("domains") or [])
    )
    if shared_domains:
        score += 28
        ev.append({
            "type": "shared_observed_domain",
            "value": ",".join(shared_domains[:3]),
            "weight": 28,
        })
        shared_decoders = sorted(
            set(a_local.get("decoders") or []).intersection(b_local.get("decoders") or [])
        )
        if shared_decoders:
            score += 12
            ev.append({
                "type": "shared_decoder_provenance",
                "value": ",".join(shared_decoders[:3]),
                "weight": 12,
            })
        a_changes = [int(ts) for ts in a_local.get("change_timestamps") or [] if int(ts) > 0]
        b_changes = [int(ts) for ts in b_local.get("change_timestamps") or [] if int(ts) > 0]
        if a_changes and b_changes:
            closest_change_delta = min(abs(a_ts - b_ts) for a_ts in a_changes for b_ts in b_changes)
            if closest_change_delta <= 300:
                score += 12
                ev.append({
                    "type": "coincident_dns_change",
                    "value": f"{closest_change_delta}s",
                    "weight": 12,
                })

    a_misp_raw = fa.get("misp")
    b_misp_raw = fb.get("misp")
    a_misp = a_misp_raw if isinstance(a_misp_raw, dict) else {}
    b_misp = b_misp_raw if isinstance(b_misp_raw, dict) else {}
    a_misp_event = str(a_misp.get("event_id") or "").strip()
    b_misp_event = str(b_misp.get("event_id") or "").strip()
    if a_misp_event and a_misp_event == b_misp_event:
        score += 20
        ev.append({"type": "shared_misp_event", "value": a_misp_event, "weight": 20})
        shared_campaigns = sorted(
            set(a_misp.get("campaigns") or []).intersection(
                b_misp.get("campaigns") or []
            )
        )
        if shared_campaigns:
            score += 5
            ev.append({
                "type": "shared_misp_campaign",
                "value": ",".join(shared_campaigns[:3]),
                "weight": 5,
            })

    # Infra similarity signals
    if not _is_missing_feature_value(a_asn) and not _is_missing_feature_value(b_asn) and a_asn == b_asn:
        score += 25
        ev.append({"type": "same_asn", "value": a_asn, "weight": 25})

    if not _is_missing_feature_value(a_owner_n) and not _is_missing_feature_value(b_owner_n) and a_owner_n == b_owner_n:
        score += 20
        ev.append({"type": "same_owner", "value": fa.get("as_owner") or "-", "weight": 20})

    if not _is_missing_feature_value(a_csp, csp=True) and not _is_missing_feature_value(b_csp, csp=True) and a_csp == b_csp:
        score += 15
        ev.append({"type": "same_csp", "value": fa.get("csp_label") or a_csp, "weight": 15})

    if not _is_missing_feature_value(a_country) and not _is_missing_feature_value(b_country) and a_country == b_country:
        score += 5
        ev.append({"type": "same_country", "value": a_country, "weight": 5})

    if not _is_missing_feature_value(a_network) and not _is_missing_feature_value(b_network) and a_network == b_network:
        score += 24
        ev.append({"type": "same_network_exact", "value": a_network, "weight": 24})
    elif a_net_obj is not None and b_net_obj is not None:
        try:
            if a_net_obj.version == b_net_obj.version and a_net_obj.overlaps(b_net_obj):
                w = 10 if (a_net_obj.prefixlen <= 20 or b_net_obj.prefixlen <= 20) else 7
                score += w
                ev.append({
                    "type": "same_network_overlap",
                    "value": f"{a_network or '-'}~{b_network or '-'}",
                    "weight": w,
                })
        except Exception:
            pass

    if not _is_missing_feature_value(fa.get("jarm")) and not _is_missing_feature_value(fb.get("jarm")) and a_jarm and b_jarm and a_jarm == b_jarm:
        score += 34
        ev.append({"type": "same_jarm", "value": _short_token(a_jarm), "weight": 34})

    if not _is_missing_feature_value(fa.get("cert_sha256")) and not _is_missing_feature_value(fb.get("cert_sha256")) and a_cert and b_cert and a_cert == b_cert:
        score += 36
        ev.append({"type": "same_cert_sha256", "value": _short_token(a_cert), "weight": 36})

    if not _is_missing_feature_value(a_rdap_name) and not _is_missing_feature_value(b_rdap_name) and a_rdap_name == b_rdap_name:
        score += 12
        ev.append({"type": "same_rdap_name", "value": fa.get("rdap_name") or "-", "weight": 12})

    if not _is_missing_feature_value(a_rdap_type) and not _is_missing_feature_value(b_rdap_type) and a_rdap_type == b_rdap_type:
        score += 3
        ev.append({"type": "same_rdap_type", "value": a_rdap_type, "weight": 3})

    if not _is_missing_feature_value(a_rir) and not _is_missing_feature_value(b_rir) and a_rir == b_rir:
        score += 4
        ev.append({"type": "same_rir", "value": a_rir, "weight": 4})

    # Network proximity: can be misleading for infected hosts on residential/mobile ISPs.
    # Make it strong only when the IPs look like hosted infrastructure.
    p24a = _ipv4_prefix24(a_ip)
    p24b = _ipv4_prefix24(b_ip)
    if p24a and p24b and p24a == p24b:
        hosted_hint = False
        if not _is_missing_feature_value(fa.get("csp"), csp=True) or not _is_missing_feature_value(fb.get("csp"), csp=True):
            hosted_hint = True
        if (fa.get("csp_major") or fb.get("csp_major")):
            hosted_hint = True
        if a_owner_n and b_owner_n and a_owner_n == b_owner_n:
            hosted_hint = True

        w = 15 if hosted_hint else 3
        score += w
        ev.append({"type": "same_prefix24", "value": p24a, "weight": w, "note": "strong" if hosted_hint else "weak"})

    # VT-based weak signals
    ma = int(fa.get("malicious") or 0)
    mb = int(fb.get("malicious") or 0)
    sa = int(fa.get("suspicious") or 0)
    sb = int(fb.get("suspicious") or 0)
    if ma > 0 and mb > 0:
        score += 8
        ev.append({"type": "vt_malicious_both", "value": f"{ma}/{mb}", "weight": 8})
    if sa > 0 and sb > 0:
        score += 4
        ev.append({"type": "vt_suspicious_both", "value": f"{sa}/{sb}", "weight": 4})

    a_eng = ca.get("positive_engines") or set()
    b_eng = cb.get("positive_engines") or set()
    if isinstance(a_eng, set) and isinstance(b_eng, set) and a_eng and b_eng:
        inter = a_eng.intersection(b_eng)
        if inter:
            union_n = len(a_eng.union(b_eng))
            ratio = len(inter) / max(1, union_n)
            if ratio >= 0.65:
                w = 14
            elif ratio >= 0.40:
                w = 10
            else:
                w = 6
            score += w
            sample = ",".join(sorted(inter)[:3])
            val = f"{len(inter)}/{union_n}"
            if sample:
                val += f" ({sample})"
            ev.append({"type": "vt_detector_overlap", "value": val, "weight": w})

    ta = int(fa.get("last_analysis_date") or 0)
    tb = int(fb.get("last_analysis_date") or 0)
    if ta > 0 and tb > 0:
        delta = abs(ta - tb)
        if delta <= 86400:
            score += 4
            ev.append({"type": "vt_time_proximity", "value": "<=1d", "weight": 4})
        elif delta <= (3 * 86400):
            score += 2
            ev.append({"type": "vt_time_proximity", "value": "<=3d", "weight": 2})

    if score > 100:
        score = 100

    return (score, ev)


_EVIDENCE_SEMANTICS: Dict[str, Tuple[str, str, str]] = {
    "same_asn": ("infrastructure", "virustotal", "medium"),
    "same_owner": ("infrastructure", "virustotal", "medium"),
    "same_csp": ("infrastructure", "virustotal", "low"),
    "same_country": ("infrastructure", "virustotal", "low"),
    "same_network_exact": ("infrastructure", "virustotal", "high"),
    "same_network_overlap": ("infrastructure", "virustotal", "medium"),
    "same_rdap_name": ("infrastructure", "virustotal", "medium"),
    "same_rdap_type": ("infrastructure", "virustotal", "low"),
    "same_rir": ("infrastructure", "virustotal", "low"),
    "same_prefix24": ("infrastructure", "derived_ip", "low"),
    "same_jarm": ("tls", "virustotal", "high"),
    "same_cert_sha256": ("tls", "virustotal", "high"),
    "vt_malicious_both": ("threat_intel", "virustotal", "low"),
    "vt_suspicious_both": ("threat_intel", "virustotal", "low"),
    "vt_detector_overlap": ("threat_intel", "virustotal", "medium"),
    "vt_time_proximity": ("threat_intel", "virustotal", "low"),
    "shared_observed_domain": ("local_dns", "tracedns", "high"),
    "shared_decoder_provenance": ("local_dns", "tracedns", "medium"),
    "coincident_dns_change": ("local_dns", "tracedns", "medium"),
    "shared_misp_event": ("misp_context", "misp", "medium"),
    "shared_misp_campaign": ("misp_context", "misp", "high"),
}


_EVIDENCE_FAMILY_CAPS = {
    "infrastructure": 35,
    "tls": 45,
    "threat_intel": 20,
    "local_dns": 40,
    "misp_context": 25,
    "other": 15,
}


_INDEPENDENT_EVIDENCE_SOURCES = {"virustotal", "tracedns", "misp"}


_DIRECT_BOTNET_EVIDENCE_SCORES = {
    "shared_misp_campaign": 70,
}


def _build_pair_assessment(evidence: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Build a conservative botnet verdict without changing legacy pair score."""
    raw_family_scores: Dict[str, int] = defaultdict(int)
    sources: Set[str] = set()
    normalized_evidence: List[Dict[str, Any]] = []
    has_high_specificity = False
    direct_botnet_scores: Dict[str, int] = {}

    for raw_item in evidence or []:
        if not isinstance(raw_item, dict):
            continue
        evidence_type = str(raw_item.get("type") or "").strip()
        family, source, specificity = _EVIDENCE_SEMANTICS.get(
            evidence_type, ("other", "unknown", "low")
        )
        try:
            weight = max(0, int(raw_item.get("weight") or 0))
        except (TypeError, ValueError):
            weight = 0
        raw_family_scores[family] += weight
        if source in _INDEPENDENT_EVIDENCE_SOURCES:
            sources.add(source)
        has_high_specificity = has_high_specificity or specificity == "high"
        direct_score = _DIRECT_BOTNET_EVIDENCE_SCORES.get(evidence_type, 0)
        if direct_score > 0:
            direct_botnet_scores[evidence_type] = max(
                direct_botnet_scores.get(evidence_type, 0), direct_score
            )
        normalized_evidence.append({
            **raw_item,
            "family": family,
            "source": source,
            "specificity": specificity,
        })

    family_scores = {
        family: min(score, _EVIDENCE_FAMILY_CAPS.get(family, 15))
        for family, score in sorted(raw_family_scores.items())
        if score > 0
    }
    evidence_score = min(100, sum(family_scores.values()))
    botnet_evidence_score = min(100, sum(direct_botnet_scores.values()))
    independent_source_count = len(sources)
    if (
        evidence_score >= 35
        and botnet_evidence_score >= 70
        and independent_source_count >= 2
        and has_high_specificity
    ):
        verdict = "same_botnet_likely"
    elif evidence_score >= 35:
        verdict = "related_infrastructure"
    else:
        verdict = "insufficient_evidence"

    return {
        "verdict": verdict,
        "evidence_score": evidence_score,
        "botnet_evidence_score": botnet_evidence_score,
        "botnet_evidence_signals": sorted(direct_botnet_scores),
        "raw_evidence_score": sum(raw_family_scores.values()),
        "family_scores": family_scores,
        "independent_sources": sorted(sources),
        "independent_source_count": independent_source_count,
        "evidence": normalized_evidence,
    }
