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


def _closest_change(left, right, *, exact):
    """Merge sorted histories. Only displayed evidence needs the minimum within 300s."""
    i = j = 0
    best = 301
    while i < len(left) and j < len(right):
        delta = left[i] - right[j]
        gap = abs(delta)
        if gap < best:
            if not exact or not gap:
                return gap
            best = gap
        # Later times on the larger side cannot improve this gap.
        if delta < 0:
            i += 1
        else:
            j += 1
    return best


class _Features:
    """Job-local matching keys; never replace the original exported feature rows."""

    def __init__(self, ip, row, context):
        def key(name, *, upper=False, csp=False):
            text = str(row.get(name) or "").strip()
            if upper:
                text = text.upper()
            return "" if _is_missing_feature_value(text, csp=csp) else text

        self.row = row
        self.asn = key("asn")
        self.owner = key("as_owner_norm")
        self.csp = key("csp", csp=True)
        self.country = key("country", upper=True)
        self.network = key("network")
        self.rir = key("rir", upper=True)
        self.rdap_name = key("rdap_name_norm")
        self.rdap_type = key("rdap_type")
        self.jarm = _normalize_hash(row.get("jarm"), expected_length=62)
        self.cert = _normalize_hash(row.get("cert_sha256"), expected_length=64)
        self.prefix = _ipv4_prefix24(ip)
        self.hosted = bool(self.csp or row.get("csp_major"))
        # The legacy /24 hint compares nonempty owner text, not the same_owner key.
        self.owner_text = str(row.get("as_owner_norm") or "").strip()
        self.network_obj = context.get("network_obj")
        engines = context.get("positive_engines")
        self.engines = engines if isinstance(engines, set) else set()
        self.malicious = int(row.get("malicious") or 0)
        self.suspicious = int(row.get("suspicious") or 0)
        self.analysis_date = int(row.get("last_analysis_date") or 0)
        self.local = row.get("local_dns") if isinstance(row.get("local_dns"), dict) else {}
        self.domains = set(self.local.get("domains") or ())
        self.misp = row.get("misp") if isinstance(row.get("misp"), dict) else {}
        self.event = str(self.misp.get("event_id") or "").strip()
        self._dns_details = None
        self._campaigns = None

    def dns_details(self):
        if self._dns_details is None:
            decoders = set(self.local.get("decoders") or ())
            changes = sorted(ts for ts in map(int, self.local.get("change_timestamps") or ()) if ts > 0)
            self._dns_details = decoders, changes
        return self._dns_details

    def campaigns(self):
        if self._campaigns is None:
            self._campaigns = set(self.misp.get("campaigns") or ())
        return self._campaigns


def _sample(shared):
    return ",".join(sorted(shared)[:3])


def _signals(a: _Features, b: _Features, *, details: bool):
    """One ordered rule set. Without details emit only type, weight and a null value."""
    if not a.domains.isdisjoint(b.domains):
        yield "shared_observed_domain", 28, _sample(a.domains & b.domains) if details else None
        a_decoders, a_changes = a.dns_details()
        b_decoders, b_changes = b.dns_details()
        if not a_decoders.isdisjoint(b_decoders):
            yield "shared_decoder_provenance", 12, _sample(a_decoders & b_decoders) if details else None
        if a_changes and b_changes:
            delta = _closest_change(a_changes, b_changes, exact=details)
            if delta <= 300:
                yield "coincident_dns_change", 12, f"{delta}s" if details else None

    if a.event and a.event == b.event:
        yield "shared_misp_event", 20, a.event if details else None
        campaigns_a, campaigns_b = a.campaigns(), b.campaigns()
        if not campaigns_a.isdisjoint(campaigns_b):
            yield "shared_misp_campaign", 5, _sample(campaigns_a & campaigns_b) if details else None

    if a.asn and a.asn == b.asn:
        yield "same_asn", 25, a.asn if details else None
    if a.owner and a.owner == b.owner:
        yield "same_owner", 20, (a.row.get("as_owner") or "-") if details else None
    if a.csp and a.csp == b.csp:
        yield "same_csp", 15, (a.row.get("csp_label") or a.csp) if details else None
    if a.country and a.country == b.country:
        yield "same_country", 5, a.country if details else None
    if a.network and a.network == b.network:
        yield "same_network_exact", 24, a.network if details else None
    elif a.network_obj is not None and b.network_obj is not None:
        left, right = a.network_obj, b.network_obj
        try:
            if left.version == right.version and left.overlaps(right):
                weight = 10 if left.prefixlen <= 20 or right.prefixlen <= 20 else 7
                value = None
                if details:
                    names = [str(f.row.get("network") or "").strip() or "-" for f in (a, b)]
                    value = "~".join(names)
                yield "same_network_overlap", weight, value
        except Exception:
            pass

    if a.jarm and a.jarm == b.jarm:
        yield "same_jarm", 34, _short_token(a.jarm) if details else None
    if a.cert and a.cert == b.cert:
        yield "same_cert_sha256", 36, _short_token(a.cert) if details else None
    if a.rdap_name and a.rdap_name == b.rdap_name:
        yield "same_rdap_name", 12, (a.row.get("rdap_name") or "-") if details else None
    if a.rdap_type and a.rdap_type == b.rdap_type:
        yield "same_rdap_type", 3, a.rdap_type if details else None
    if a.rir and a.rir == b.rir:
        yield "same_rir", 4, a.rir if details else None
    if a.prefix and a.prefix == b.prefix:
        hosted = a.hosted or b.hosted or (a.owner_text and a.owner_text == b.owner_text)
        yield "same_prefix24", 15 if hosted else 3, a.prefix if details else None

    if a.malicious > 0 and b.malicious > 0:
        yield "vt_malicious_both", 8, f"{a.malicious}/{b.malicious}" if details else None
    if a.suspicious > 0 and b.suspicious > 0:
        yield "vt_suspicious_both", 4, f"{a.suspicious}/{b.suspicious}" if details else None
    if a.engines and b.engines:
        shared = a.engines & b.engines
        if shared:
            union_n = len(a.engines) + len(b.engines) - len(shared)
            ratio = len(shared) / union_n
            weight = 14 if ratio >= 0.65 else 10 if ratio >= 0.40 else 6
            value = None
            if details:
                sample = _sample(shared)
                value = f"{len(shared)}/{union_n}" + (f" ({sample})" if sample else "")
            yield "vt_detector_overlap", weight, value
    if a.analysis_date > 0 and b.analysis_date > 0:
        delta = abs(a.analysis_date - b.analysis_date)
        if delta <= 86400:
            yield "vt_time_proximity", 4, "<=1d" if details else None
        elif delta <= 3 * 86400:
            yield "vt_time_proximity", 2, "<=3d" if details else None


def _describe_pair(a, b):
    evidence = []
    score = 0
    for kind, weight, value in _signals(a, b, details=True):
        item = {"type": kind, "value": value, "weight": weight}
        if kind == "same_prefix24":
            item["note"] = "strong" if weight == 15 else "weak"
        evidence.append(item)
        score += weight
    return min(score, 100), evidence


def _compare_features(
    a_ip: str,
    b_ip: str,
    fa: Dict[str, Any],
    fb: Dict[str, Any],
    *,
    ca: Optional[Dict[str, Any]] = None,
    cb: Optional[Dict[str, Any]] = None,
) -> Tuple[int, List[Dict[str, Any]]]:
    """Compatibility helper for callers comparing one pair outside a batch."""
    return _describe_pair(_Features(a_ip, fa, ca or {}), _Features(b_ip, fb, cb or {}))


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


def _capped_scores(raw_family_scores):
    family_scores = {
        family: min(score, _EVIDENCE_FAMILY_CAPS.get(family, 15))
        for family, score in sorted(raw_family_scores.items())
        if score > 0
    }
    return min(100, sum(family_scores.values())), family_scores


class _PreparedRows(dict):
    """Only prepare IPs reached before bucket and work limits stop discovery."""

    def __init__(self, features, contexts):
        super().__init__()
        self.features = features
        self.contexts = contexts

    def __missing__(self, ip):
        self[ip] = value = _Features(ip, self.features[ip], self.contexts[ip])
        return value


class PairScorer:
    """Share only value-independent decisions within one analysis and gate policy."""

    def __init__(self, features, contexts, min_score, **gate):
        self.rows = _PreparedRows(features, contexts)
        self.min_score = min_score
        self.gate = gate
        self.decisions = {}

    def evaluate(self, a, b):
        signature = tuple(_signals(self.rows[a], self.rows[b], details=False))
        decision = self.decisions.get(signature)
        if decision is not None:
            return decision

        totals = defaultdict(int)
        for kind, weight, _ in signature:
            totals[_EVIDENCE_SEMANTICS[kind][0]] += weight
        strength, _ = _capped_scores(totals)
        if strength < self.min_score:
            decision = (strength, False, None)
        else:
            evidence = [{"type": kind, "weight": weight} for kind, weight, _ in signature]
            ok, reason = _pair_gate_decision(strength, evidence, self.min_score, **self.gate)
            decision = (strength, ok, reason)
        # High-diversity inputs must not grow a second candidate-sized index.
        if len(self.decisions) < 4096:
            self.decisions[signature] = decision
        return decision

    def describe(self, a, b):
        return _describe_pair(self.rows[a], self.rows[b])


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

    evidence_score, family_scores = _capped_scores(raw_family_scores)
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
