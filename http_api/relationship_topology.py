"""Bounded relationship discovery and full accepted-edge topology, without I/O."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import heapq
from typing import Any, Dict, List


@dataclass
class PairStats:
    candidate_count: int = 0
    candidate_enumeration_count: int = 0
    deduped_candidate_count: int = 0
    candidate_limit_reached: bool = False
    candidate_work_limit_reached: bool = False
    bucket_oversized_count: int = 0
    bucket_truncated_count: int = 0
    pair_gate_kept: int = 0
    pair_gate_dropped: int = 0


def build_buckets(ip_features, ip_similarity_context, *, missing, network_keys, prefix24):
    buckets: Dict[str, List[str]] = {}

    def _add_bucket(prefix: str, key: str, ip: str):
        if missing(key, csp=(prefix == "csp")):
            return
        buckets.setdefault(f"{prefix}:{key}", []).append(ip)

    for ip, f in ip_features.items():
        local_dns = f.get("local_dns") if isinstance(f.get("local_dns"), dict) else {}
        for domain in (local_dns or {}).get("domains") or []:
            _add_bucket("local-domain", str(domain), ip)
        misp = f.get("misp") if isinstance(f.get("misp"), dict) else {}
        _add_bucket("misp-event", str((misp or {}).get("event_id") or ""), ip)
        for network_key in network_keys(ip_similarity_context[ip].get("network_obj")):
            _add_bucket("network-overlap", network_key, ip)
        positive_engines = sorted(
            str(engine) for engine in (ip_similarity_context[ip].get("positive_engines") or [])
            if str(engine).strip()
        )
        for engine in positive_engines:
            _add_bucket("vt-engine", engine, ip)
        _add_bucket("asn", str(f.get("asn") or ""), ip)
        _add_bucket("owner", str(f.get("as_owner_norm") or ""), ip)
        _add_bucket("csp", str(f.get("csp") or ""), ip)
        _add_bucket("country", str(f.get("country") or ""), ip)
        _add_bucket("network", str(f.get("network") or ""), ip)
        _add_bucket("rir", str(f.get("rir") or ""), ip)
        _add_bucket("rdap", str(f.get("rdap_name_norm") or ""), ip)
        _add_bucket("rdap-type", str(f.get("rdap_type") or ""), ip)
        _add_bucket("jarm", str(f.get("jarm") or ""), ip)
        _add_bucket("cert", str(f.get("cert_sha256") or ""), ip)
        if int(f.get("malicious") or 0) > 0:
            _add_bucket("vt-malicious", "positive", ip)
        if int(f.get("suspicious") or 0) > 0:
            _add_bucket("vt-suspicious", "positive", ip)
        analysis_ts = int(f.get("last_analysis_date") or 0)
        if analysis_ts > 0:
            time_window = analysis_ts // (3 * 86400)
            for window_offset in (-1, 0, 1):
                _add_bucket("vt-time", str(time_window + window_offset), ip)
        p24 = prefix24(ip)
        if p24:
            _add_bucket("p24", p24, ip)
    return buckets


def visit_candidates(buckets, *, bucket_max, overflow, candidate_limit, work_limit, bounded_members, stats, score):
    """Charge duplicates to work, and stop every loop at the first denied pair."""
    # Group right endpoints into fixed-width bitmaps. Each block stores masks
    # only for left endpoints with neighbors in that block, so a sparse chain
    # never allocates the empty columns between its edges.
    columns = {}
    blocks = defaultdict(dict)

    def offer(a, b):
        if not a or not b or a == b:
            return
        if stats.candidate_enumeration_count >= work_limit:
            stats.candidate_work_limit_reached = True
            return
        if a > b:
            a, b = b, a
        column = columns.get(b)
        if column is None:
            block_id, bit = divmod(len(columns), 128)
            column = columns[b] = (blocks[block_id], 1 << bit)
        block, mask = column
        neighbors = block.get(a, 0)
        if neighbors & mask:
            stats.candidate_enumeration_count += 1
            stats.deduped_candidate_count += 1
            return
        if stats.candidate_count >= candidate_limit:
            stats.candidate_limit_reached = True
            return
        stats.candidate_enumeration_count += 1
        stats.candidate_count += 1
        block[a] = neighbors | mask
        score(a, b)

    bucket_priority = {
        "local-domain": 0,
        "misp-event": 1,
        "cert": 1,
        "jarm": 2,
        "network": 3,
        "network-overlap": 4,
        "vt-engine": 5,
        "owner": 6,
        "asn": 7,
        "rdap": 8,
        "csp": 9,
        "rdap-type": 10,
        "vt-malicious": 11,
        "vt-suspicious": 12,
        "vt-time": 13,
        "rir": 14,
        "country": 15,
        "p24": 16,
    }

    def _bucket_sort_key(item):
        bucket_key = item[0]
        prefix = bucket_key.split(":", 1)[0]
        return (bucket_priority.get(prefix, 99), bucket_key)

    for k, ips in sorted(buckets.items(), key=_bucket_sort_key):
        if stats.candidate_limit_reached or stats.candidate_work_limit_reached:
            break
        if not ips or len(ips) < 2:
            continue
        uniq, bucket_was_truncated = bounded_members(k, ips, bucket_max)
        if bucket_was_truncated:
            stats.bucket_oversized_count += 1
            if overflow == "skip":
                continue
            stats.bucket_truncated_count += 1
        for i in range(len(uniq)):
            if stats.candidate_limit_reached or stats.candidate_work_limit_reached:
                break
            a = uniq[i]
            for j in range(i + 1, len(uniq)):
                offer(a, uniq[j])
                if stats.candidate_limit_reached or stats.candidate_work_limit_reached:
                    break


class Components:
    """Accumulate every accepted edge, including those omitted from display."""

    def __init__(self, valid_ips):
        self.parent = {ip: ip for ip in valid_ips}
        self.size = {ip: 1 for ip in valid_ips}
        self.score_sum = defaultdict(int)
        self.edge_count = defaultdict(int)

    def find(self, x: str) -> str:
        while self.parent.get(x) != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def add(self, x: str, y: str, score: int):
        rx, ry = self.find(x), self.find(y)
        if rx == ry:
            self.score_sum[rx] += score
            self.edge_count[rx] += 1
            return
        if self.size[rx] < self.size[ry]:
            rx, ry = ry, rx
        self.parent[ry] = rx
        self.size[rx] += self.size.pop(ry)
        self.score_sum[rx] += self.score_sum.pop(ry, 0) + score
        self.edge_count[rx] += self.edge_count.pop(ry, 0) + 1

    def summaries(self, ip_features, *, vt_enabled, short_token):
        clusters: Dict[str, List[str]] = {}
        for ip in self.parent:
            clusters.setdefault(self.find(ip), []).append(ip)

        def _top_k(items: List[Any], k: int = 3):
            freq = defaultdict(int)
            for s in items:
                if s is None:
                    continue
                ss = str(s).strip()
                if not ss or ss in ("-", "N/A"):
                    continue
                freq[ss] += 1
            return sorted(freq.items(), key=lambda x: (-x[1], x[0]))[:k]

        cluster_list = []
        for root, ips in clusters.items():
            ips_sorted = sorted(ips)
            feats = [ip_features.get(ip) or {} for ip in ips_sorted]
            top_asn = _top_k([f.get("asn") for f in feats])
            top_owner = _top_k([f.get("as_owner") for f in feats])
            top_country = _top_k([f.get("country") for f in feats])
            top_csp = _top_k([f.get("csp_label") for f in feats])
            top_network = _top_k([f.get("network") for f in feats])
            top_rir = _top_k([f.get("rir") for f in feats])
            top_jarm_raw = _top_k([f.get("jarm") for f in feats])
            top_cert_raw = _top_k([f.get("cert_sha256") for f in feats])
            top_jarm = [(short_token(x[0]), x[1]) for x in top_jarm_raw]
            top_cert = [(short_token(x[0]), x[1]) for x in top_cert_raw]

            # VT summary per cluster
            ms = 0
            ss = 0
            for f in feats:
                if int(f.get("malicious") or 0) > 0:
                    ms += 1
                if int(f.get("suspicious") or 0) > 0:
                    ss += 1

            cohesion = None
            if self.edge_count.get(root):
                cohesion = self.score_sum[root] / self.edge_count[root]

            cluster_list.append({
                "cluster_id": root,
                "size": len(ips_sorted),
                "ips": ips_sorted,
                "cohesion": cohesion,
                "top_asn": top_asn,
                "top_owner": top_owner,
                "top_country": top_country,
                "top_csp": top_csp,
                "top_network": top_network,
                "top_rir": top_rir,
                "top_jarm": top_jarm,
                "top_cert": top_cert,
                "vt_summary": {
                    "malicious_total": ms,
                    "suspicious_total": ss,
                } if vt_enabled else None,
            })

        cluster_list.sort(key=lambda x: (-int(x.get("size") or 0), -(float(x.get("cohesion") or 0.0)), str(x.get("cluster_id") or "")))
        return cluster_list


class RankedPairs:
    """Bound pair detail storage independently from component accumulation."""

    def __init__(self, top_pairs):
        self.limit = min(max(top_pairs * 8, top_pairs + 1000, 1000), 50000)
        self.heap = []
        self.truncated = False

    def add(self, a, b, strength, gate_reason):
        # Candidate endpoints are unique. Keep only rank and gate metadata until
        # selection; the details of evicted and neighbor-limited edges are unused.
        key = (strength, a, b, gate_reason)
        if len(self.heap) < self.limit:
            heapq.heappush(self.heap, key)
        else:
            self.truncated = True
            if key > self.heap[0]:
                heapq.heapreplace(self.heap, key)

    def select(self, top_pairs, max_neighbors_per_ip):
        ranked_pairs = sorted(self.heap, key=lambda x: (-x[0], x[1], x[2]))

        # Neighbor cap per IP (keep strongest edges per node from bounded ranked set)
        kept = []
        neigh_count = defaultdict(int)

        for it in ranked_pairs:
            _, a, b, _ = it
            if neigh_count[a] >= max_neighbors_per_ip or neigh_count[b] >= max_neighbors_per_ip:
                continue
            kept.append(it)
            neigh_count[a] += 1
            neigh_count[b] += 1
            if len(kept) >= top_pairs:
                break
        return kept
