"""Pure cluster hints and bounded display graphs for relationship results."""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Callable, Dict, List, Set


def _top_counter(counter: Dict[str, int]) -> Dict[str, Any]:
    items = [(str(k), int(v or 0)) for k, v in (counter or {}).items() if k and int(v or 0) > 0]
    if not items:
        return {"key": "", "count": 0}
    key, count = sorted(items, key=lambda x: (-x[1], x[0]))[0]
    return {"key": key, "count": count}


def _build_relationship_insights(
    payload: Dict[str, Any],
    *,
    short_token: Callable[..., str],
    top_counter: Callable[[Dict[str, int]], Dict[str, Any]] = _top_counter,
) -> Dict[str, Any]:
    clusters_raw = payload.get("clusters") if isinstance(payload, dict) else []
    clusters = [c for c in (clusters_raw or []) if isinstance(c, dict) and int(c.get("size") or 0) >= 2]
    valid_count = int(payload.get("valid_count") or 0)
    pair_count = int(payload.get("pair_count") or 0)
    top_pairs_limit = int(payload.get("top_pairs") or 0)
    hints: List[Dict[str, Any]] = []

    def add_hint(level: str, title: str, detail: str, signal: str = ""):
        item = {"level": level, "title": title, "detail": detail, "source": "Cluster"}
        if signal:
            item["signal"] = signal
        hints.append(item)

    largest_cluster_size = 0
    largest_cluster_ratio = 0.0
    cohesion_sum = 0.0
    cohesion_count = 0
    high_cohesion_clusters = 0
    high_malicious_clusters = 0
    network_counter: Dict[str, int] = {}
    jarm_counter: Dict[str, int] = {}
    cert_counter: Dict[str, int] = {}

    for c in clusters:
        size = int(c.get("size") or 0)
        largest_cluster_size = max(largest_cluster_size, size)
        ratio = (size / valid_count) if valid_count > 0 else 0.0
        largest_cluster_ratio = max(largest_cluster_ratio, ratio)
        cohesion = c.get("cohesion")
        if cohesion is not None:
            try:
                cohesion_f = float(cohesion)
                cohesion_sum += cohesion_f
                cohesion_count += 1
                if cohesion_f >= 65 and size >= 3:
                    high_cohesion_clusters += 1
            except Exception:
                pass
        vt = c.get("vt_summary") if isinstance(c.get("vt_summary"), dict) else None
        mal_total = int((vt or {}).get("malicious_total") or 0)
        if size >= 3 and mal_total >= ((size + 1) // 2):
            high_malicious_clusters += 1

        for field, counter in (("top_network", network_counter), ("top_jarm", jarm_counter), ("top_cert", cert_counter)):
            top = c.get(field) if isinstance(c.get(field), list) else []
            if not top:
                continue
            ent = top[0]
            if not isinstance(ent, (list, tuple)) or len(ent) < 2:
                continue
            key = str(ent[0] or "")
            count = int(ent[1] or 0)
            if key and key != "-" and count >= 2:
                counter[key] = counter.get(key, 0) + count

    top_network = top_counter(network_counter)
    top_jarm = top_counter(jarm_counter)
    top_cert = top_counter(cert_counter)
    avg_cohesion = (cohesion_sum / cohesion_count) if cohesion_count else None

    if not clusters:
        if valid_count >= 2:
            add_hint("warn", "Weak Cluster Connectivity", "No cluster with 2+ IPs met the current relationship threshold.", "cluster")
    else:
        if largest_cluster_size >= 4 and largest_cluster_ratio >= 0.55:
            add_hint("high", "Dominant Cluster", f"Largest cluster has {largest_cluster_size}/{valid_count or largest_cluster_size} IPs ({round(largest_cluster_ratio * 100)}%).", "cluster_size")
        elif len(clusters) >= 3:
            add_hint("mid", "Multi-cluster Layout", f"{len(clusters)} clusters were identified, suggesting segmented infrastructure.", "cluster_count")
        if high_cohesion_clusters > 0:
            lvl = "high" if high_cohesion_clusters >= 2 else "mid"
            add_hint(lvl, "High Cohesion Cluster", f"{high_cohesion_clusters} cluster(s) show cohesion ≥ 65.", "cohesion")
        if high_malicious_clusters > 0:
            add_hint("high", "Malicious Cluster Core", f"{high_malicious_clusters} cluster(s) have high malicious density in VT summary.", "vt_cluster")

    if top_network.get("key") and int(top_network.get("count") or 0) >= 4:
        add_hint("mid", "Cluster Network Reuse", f"Cluster footprints repeatedly include network {top_network['key']} ({top_network['count']}).", "network")
    if top_jarm.get("key") and int(top_jarm.get("count") or 0) >= 3:
        add_hint("high", "Cluster JARM Reuse", f"{top_jarm['count']} cluster-IP observations share JARM {short_token(top_jarm['key'], head=10, tail=6)}.", "jarm")
    if top_cert.get("key") and int(top_cert.get("count") or 0) >= 2:
        lvl = "high" if int(top_cert.get("count") or 0) >= 3 else "mid"
        add_hint(lvl, "Cluster Certificate Reuse", f"{top_cert['count']} cluster-IP observations share cert {short_token(top_cert['key'], head=10, tail=6)}.", "cert_sha256")

    pair_gate = payload.get("pair_gate") if isinstance(payload.get("pair_gate"), dict) else None
    if pair_gate and pair_gate.get("enabled"):
        kept = int(pair_gate.get("kept") or 0)
        dropped = int(pair_gate.get("dropped") or 0)
        total = kept + dropped
        if total >= 20 and dropped / max(1, total) >= 0.75:
            add_hint("info", "Pair Gate Filtering", f"{dropped}/{total} candidate edges were filtered as weak links.", "pair_gate")

    oversized = int(payload.get("bucket_oversized_count") or 0)
    truncated = int(payload.get("bucket_truncated_count") or 0)
    if oversized > 0:
        msg = f"{oversized} oversized feature buckets detected"
        if truncated > 0:
            msg += f"; {truncated} truncated"
        msg += ". Consider conservative profile or higher-quality signals for very large IP sets."
        add_hint("warn", "Bucket Overflow Applied", msg, "bucket_overflow")

    if top_pairs_limit > 0 and pair_count >= top_pairs_limit:
        add_hint("info", "Pair Result Limit Hit", f"Returned pairs reached the configured Top pairs limit ({top_pairs_limit}).", "top_pairs")

    return {
        "hints": hints,
        "characteristics": {
            "cluster_count": len(clusters),
            "pair_count": pair_count,
            "largest_cluster_size": largest_cluster_size,
            "largest_cluster_ratio": largest_cluster_ratio,
            "average_cohesion": avg_cohesion,
            "high_cohesion_clusters": high_cohesion_clusters,
            "high_malicious_clusters": high_malicious_clusters,
            "top_cluster_network": top_network,
            "top_cluster_jarm": top_jarm,
            "top_cluster_cert": top_cert,
        },
    }


def _build_relationship_graph(
    pairs: List[Dict[str, Any]],
    clusters: List[Dict[str, Any]],
    ip_features: Dict[str, Dict[str, Any]],
    *,
    edge_limit: int = 600,
    node_limit: int = 400,
) -> Dict[str, Any]:
    selected: List[Dict[str, Any]] = []
    nodes_seen: Set[str] = set()
    for p in pairs or []:
        a = str((p or {}).get("a") or "")
        b = str((p or {}).get("b") or "")
        if not a or not b:
            continue
        add_count = (0 if a in nodes_seen else 1) + (0 if b in nodes_seen else 1)
        if nodes_seen and len(nodes_seen) + add_count > node_limit:
            continue
        selected.append(p)
        nodes_seen.add(a)
        nodes_seen.add(b)
        if len(selected) >= edge_limit:
            break

    ip_to_cluster: Dict[str, int] = {}
    for idx, c in enumerate(clusters or []):
        members = c.get("ips") if isinstance(c, dict) else None
        if not isinstance(members, list):
            continue
        for ip in members:
            ip_to_cluster[str(ip)] = idx + 1

    degree: Dict[str, int] = defaultdict(int)
    for p in selected:
        a = str(p.get("a") or "")
        b = str(p.get("b") or "")
        degree[a] += 1
        degree[b] += 1

    nodes = []
    for ip in sorted(nodes_seen):
        f = ip_features.get(ip) or {}
        nodes.append({
            "id": ip,
            "label": ip,
            "country": str(f.get("country") or "-"),
            "asn": str(f.get("asn") or "-"),
            "csp": str(f.get("csp_label") or ""),
            "cluster_idx": int(ip_to_cluster.get(ip) or 0),
            "degree": int(degree.get(ip) or 0),
        })

    edges = []
    for idx, p in enumerate(selected):
        a = str(p.get("a") or "")
        b = str(p.get("b") or "")
        ca = int(ip_to_cluster.get(a) or 0)
        cb = int(ip_to_cluster.get(b) or 0)
        edges.append({
            "id": f"e{idx}",
            "source": a,
            "target": b,
            "score": int(p.get("relationship_strength") or p.get("score") or 0),
            "relationship_strength": int(p.get("relationship_strength") or p.get("score") or 0),
            "legacy_score": int(p.get("score") or 0),
            "evidence": p.get("evidence") or [],
            "same_cluster": bool(ca > 0 and cb > 0 and ca == cb),
        })

    return {
        "nodes": nodes,
        "edges": edges,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "total_pair_count": len(pairs or []),
        "node_limit": int(node_limit),
        "edge_limit": int(edge_limit),
    }
