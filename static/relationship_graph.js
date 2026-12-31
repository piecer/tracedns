/* Read-only graph projection. The dashboard owns analysis, tabs and the accepted result. */
(function(root, factory){
  const api = factory();
  if(typeof module === 'object' && module.exports) module.exports = api;
  else root.TraceRelationshipGraph = api;
})(globalThis.window || globalThis, () => {
  'use strict';
  const IP_REL_GRAPH_EDGE_RENDER_LIMIT = 600;
  const IP_REL_GRAPH_NODE_RENDER_LIMIT = 400;
  const IP_REL_GRAPH_COSE_NODE_LIMIT = 180;
  const IP_REL_GRAPH_COSE_EDGE_LIMIT = 300;

  function getClusterColor(clusterIndex, clusterCount){
    const idx = Math.max(0, Number(clusterIndex || 0));
    const total = Math.max(1, Number(clusterCount || 1));
    const hue = Math.round(((idx % total) * 360) / total);
    return `hsl(${hue}, 70%, 25%)`;
  }

  function selectIpRelGraphPairs(rawPairs){
    const pairs = (Array.isArray(rawPairs) ? rawPairs : [])
      .filter(p=>p && String(p.a || '').trim() && String(p.b || '').trim())
      .sort((a, b)=>(
        Number((b && b.score) || 0) - Number((a && a.score) || 0)
      ) || String((a && a.a) || '').localeCompare(String((b && b.a) || '')) || String((a && a.b) || '').localeCompare(String((b && b.b) || '')));
    const selected = [];
    const nodesSet = new Set();
    for(const p of pairs){
      const a = String(p.a || '').trim();
      const b = String(p.b || '').trim();
      if(!a || !b || a === b) continue;
      let addCount = 0;
      if(!nodesSet.has(a)) addCount += 1;
      if(!nodesSet.has(b)) addCount += 1;
      if(nodesSet.size + addCount > IP_REL_GRAPH_NODE_RENDER_LIMIT) continue;
      selected.push({a, b, score:p.score, evidence:p.evidence, same_cluster:p.same_cluster});
      nodesSet.add(a);
      nodesSet.add(b);
      if(selected.length >= IP_REL_GRAPH_EDGE_RENDER_LIMIT) break;
    }
    return {pairs: selected, nodesSet, total:rawPairs.length};
  }

  function selectGraph(cache){
    const graph = cache?.graph;
    if(!Array.isArray(graph?.nodes) || !Array.isArray(graph?.edges)){
      return Array.isArray(cache?.pairs) ? selectIpRelGraphPairs(cache.pairs) : null;
    }
    // Keep server ordering and scores, even when legacy pairs are also present.
    const serverNodes = new Map();
    for(const node of graph.nodes){
      const id = String(node?.id || '').trim();
      if(id && !serverNodes.has(id)) serverNodes.set(id, node);
      if(serverNodes.size === IP_REL_GRAPH_NODE_RENDER_LIMIT) break;
    }
    const pairs = [];
    for(const edge of graph.edges){
      const a = String(edge?.source || '').trim();
      const b = String(edge?.target || '').trim();
      if(a === b || !serverNodes.has(a) || !serverNodes.has(b)) continue;
      pairs.push({a, b, score:edge.score, evidence:edge.evidence, same_cluster:edge.same_cluster});
      if(pairs.length === IP_REL_GRAPH_EDGE_RENDER_LIMIT) break;
    }
    return {pairs, serverNodes, nodesSet:new Set(serverNodes.keys()),
      total:Math.max(graph.edges.length, Number(graph.total_pair_count || 0))};
  }

  function buildIpRelGraphSignature(cache, selectedPairs, nodesSet, minScore){
    const pairSig = (selectedPairs || []).map(p=>[
      String((p && p.a) || ''),
      String((p && p.b) || ''),
      Number((p && p.score) || 0)
    ].join(':')).join('|');
    return [
      Number((cache && cache.valid_count) || 0),
      Number((cache && cache.pair_count) || 0),
      minScore,
      Number((cache && cache.top_pairs) || 0),
      (nodesSet && nodesSet.size) || 0,
      (selectedPairs || []).length,
      pairSig
    ].join('#');
  }

  function buildElements(cache, {pairs, nodesSet, serverNodes}, clusters, minScore){
    const ipToCluster = new Map();
    clusters.forEach((c, idx)=>{
      const ips = Array.isArray(c && c.ips) ? c.ips : [];
      ips.forEach(ip=> ipToCluster.set(String(ip || ''), Number(idx + 1)));
    });
    const degreeMap = Object.create(null);
    pairs.forEach(p=>{
      const a = String((p && p.a) || '');
      const b = String((p && p.b) || '');
      if(!a || !b) return;
      degreeMap[a] = Number(degreeMap[a] || 0) + 1;
      degreeMap[b] = Number(degreeMap[b] || 0) + 1;
    });

    const elements = [];
    const clusterCount = Math.max(1, clusters.length);
    nodesSet.forEach(ip=>{
      const srv = serverNodes?.get(ip) || {};
      const f = cache.ip_features?.[ip] || {};
      const label = String(srv.label || ip);
      const country = String(srv.country || f.country || '-');
      const asn = String(srv.asn || f.asn || '-');
      const csp = String(srv.csp || f.csp_label || '');
      const clusterIdx = Number(srv.cluster_idx || ipToCluster.get(ip) || 0);
      const degree = Number(srv.degree || degreeMap[ip] || 0);
      const nodeColor = clusterIdx > 0 ? getClusterColor(clusterIdx - 1, clusterCount) : '#5e7891';
      const nodeSize = Math.max(18, Math.min(42, 18 + (degree * 2.2)));
      elements.push({ data: { id: ip, label: label, country, asn, csp, cluster_idx: clusterIdx, degree, color: nodeColor, node_size: nodeSize } });
    });
    pairs.forEach((p, idx)=>{
      const a = String(p.a||'');
      const b = String(p.b||'');
      const score = Number(p.score || 0);
      const ca = Number(ipToCluster.get(a) || 0);
      const cb = Number(ipToCluster.get(b) || 0);
      const sameCluster = (p.same_cluster != null) ? !!p.same_cluster : (ca > 0 && cb > 0 && ca === cb);
      const edgeColor = sameCluster ? getClusterColor(Math.max(0, ca - 1), clusterCount) : '#9bb0c4';
      const edgeStyle = score >= minScore ? 'solid' : 'dashed';
      const edgeOpacity = sameCluster ? 0.86 : 0.55;
      elements.push({
        data: {
          id: `e${idx}`,
          source: a,
          target: b,
          score: score,
          evidence: p.evidence || [],
          edge_color: edgeColor,
          edge_style: edgeStyle,
          edge_opacity: edgeOpacity,
          same_cluster: sameCluster ? 1 : 0
        }
      });
    });

    return elements;
  }

  function chooseLayout(nodes, edges){
    return (nodes <= IP_REL_GRAPH_COSE_NODE_LIMIT && edges <= IP_REL_GRAPH_COSE_EDGE_LIMIT)
      ? { name: 'cose', animate: false, padding: 30, componentSpacing: 80, nodeRepulsion: 5000 }
      : { name: 'grid', animate: false, fit: true, padding: 30 };
  }

  function graphStyle(){
    return [
      { selector: 'node', style: {
        'label': 'data(label)',
        'font-size': 10,
        'text-valign': 'center',
        'text-halign': 'center',
        'background-color': 'data(color)',
        'color': '#ffffff',
        'width': 'data(node_size)',
        'height': 'data(node_size)'
      }},
      { selector: 'edge', style: {
        'width': 'mapData(score, 0, 100, 1, 6)',
        'line-color': 'data(edge_color)',
        'line-style': 'data(edge_style)',
        'curve-style': 'bezier',
        'opacity': 'data(edge_opacity)'
      }},
      { selector: 'node:selected', style: { 'border-width': 3, 'border-color': '#ffb703' } },
      { selector: 'edge:selected', style: { 'line-color': '#ff006e', 'opacity': 1.0 } }
    ];
  }

  function nodeDetails(cache, d){
    const f = cache.ip_features?.[d.id] || {};
    return {
      type: 'ip',
      ip: d.id,
      country: f.country || '-',
      asn: f.asn || '-',
      as_owner: f.as_owner || '-',
      network: f.network || '-',
      rir: f.rir || '-',
      rdap_name: f.rdap_name || '-',
      rdap_type: f.rdap_type || '-',
      jarm: f.jarm || '-',
      cert_sha256: f.cert_sha256 || '-',
      vt_engine_positive_count: f.vt_engine_positive_count || 0,
      csp: f.csp_label || '-',
      cluster_index: d.cluster_idx || 0,
      degree: d.degree || 0,
      malicious: f.malicious || 0,
      suspicious: f.suspicious || 0
    };
  }

  function edgeDetails(d){
    return {
      type: 'pair',
      a: d.source,
      b: d.target,
      score: d.score,
      same_cluster: !!d.same_cluster,
      evidence: d.evidence || []
    };
  }

  function create({document, getCache, getCytoscape, onInstance}){
    let active = null;

    function clear(){
      const previous = active;
      active = null; // retire handlers before the library starts disposal
      onInstance(null, '');
      if(previous){
        try{ previous.cy.destroy(); }catch(e){}
      }
      for(const id of ['ipRelGraph', 'ipRelGraphDetails']){
        const node = document.getElementById(id);
        if(node) node.textContent = '';
      }
    }

    function unavailable(el, message){
      clear();
      const notice = document.createElement('div');
      notice.style.cssText = 'padding:12px;color:#5b6a77;';
      notice.textContent = message;
      el.appendChild(notice);
    }

    function render(){
      const cache = getCache();
      const el = document.getElementById('ipRelGraph');
      const details = document.getElementById('ipRelGraphDetails');
      if(!el) return clear();
      const selection = selectGraph(cache);
      const cytoscape = getCytoscape();
      if(!selection || typeof cytoscape !== 'function'){
        return unavailable(el, !selection ? 'Run Relationships first.' : 'Cytoscape not available (CDN blocked?).');
      }
      const {pairs, nodesSet, serverNodes, total} = selection;
      const clusters = Array.isArray(cache.clusters) ? cache.clusters : [];
      const minScore = Number(cache.min_score ?? 40);
      if(!pairs.length){
        unavailable(el, 'No pairs available for graph rendering.');
        if(details) details.textContent = `No graphable pairs.\nPairs: ${total} / MinScore: ${minScore}`;
        return;
      }
      const signature = buildIpRelGraphSignature(cache, pairs, nodesSet, minScore);
      const limited = pairs.length < total
        ? `\nRendered with caps: ${nodesSet.size}/${IP_REL_GRAPH_NODE_RENDER_LIMIT} nodes, ${pairs.length}/${total} edges.` : '';
      const summary = `Clusters: ${clusters.length} / MinScore: ${minScore}`;
      // Equal topology does not imply equal provider details or evidence.
      if(active && active.cache === cache && active.signature === signature && active.el === el){
        try{
          active.cy.resize();
          active.cy.fit(undefined, 30);
        }catch(e){}
        if(details) details.textContent = `Click a node/edge to see details.\n${summary}${limited}`;
        return;
      }
      clear();
      const layout = chooseLayout(nodesSet.size, pairs.length);
      const elements = buildElements(cache, selection, clusters, minScore);
      const cy = cytoscape({container:el, elements, style:graphStyle(), layout});
      const owner = active = {cache, signature, el, cy};
      onInstance(cy, signature);
      if(details){
        details.textContent = `Click a node/edge to see details. Keyboard users can use the equivalent pair and cluster controls in Table view.\n${summary} / Layout: ${layout.name}${serverNodes ? ' / Server graph' : ''}${limited}`;
      }
      function inspect(type, describe){
        cy.on('tap', type, event=>{
          if(!details || owner !== active || cache !== getCache()) return;
          details.textContent = JSON.stringify(describe(event.target.data()), null, 2);
        });
      }
      inspect('node', data=>nodeDetails(cache, data));
      inspect('edge', edgeDetails);
    }

    return {render, clear};
  }
  return {create};
});
