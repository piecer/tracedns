/* Country map presentation only. The application owns requests for new analyses. */
(function(root, factory){
  const api = factory();
  if(typeof module === 'object' && module.exports) module.exports = api;
  else root.TraceRelationshipMap = api;
})(globalThis.window || globalThis, () => {
  'use strict';

  function projectLatLon(lat, lon, width, height){
    const x = ((lon + 180) / 360) * width;
    const y = ((90 - lat) / 180) * height;
    return [x, y];
  }

  function projectLonLat(lon, lat, width, height){
    return projectLatLon(lat, lon, width, height);
  }

  function buildSvgMap(document, el, width, height){
    el.innerHTML = '';
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
    svg.setAttribute('width', '100%');
    svg.setAttribute('height', '100%');
    svg.setAttribute('preserveAspectRatio', 'xMidYMid meet');
    svg.style.display = 'block';

    const bg = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
    bg.setAttribute('x', '0');
    bg.setAttribute('y', '0');
    bg.setAttribute('width', String(width));
    bg.setAttribute('height', String(height));
    bg.setAttribute('fill', '#f8fbff');
    bg.setAttribute('stroke', '#d7e4eb');
    bg.setAttribute('stroke-width', '1');
    svg.appendChild(bg);

    for(let lon=-180; lon<=180; lon+=60){
      const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
      const x = ((lon + 180) / 360) * width;
      line.setAttribute('x1', String(x));
      line.setAttribute('x2', String(x));
      line.setAttribute('y1', '0');
      line.setAttribute('y2', String(height));
      line.setAttribute('stroke', '#e6eef5');
      line.setAttribute('stroke-width', '1');
      svg.appendChild(line);
    }
    for(let lat=-60; lat<=60; lat+=30){
      const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
      const y = ((90 - lat) / 180) * height;
      line.setAttribute('x1', '0');
      line.setAttribute('x2', String(width));
      line.setAttribute('y1', String(y));
      line.setAttribute('y2', String(y));
      line.setAttribute('stroke', '#e6eef5');
      line.setAttribute('stroke-width', '1');
      svg.appendChild(line);
    }

    el.appendChild(svg);
    return svg;
  }

  function geojsonToPath(feature, width, height){
    const geom = feature && feature.geometry;
    if(!geom) return '';
    const type = geom.type;
    const coords = geom.coordinates || [];
    const parts = [];

    const ringToPath = (ring)=>{
      if(!Array.isArray(ring) || ring.length < 2) return '';
      let d = '';
      ring.forEach((pt, idx)=>{
        const lon = Number(pt[0]);
        const lat = Number(pt[1]);
        if(!Number.isFinite(lon) || !Number.isFinite(lat)) return;
        const [x, y] = projectLonLat(lon, lat, width, height);
        d += (idx === 0 ? 'M' : 'L') + x.toFixed(2) + ' ' + y.toFixed(2) + ' ';
      });
      return d + 'Z ';
    };

    if(type === 'Polygon'){
      coords.forEach(ring=>{ parts.push(ringToPath(ring)); });
    } else if(type === 'MultiPolygon'){
      coords.forEach(poly=>{
        (poly || []).forEach(ring=>{ parts.push(ringToPath(ring)); });
      });
    }

    return parts.join('');
  }

  function getIpRelMapRadius(ipCount, maxCount){
    const count = Math.max(0, Number(ipCount || 0));
    const maximum = Math.max(1, Number(maxCount || 1));
    return 12 + 20 * Math.sqrt(Math.min(1, count / maximum));
  }

  function formatIpRelCountrySummary(row){
    const country = String((row && row.country) || 'Unknown').toUpperCase();
    const ipCount = Math.max(0, Number((row && row.ip_count) || 0));
    const malicious = Math.max(0, Number((row && row.malicious_ips) || 0));
    const ratio = ipCount > 0 ? Math.round((malicious / ipCount) * 100) : 0;
    return `${country}: ${ipCount} IPs, ${malicious} malicious (${ratio}%)`;
  }

  function renderIpRelCountrySummary(document, rows){
    const summary = document.getElementById('ipRelMapSummary');
    if(!summary) return;
    summary.innerHTML = '';
    const values = (Array.isArray(rows) ? rows : [])
      .filter(row=>Number((row && row.ip_count) || 0) > 0)
      .slice()
      .sort((a, b)=>Number(b.ip_count || 0) - Number(a.ip_count || 0));
    if(!values.length){
      const item = document.createElement('li');
      item.textContent = 'No country risk values are available.';
      summary.appendChild(item);
      return;
    }
    values.forEach(row=>{
      const item = document.createElement('li');
      item.textContent = formatIpRelCountrySummary(row);
      summary.appendChild(item);
    });
  }

  function buildIpRelMapSignature(cache, width, height){
    const rows = Array.isArray(cache && cache.country_summary) ? cache.country_summary.slice() : [];
    rows.sort((a, b)=>String((a && a.country) || '').localeCompare(String((b && b.country) || '')));
    const rowSig = rows.map(row=>[
      String((row && row.country) || ''),
      Number((row && row.ip_count) || 0),
      Number((row && row.malicious_ips) || 0),
      Number((row && row.suspicious_ips) || 0),
      Number((row && row.asn_count) || 0)
    ].join(':')).join('|');
    return [Number(width || 0), Number(height || 0), rowSig].join('#');
  }

  // Share in-flight reads and cache only usable, local geometry. An unavailable
  // asset is retried on the next explicit render, never in a background loop.
  function cachedAsset(readAsset, path, valid){
    let pending;
    return () => {
      if(!pending){
        pending = Promise.resolve().then(() => readAsset(path))
          .then(response => response.ok ? response.json() : null)
          .then(data => {
            if(valid(data)) return data;
            pending = null;
            return null;
          }).catch(() => { pending = null; return null; });
      }
      return pending;
    };
  }

  function create({document, getCache, readAsset, isKeyboardActivation, onCountry}){
    const loadCentroids = cachedAsset(readAsset, '/country_centroids.json',
      data => data && typeof data === 'object' && !Array.isArray(data));
    const loadWorld = cachedAsset(readAsset, '/world_countries_110m.geojson',
      data => Array.isArray(data?.features));
    let generation = 0;
    let displayed = null;

    function invalidate(){
      generation++;
      displayed = null;
    }

    function clear(){
      invalidate();
      for(const id of ['ipRelMap', 'ipRelMapSummary']){
        const el = document.getElementById(id);
        if(el) el.textContent = '';
      }
    }

    function unavailable(el, message){
      displayed = null;
      const notice = document.createElement('div');
      notice.style.cssText = 'padding:12px;color:#5b6a77;';
      notice.textContent = message;
      el.textContent = '';
      el.appendChild(notice);
    }

    async function render(){
      const cache = getCache();
      const el = document.getElementById('ipRelMap');
      if(!el) return;
      const version = generation;
      const current = () => cache === getCache() && version === generation &&
        !document.getElementById('ipRelMapView')?.hidden;
      const rows = cache?.country_summary;
      renderIpRelCountrySummary(document, rows);
      if(!Array.isArray(rows)) return unavailable(el, 'Run Relationships first.');

      const centroids = await loadCentroids();
      if(!current()) return;
      if(!centroids) return unavailable(el, 'country_centroids.json not available.');
      const world = await loadWorld();
      if(!current()) return;
      if(!world) return unavailable(el, 'world_countries_110m.geojson not available.');

      const rect = el.getBoundingClientRect();
      const width = Math.max(520, Math.round(rect.width || 520));
      const height = Math.max(520, Math.round(rect.height || 520));
      const signature = buildIpRelMapSignature(cache, width, height);
      if(displayed?.cache === cache && displayed.signature === signature) return;
      const svg = buildSvgMap(document, el, width, height);
      displayed = {cache, signature, svg};

      const landGroup = document.createElementNS('http://www.w3.org/2000/svg', 'g');
      landGroup.setAttribute('fill', '#eef3f8');
      landGroup.setAttribute('stroke', '#c7d6e4');
      landGroup.setAttribute('stroke-width', '0.7');
      svg.appendChild(landGroup);

      world.features.forEach(feat=>{
        const d = geojsonToPath(feat, width, height);
        if(!d) return;
        const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
        path.setAttribute('d', d.trim());
        landGroup.appendChild(path);
      });

      const maxCount = Math.max(1, ...rows.map(x=>Number(x.ip_count||0)));
      const toColor = (ratio)=>{
        const r = Math.max(0, Math.min(1, Number(ratio||0)));
        const rr = Math.round(60 + (220-60)*r);
        const gg = Math.round(180 + (60-180)*r);
        const bb = 80;
        return `rgb(${rr},${gg},${bb})`;
      };

      rows.forEach(row=>{
        const cc = String(row.country || '').toUpperCase();
        const c = centroids[cc];
        if(!c || !Array.isArray(c) || c.length < 2) return;
        const ipCount = Number(row.ip_count || 0);
        if(!ipCount) return;

        const mal = Number(row.malicious_ips || 0);
        const ratio = mal / Math.max(1, ipCount);
        const radius = getIpRelMapRadius(ipCount, maxCount);
        const lat = Number(c[0]);
        const lon = Number(c[1]);
        if(!Number.isFinite(lat) || !Number.isFinite(lon)) return;

        const [x, y] = projectLatLon(lat, lon, width, height);
        const circle = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
        circle.setAttribute('cx', String(x));
        circle.setAttribute('cy', String(y));
        circle.setAttribute('r', String(radius));
        circle.setAttribute('fill', toColor(ratio));
        circle.setAttribute('fill-opacity', '0.78');
        circle.setAttribute('stroke', '#1b2a41');
        circle.setAttribute('stroke-width', '1');
        circle.style.cursor = 'pointer';
        circle.setAttribute('role', 'button');
        circle.setAttribute('tabindex', '0');
        circle.setAttribute('aria-label', `${cc}: ${ipCount} IPs, ${mal} malicious. Analyze this country`);

        const title = document.createElementNS('http://www.w3.org/2000/svg', 'title');
        title.textContent = `${cc}  IPs:${ipCount}  M:${mal}`;
        circle.appendChild(title);

        const activateCountry = async ()=>{
          if(!current() || displayed?.svg !== svg) return;
          const ipFeat = cache.ip_features || {};
          const ips = Object.keys(ipFeat).filter(ip=> String((ipFeat[ip]||{}).country||'').toUpperCase() === cc);
          await onCountry(ips);
        };
        circle.addEventListener('click', activateCountry);
        circle.addEventListener('keydown', event=>{
          if(!isKeyboardActivation(event)) return;
          event.preventDefault();
          void activateCountry();
        });

        svg.appendChild(circle);
      });
    }

    return {render, clear, invalidate};
  }
  return {create, getIpRelMapRadius, formatIpRelCountrySummary};
});
