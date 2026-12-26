/* Definition-only progressive VT owner. DNS/Add keep their original result. */
(() => {
  'use strict';
  const ROOT = '/domain-precheck/vt-jobs';
  const TERMINAL = new Set(['completed', 'partial', 'cancelled']);
  const STATES = new Set(['queued', 'running', ...TERMINAL]);
  const ID = /^[a-f0-9]{32}$/;
  const ACK_MS = 5000, POLL_MS = 500, MARGIN_MS = 2000;
  let active = null, pendingCreates = 0, wireToken;
  const now = () => performance.now();
  const current = owner => active === owner && !owner.retired && !window.TraceAuth?.accessInvalidated && owner.current();
  // A transport-only token suppresses generic non-security banners without
  // discarding a late create response when its presentation owner is replaced.
  function feedback(){
    if(!wireToken && window.TraceViewFeedback) wireToken = window.TraceViewFeedback.register('domain-verify-vt-wire', ()=>{}).begin('transport');
    return wireToken;
  }
  function status(owner, text){
    if(!current(owner)) return;
    const node = document.getElementById('domainVerifyVTStatus');
    if(node) node.textContent = text;
  }
  function bounded(work, timeoutMs, parent){
    const controller = new AbortController();
    const abort = () => controller.abort(new DOMException('Retired', 'AbortError'));
    if(parent?.aborted) abort(); else parent?.addEventListener('abort', abort, {once:true});
    const timer = setTimeout(()=>controller.abort(new DOMException('Deadline', 'TimeoutError')), Math.max(1, timeoutMs));
    let stopped;
    const cancelled = new Promise((_, reject)=>{
      stopped = ()=>reject(controller.signal.reason);
      if(controller.signal.aborted) stopped(); else controller.signal.addEventListener('abort', stopped, {once:true});
    });
    const operation = Promise.resolve().then(()=>{
      if(controller.signal.aborted) throw controller.signal.reason;
      return work(controller.signal);
    });
    return Promise.race([operation, cancelled]).finally(()=>{
      clearTimeout(timer); parent?.removeEventListener('abort', abort);
      controller.signal.removeEventListener('abort', stopped);
    });
  }
  function cancel(owner){
    if(!owner.id || owner.terminal || owner.cancelSent) return;
    owner.cancelSent = true;
    // Only cleanup discards its response. Abort the actual fetch on headers,
    // failure or deadline; do not await body.cancel(), which can reject or hang.
    // Keep this transport separate from the create ACK and presentation owners.
    const transport = new AbortController();
    void bounded(()=>window.fetch(`${ROOT}/${owner.id}/cancel`, {
      method:'POST', headers:{'Content-Type':'application/json'}, body:'{}', signal:transport.signal, feedback:feedback()
    }), ACK_MS).finally(()=>transport.abort()).catch(()=>{}); // Best effort only; never claim physical stop.
  }
  function abandon(owner){
    owner.retired = true;
    owner.poll.abort();
    cancel(owner);
  }
  function retire(){
    if(active) abandon(active);
    active = null;
    const node = document.getElementById('domainVerifyVTStatus');
    if(node) node.textContent = '';
  }
  function accept(owner, data){
    if(!data || typeof data.job_id !== 'string' || !ID.test(data.job_id) || (owner.id && data.job_id !== owner.id)) throw new Error('Invalid receipt');
    owner.id = data.job_id;
    if(!STATES.has(data.status) || !Number.isFinite(data.remaining_ms) || data.remaining_ms < 0 || data.remaining_ms > 20000 || !data.counts || !data.reports) throw new Error('Invalid receipt');
    if(TERMINAL.has(data.status)) owner.terminal = true;
    if(!current(owner) || owner.expired) cancel(owner);
    owner.deadline = Math.min(owner.deadline, now() + data.remaining_ms + MARGIN_MS);
    return data;
  }
  // Match Python round(float, 3), including exact binary ties-to-even.
  function round3(value){
    if(!value) return 0;
    const bits = new DataView(new ArrayBuffer(8));
    bits.setFloat64(0, value);
    const raw = bits.getBigUint64(0), exponent = Number((raw >> 52n) & 2047n) - 1023 - 52;
    let numerator = ((raw & ((1n << 52n) - 1n)) | (1n << 52n)) * 1000n;
    const denominator = exponent < 0 ? 1n << BigInt(-exponent) : 1n;
    if(exponent > 0) numerator <<= BigInt(exponent);
    let quotient = numerator / denominator;
    const twice = (numerator % denominator) * 2n;
    if(twice > denominator || (twice === denominator && quotient % 2n)) quotient++;
    return Number(quotient) / 1000;
  }
  function anomaly(reports, total){
    let mal = 0, sus = 0, malIps = 0, susIps = 0;
    const asns = new Map(), countries = new Map();
    const count = (map, value)=>{
      if(value == null || !String(value).trim()) return;
      const key = String(value).trim(); map.set(key, (map.get(key) || 0) + 1);
    };
    for(const report of reports){
      const m = Math.trunc(Number(report.malicious) || 0), s = Math.trunc(Number(report.suspicious) || 0);
      mal += m; sus += s; malIps += Number(m > 0); susIps += Number(s > 0);
      count(asns, report.asn); count(countries, report.country);
    }
    const top = map=>[...map].sort((a,b)=>b[1]-a[1] || (a[0]<b[0] ? -1 : a[0]>b[0] ? 1 : 0)).slice(0,3);
    const topAsn = top(asns), topCountry = top(countries);
    const share = (topRows, map)=>topRows.length ? topRows[0][1] / [...map.values()].reduce((a,b)=>a+b,0) : 0;
    const mr = malIps / Math.max(1,total), sr = susIps / Math.max(1,total);
    return {score:Math.trunc(100*mr)*2 + Math.trunc(100*sr) + mal*5 + sus*2 + Math.trunc(10*share(topAsn,asns)) + Math.trunc(8*share(topCountry,countries)),
      signals:{malicious_ratio:round3(mr),suspicious_ratio:round3(sr),malicious_total:mal,suspicious_total:sus,
        unique_asn:asns.size,unique_country:countries.size,top_asn:topAsn,top_country:topCountry}};
  }
  function coverage(total, completed, state){
    if(state === 'disabled') return 'disabled';
    if(completed && completed === total) return 'completed';
    if(completed) return 'partial';
    return ['pending','queued','running'].includes(state) ? 'pending' : 'unavailable';
  }
  function validPlan(plan, result){
    const ip = value=>typeof value === 'string' && /^\d{1,3}(?:\.\d{1,3}){3}$/.test(value) && value.split('.').every(part=>String(Number(part)) === part && Number(part) <= 255);
    const integer = (value, min, max)=>Number.isSafeInteger(value) && value >= min && value <= max;
    if(plan.version !== 1 || !Array.isArray(plan.ips) || plan.ips.length > 5000 || !plan.ips.every(ip) ||
       !integer(plan.budget,0,5000) || !integer(plan.workers,1,32) || !Array.isArray(plan.candidates) || plan.candidates.length > 100) return false;
    const indices = new Set();
    return plan.candidates.every(cohort=>{
      if(!cohort || !integer(cohort.index,0,(result.decoder_candidates?.length || 0)-1) || indices.has(cohort.index) ||
         !Array.isArray(cohort.ips) || cohort.ips.length > 200 || !cohort.ips.every(ip) || cohort.ip_count !== cohort.ips.length) return false;
      indices.add(cohort.index);return true;
    });
  }
  function project(owner, data){
    const reports = data.reports || {};
    for(const row of owner.result.ip_rows || []){
      row.vt = Object.hasOwn(reports,row.ip) ? reports[row.ip] : null;
      row.vt_status = owner.planned && !owner.planned.has(row.ip) ? 'excluded' : coverage(1,Number(!!row.vt),data.status);
    }
    for(const row of owner.result.decoder_candidates || []){
      row.vt_status = data.status === 'disabled' ? 'disabled' : 'unavailable';
      row.anomaly_score = null; row.vt_summary = null;
    }
    for(const cohort of owner.cohorts){
      const row = owner.result.decoder_candidates?.[cohort.index];
      if(!row) continue;
      // Duplicate IP contributions and denominators match the actual Python
      // producer. sample_ips is never an enrichment input.
      const found = cohort.ips.filter(ip=>Object.hasOwn(reports,ip)).map(ip=>reports[ip]);
      row.vt_status = cohort.ips.some(ip=>owner.planned.has(ip)) ? coverage(cohort.ip_count,found.length,data.status) : 'excluded';
      const calculated = found.length ? anomaly(found,cohort.ip_count) : null;
      row.anomaly_score = calculated ? calculated.score : null;
      row.vt_summary = calculated ? {...calculated.signals,completed:found.length,total:cohort.ip_count,
        vt_attempted_total:data.counts?.attempted || 0} : null;
    }
    owner.result.vt = data;
    const focused = document.activeElement;
    const panel = focused?.closest?.('#domainverify .verify-evidence');
    const index = panel ? [...panel.querySelectorAll('button')].indexOf(focused) : -1;
    owner.onUpdate(owner.result);
    // Enrichment does not replace the user's current page or button owner.
    // Reuse the exact control (its callback still owns this same result/page).
    if(index >= 0 && !focused.isConnected && current(owner)){
      const replacement = panel.querySelectorAll('button')[index];
      if(replacement && replacement.textContent === focused.textContent && replacement.disabled === focused.disabled){
        replacement.replaceWith(focused); focused.focus({preventScroll:true});
      }
    }
  }
  function patch(owner, data){
    if(!current(owner)) return;
    project(owner, data);
    const c = data.counts || {}, t = data.timings || {}, dns = owner.result.timings || {};
    status(owner, `VT ${data.status} — completed ${c.completed || 0}/${c.selected || 0}; pending ${c.pending || 0}; failed ${c.failed || 0}; omitted ${c.omitted || 0}; skipped ${c.skipped || 0}. DNS ${dns.dns_ms || 0} ms; analysis ${dns.analysis_ms || 0} ms; VT elapsed ${t.elapsed_ms || 0} ms, lookup ${t.lookup_ms || 0} ms, cache wait ${t.cache_wait_ms || 0} ms, inflight wait ${t.inflight_wait_ms || 0} ms, flush ${t.flush_ms || 0} ms.`);
  }
  function pause(owner, ms){
    return new Promise((resolve, reject)=>{
      const signal = owner.poll.signal;
      const stop = ()=>{clearTimeout(timer);reject(new DOMException('Retired', 'AbortError'));};
      const timer = setTimeout(()=>{signal.removeEventListener('abort', stop);resolve();},ms);
      if(signal.aborted) stop(); else signal.addEventListener('abort',stop,{once:true});
    });
  }
  async function run(result, {current:isCurrent, onUpdate}){
    retire();
    if(!result?.vt_plan) return; // Mixed-version replies never invent work.
    const owner = active = {result, current:isCurrent, onUpdate, retired:false, cohorts:[], poll:new AbortController(), deadline:now()+22000};
    if(!current(owner)) return;
    const plan = result.vt_plan;
    const disabled = result.include_vt === false || ['DHT','RPC'].includes(result.selected_type) || plan.status === 'disabled';
    if(disabled || plan.status !== 'ready' || !validPlan(plan,result) || pendingCreates >= 4){
      project(owner, {status:disabled ? 'disabled' : 'unavailable',reports:{}});
      status(owner, disabled ? 'VT disabled' : 'VT unavailable — DNS facts retained; no automatic retry.');
      return;
    }
    owner.cohorts = plan.candidates;
    owner.planned = new Set(plan.ips);
    project(owner, {status:'pending',reports:{}});
    status(owner, 'VT pending — DNS facts available; preparing enrichment.');
    try {
      let data;
      pendingCreates++;
      try {
        data = await bounded(async signal=>{
          const response = await window.fetch(ROOT, {method:'POST', headers:{'Content-Type':'application/json'},
            body:JSON.stringify({ips:plan.ips, budget:plan.budget, workers:plan.workers}), signal, feedback:feedback()});
          if(!response.ok) throw new Error('Unavailable');
          return accept(owner, await response.json());
        }, ACK_MS); // Not tied to presentation retirement or Add ownership.
      } finally { pendingCreates--; }
      while(current(owner) && !owner.expired){
        patch(owner, data);
        if(owner.terminal) return;
        const remaining = owner.deadline - now();
        if(remaining <= 0) throw new Error('Deadline');
        await pause(owner, Math.min(POLL_MS, remaining));
        if(!current(owner)) {abandon(owner);return;}
        const timeoutMs = Math.min(ACK_MS, owner.deadline - now());
        if(timeoutMs <= 0) throw new Error('Deadline');
        data = accept(owner, await bounded(signal=>window.TraceAuth.readJSON(`${ROOT}/${owner.id}`, {
          method:'GET', signal, timeoutMs, feedback:feedback()
        }), timeoutMs, owner.poll.signal));
      }
      if(!current(owner)) abandon(owner);
    } catch (_) {
      owner.expired = true;
      cancel(owner);
      if(current(owner)){
        project(owner, {...(result.vt || {}),status:'unavailable'});
        status(owner, `VT unavailable — DNS facts retained; no automatic retry. ${owner.id ? 'Cancellation requested (best effort).' : 'Create outcome may be unknown.'}`);
      }
    }
  }
  window.TraceDomainVerifyVT = Object.freeze({run, retire});
})();
