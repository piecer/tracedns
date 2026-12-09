/* Bounded delivery-health parsing and an explicitly installed page owner. */
(function(root, factory){
  const api = factory();
  if(typeof module === 'object' && module.exports) module.exports = api;
  else root.TraceDeliveryHealth = api;
})(typeof window !== 'undefined' ? window : globalThis, () => {
  'use strict';
  const reasons = new Set([
    'delivery_storage', 'delivery_capacity', 'tracking_overflow', 'old_binding_blocked',
    'client_unavailable', 'configuration_unavailable', 'provider_auth', 'provider_tls',
    'provider_timeout', 'provider_transport', 'provider_rate_limit', 'provider_unavailable',
    'provider_response', 'provider_work_limit', 'attempts_exhausted', 'invalid_payload',
    'recovery_gap', 'receipt_persistence', 'history_persistence', 'delivery_unknown',
    'destination_disabled', 'destination_invalid', 'adapter_unapplied', 'removal_disabled',
    'tls_config', 'tls_error', 'provider_transient', 'provider_http', 'provider_protocol',
    'transport_error', 'response_limit', 'attribute_limit', 'payload_invalid', 'payload_limit',
    'sighting_absent'
  ]);
  const count = n => typeof n === 'number' && Number.isInteger(n) && n >= 0 && n <= 2 ** 63;
  const optionalCount = n => n === null || count(n);
  const flag = n => typeof n === 'boolean';
  const reason = n => n === null || typeof n === 'string' && reasons.has(n);
  const enumeration = values => n => values.includes(n);
  function closed(value, fields){
    if(value === null || typeof value !== 'object' || Array.isArray(value)) return false;
    const keys = Reflect.ownKeys(value);
    return keys.length === Object.keys(fields).length && Object.entries(fields).every(([key, validate]) => {
      const d = Object.getOwnPropertyDescriptor(value, key);
      return d && d.enumerable && Object.hasOwn(d, 'value') && validate(d.value);
    });
  }
  const channel = value => closed(value, {enabled:flag, pending:count, blocked:count,
    last_success_at:optionalCount, last_error:reason});
  const progressChannel = c => closed(c, {
    state:enumeration(['disabled','idle','queued','retry_wait','blocked','active','stalled','unavailable']),
    last_attempt_at:optionalCount, in_flight_age_seconds:optionalCount
  });
  function validate(value){
    const extended = {
      progress_version:enumeration([1]), counts_age_seconds:optionalCount,
      progress:p => closed(p, {
        state:enumeration(['not_started','idle','active','stalled','recovering','failed','stopping','stopped']),
        operation:enumeration([null,'recover_storage','seal_batches','claim','provider_step','finish_step','observation_hook','sightings_step']),
        channel:enumeration([null,'teams','misp']), last_progress_at:optionalCount,
        last_progress_age_seconds:optionalCount, in_flight_age_seconds:optionalCount, stall_after_seconds:count,
        channels:c => closed(c, {teams:progressChannel, misp:progressChannel})
      }),
      recovery:r => closed(r, {state:enumeration(['ready','recovering','backoff','uncertain','stopped','failed']),
        retry_in_seconds:optionalCount, targets_rebaselining:count, absence_state:enumeration(['ready','awaiting_full','unknown'])}),
      lookup:l => closed(l, {last_attempt_at:optionalCount,last_success_at:optionalCount,in_flight:count,
        failed_targets:count,uncertain_targets:count,coverage:enumeration(['complete','partial','unknown']),counts_stale:flag})
    };
    if(!closed(value, {
      ...(value && Object.hasOwn(value, 'progress_version') ? extended : {}),
      status:enumeration(['disabled','ok','degraded','blocked']), observation_policy:enumeration(['continue']),
      storage_ok:flag, worker_running:flag, coverage:enumeration(['covered','gap','rebaselining']),
      accounting_complete:flag, missed_total:count, missed_unpersisted:count, failed_total:count,
      acked_total:count, pending:count, retry_wait:count, blocked:count, oldest_pending_age_seconds:optionalCount,
      capacity:v => closed(v, {used_receipts:count, max_receipts:count, used_payload_bytes:count, max_payload_bytes:count}),
      channels:v => closed(v, {teams:channel, misp:channel}), tracking_complete:flag, counts_stale:flag, last_error:reason
    })) throw new Error('Invalid health');
    return value;
  }
  const number = n => Number.isSafeInteger(n) ? String(n) : 'precision unavailable';
  const errorText = code => code === null ? 'no reported error' : code.replaceAll('_', ' ');
  function timestamp(n){
    if(n === null) return 'unknown';
    if(!Number.isSafeInteger(n) || n > 8640000000000) return 'precision unavailable';
    return new Date(n * 1000).toISOString();
  }
  function capacity(used, max){
    if(!Number.isSafeInteger(used) || !Number.isSafeInteger(max) || max <= 0 || used > max) return 'unknown';
    return `${number(used)} / ${number(max)} (${(used / max * 100).toFixed(1)}%)`;
  }
  async function readHealth(response, signal){
    if(!response.ok || !response.body) throw new Error('Health unavailable');
    const reader = response.body.getReader();
    const cancel = () => { reader.cancel().catch(() => {}); };
    signal.addEventListener('abort', cancel, {once:true});
    let length = 0;
    let text = '';
    const decoder = new TextDecoder('utf-8', {fatal:true});
    try {
      if(signal.aborted) throw new Error('Health cancelled');
      while(true){
        const {done, value} = await reader.read();
        if(signal.aborted) throw new Error('Health cancelled');
        if(done) break;
        length += value.byteLength;
        if(length > 4096) throw new Error('Health too large');
        text += decoder.decode(value, {stream:true});
      }
      text += decoder.decode();
      // Check integer wire tokens before JSON.parse can round them. Strings are
      // consumed whole, so numbers inside strings are never treated as counters.
      for(const token of text.matchAll(/"(?:\\.|[^"\\])*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g)){
        if(token[0].startsWith('"')) continue;
        if(!/^(0|[1-9]\d*)$/.test(token[0]) || BigInt(token[0]) > 9223372036854775807n) throw new Error('Invalid counter');
      }
      return validate(JSON.parse(text));
    } finally {
      signal.removeEventListener('abort', cancel);
      cancel();
      reader.releaseLock();
    }
  }
  // Keep browser globals live: auth and test clocks may wrap them after install.
  function install({window, document, fetch = (...args) => window.fetch(...args),
    setTimeout = (...args) => globalThis.setTimeout(...args),
    clearTimeout = (...args) => globalThis.clearTimeout(...args),
    performance = {now:() => globalThis.performance.now()}}){
    const panel = document.getElementById('deliveryHealth');
    if(!panel || !window.TraceAuth) return;
    const status = document.getElementById('deliveryStatus');
    const details = document.getElementById('deliveryDetails');
    const checked = document.getElementById('deliveryChecked');
    const disclosure = document.getElementById('deliveryDisclosure');
    const warnings = document.getElementById('deliveryWarnings');
    const menu = document.getElementById('menuDelivery');
    const badge = document.getElementById('deliveryAttention');
    function attention(message){
      if(menu){
        menu.setAttribute('data-attention', message ? 'true' : 'false');
        menu.setAttribute('aria-label', message ? `Delivery — attention needed: ${message}` : 'Delivery');
        menu.title = message || 'Notification health and delivery diagnostics';
      }
      if(badge){ badge.hidden = !message; badge.textContent = message ? 'Attention' : ''; }
    }
    const feedback = window.TraceViewFeedback?.register('delivery-health', state => {
      if(state.error) status.setAttribute('data-feedback-id', state.error.identity);
      else status.removeAttribute('data-feedback-id');
    });
    let lastGood = false;
    let incompleteSeen = false;
    let lastLines = ['Unknown — no successful health read yet.'];
    let lastHeadline = '';
    function renderDetails(){
      const fragment = document.createDocumentFragment();
      if(!disclosure || disclosure.open){
        for(const line of lastLines){
          const p = document.createElement('p');
          p.textContent = line;
          fragment.appendChild(p);
        }
      }
      details.replaceChildren(fragment);
    }
    if(disclosure) disclosure.addEventListener('toggle', renderDetails);
    function render(h){
      const unsafe = JSON.stringify(h, (_, v) => typeof v === 'number' && !Number.isSafeInteger(v) ? 'UNSAFE' : v).includes('UNSAFE');
      incompleteSeen = incompleteSeen || !h.accounting_complete || unsafe;
      const enabled = Object.values(h.channels).some(c => c.enabled);
      const currentIssue = ['degraded','blocked'].includes(h.status) || !h.storage_ok ||
        h.blocked > 0 || h.retry_wait > 0 || h.last_error !== null || (enabled && !h.worker_running) ||
        Object.values(h.channels).some(c => c.blocked > 0 || c.last_error !== null);
      const evidenceIssue = incompleteSeen || h.missed_total > 0 || h.missed_unpersisted > 0 ||
        h.failed_total > 0 || h.coverage !== 'covered' || !h.tracking_complete || h.counts_stale;
      const p = h.progress, r = h.recovery, l = h.lookup;
      const progressIssue = h.progress_version === 1 && (
        ['failed','stalled','recovering'].includes(p.state) ||
        Object.entries(p.channels).some(([key,c]) => ['blocked','retry_wait','stalled'].includes(c.state) ||
          (h.channels[key].enabled && c.state === 'unavailable')) ||
        ['recovering','backoff','uncertain','failed'].includes(r.state) || (enabled && r.state === 'stopped') ||
        r.targets_rebaselining > 0 || r.absence_state !== 'ready' ||
        l.coverage !== 'complete' || l.counts_stale || l.failed_targets > 0 || l.uncertain_targets > 0);
      // A quiet backend status cannot erase retained loss or uncertain coverage.
      // Ordinary queued work and intentionally disabled channels are not errors.
      attention(currentIssue || evidenceIssue || progressIssue
        ? 'Review current warnings or retained delivery loss.' : '');
      lastHeadline = [
        `Backend delivery status: ${h.status}.`,
        `Worker: ${h.worker_running ? 'running' : 'not running'}; ${h.progress_version === 1 ? 'progress: ' + h.progress.state : 'progress unavailable on this server'}.`
      ].join(' ');
      const cautions = [
        `${number(h.missed_total)} not admitted (durable); ${number(h.missed_unpersisted)} volatile known misses; ${number(h.failed_total)} failed (historical terminal). Unit: destination-items.`,
        incompleteSeen ? 'Accounting incomplete — lower bound; total loss unknown.' : 'Accounting complete for this epoch.',
        h.blocked ? `${number(h.blocked)} currently blocked.` : '',
        !h.storage_ok ? 'Storage degraded.' : '',
        h.coverage !== 'covered' ? `Coverage: ${h.coverage}.` : '',
        !h.tracking_complete ? 'Tracking incomplete.' : '',
        h.counts_stale ? 'Counts stale.' : '',
        h.lookup && (h.lookup.coverage !== 'complete' || h.lookup.counts_stale || h.lookup.failed_targets || h.lookup.uncertain_targets)
          ? `Source coverage: ${h.lookup.coverage}; ${number(h.lookup.failed_targets)} failed, ${number(h.lookup.uncertain_targets)} uncertain targets${h.lookup.counts_stale ? '; lookup counts stale' : ''}.` : ''
      ].filter(Boolean).join(' ');
      status.textContent = lastHeadline;
      if(warnings) warnings.textContent = cautions;
      const lines = [
        `${number(h.missed_total)} destination-items not admitted (durably recorded).`,
        `Volatile known misses: ${number(h.missed_unpersisted)} — not included in the durable count; may be lost on restart.`,
        incompleteSeen ? 'Accounting incomplete: known misses are a lower bound; total loss unknown.' : 'Accounting complete for this epoch.',
        `Pending: ${number(h.pending)} · Retrying: ${number(h.retry_wait)} · Blocked: ${number(h.blocked)}`,
        `Failed: ${number(h.failed_total)} · ACKed: ${number(h.acked_total)}`,
        `Storage: ${h.storage_ok ? 'available' : 'degraded'} · Worker: ${h.worker_running ? 'running' : 'not running'}`,
        `Coverage: ${h.coverage} · Tracking: ${h.tracking_complete ? 'complete' : 'incomplete'} · ${h.counts_stale ? 'Counts stale' : 'Counts from last cached sample'}`,
        `Oldest outstanding age: ${h.oldest_pending_age_seconds === null ? 'unknown' : number(h.oldest_pending_age_seconds) + ' seconds'}`,
        `Receipt capacity: ${capacity(h.capacity.used_receipts, h.capacity.max_receipts)}`,
        `Payload capacity (bytes): ${capacity(h.capacity.used_payload_bytes, h.capacity.max_payload_bytes)}`,
        `Delivery error: ${errorText(h.last_error)}`
      ];
      for(const [key, title] of [['teams','Teams'], ['misp','MISP']]){
        const c = h.channels[key];
        lines.push(`${title}: ${c.enabled ? 'enabled' : 'disabled'} · ${errorText(c.last_error)} · Pending: ${number(c.pending)} · Blocked: ${number(c.blocked)} · Last success: ${timestamp(c.last_success_at)}`);
      }
      if(h.progress_version === 1){
        const p = h.progress, r = h.recovery, l = h.lookup;
        const age = n => n === null ? 'unknown' : number(n) + ' seconds';
        lines.push(`Progress: ${p.state} · Operation: ${p.operation === null ? 'none' : p.operation.replaceAll('_',' ')} · Channel: ${p.channel || 'none'} · In-flight: ${age(p.in_flight_age_seconds)} · Last boundary: ${age(p.last_progress_age_seconds)} ago (${timestamp(p.last_progress_at)}) · Stall threshold: ${age(p.stall_after_seconds)}; no observed boundary progress is not proof of thread death.`);
        for(const [key,title] of [['teams','Teams'],['misp','MISP']]){
          const c = p.channels[key];
          lines.push(`${title} dispatch: ${c.state} · Last attempt: ${timestamp(c.last_attempt_at)} · In-flight: ${age(c.in_flight_age_seconds)}`);
        }
        lines.push(`Delivery storage recovery: ${r.state} · Retry in: ${age(r.retry_in_seconds)} · Targets rebaselining: ${number(r.targets_rebaselining)} · Full-only absence gate: ${r.absence_state}`);
        lines.push(`Source coverage: ${l.coverage} · Lookup in-flight: ${number(l.in_flight)} · Failed targets: ${number(l.failed_targets)} · Uncertain targets: ${number(l.uncertain_targets)} · ${l.counts_stale ? 'Lookup counts stale' : 'Lookup counts sampled'} · Last attempt: ${timestamp(l.last_attempt_at)} · Last accepted target success (not universal coverage): ${timestamp(l.last_success_at)}`);
        lines.push(`Count snapshot age: ${age(h.counts_age_seconds)} · ${h.counts_stale ? 'Counts stale' : 'Counts sampled'}; oldest outstanding age advances independently.`);
      }
      lastLines = lines;
      renderDetails();
      checked.textContent = 'Last successful health read: ' + new Date().toISOString();
      lastGood = true;
    }
    const intervalMs = 15000;
    const deadlineMs = 10000;
    let nextAttempt = 0;
    let timer = null;
    let active = null;
    let pageStopped = false;
    let permitted = true;
    function schedule(){
      clearTimeout(timer);
      if(!pageStopped && !document.hidden && permitted && !active){
        timer = setTimeout(poll, Math.max(0, nextAttempt - performance.now()));
      }
    }
    async function poll(){
      if(pageStopped || document.hidden || !permitted || active) return;
      if(performance.now() < nextAttempt) return schedule();
      const controller = new AbortController();
      active = controller;
      const token = feedback?.begin('/delivery-health?progress=1');
      nextAttempt = performance.now() + intervalMs;
      let abortListener;
      const aborted = new Promise((_, reject) => {
        abortListener = () => reject(new Error('Health read cancelled'));
        controller.signal.addEventListener('abort', abortListener, {once:true});
      });
      const deadline = setTimeout(() => controller.abort(), deadlineMs);
      const work = async () => {
        const user = await window.TraceAuth.ready;
        if(controller.signal.aborted) return;
        if(!user || !['admin', 'operator'].includes(user.role)){
          permitted = false;
          panel.hidden = true;
          attention('');
          return;
        }
        panel.hidden = false;
        // Auth can consume most of the deadline: pace actual requests too.
        nextAttempt = performance.now() + intervalMs;
        const response = await fetch('/delivery-health?progress=1', {cache:'no-store', signal:controller.signal, feedback:token});
        const health = await readHealth(response, controller.signal);
        if(!controller.signal.aborted){ render(health); feedback?.succeed(token); }
      };
      try {
        await Promise.race([work(), aborted]);
      } catch (error) {
        // TraceAuth deliberately exposes only this fixed local permission error,
        // never the server's body. Stop after revocation rather than spamming 403.
        if(error?.status === 401 || error?.status === 403){
          permitted = false;
          panel.hidden = true;
          details.replaceChildren();
          lastLines = [];
          lastHeadline = '';
          if(warnings) warnings.textContent = '';
          checked.textContent = 'Last successful health read: unknown';
          lastGood = false;
          attention('');
        }
        if(feedback && !window.TraceViewFeedback.current(token)) return;
        feedback?.fail(token, window.TraceViewFeedback.code(error));
        status.textContent = lastGood ? 'Delivery health unavailable — stale last successful snapshot. ' + lastHeadline : 'Delivery health unavailable — unknown.';
        if(permitted) attention('Delivery health unavailable; status is unknown or stale.');
      } finally {
        clearTimeout(deadline);
        controller.signal.removeEventListener('abort', abortListener);
        if(active === controller) active = null;
        // Pace from completion/cancellation as well, including auth-wrapper time.
        nextAttempt = Math.max(nextAttempt, performance.now() + intervalMs);
        schedule();
      }
    }
    function pause(){
      clearTimeout(timer);
      feedback?.invalidate();
      if(active) active.abort();
      if(lastGood) status.textContent = 'Delivery health paused — stale last successful snapshot. ' + lastHeadline;
      if(lastGood && permitted) attention('Delivery health paused; snapshot is stale.');
    }
    window.TraceAuth.onInvalidated?.(() => {
      permitted = false;
      pause();
      feedback?.forget();
      lastGood = false; lastHeadline = ''; lastLines = [];
      panel.hidden = true;
      details.replaceChildren();
      if(warnings) warnings.textContent = '';
      status.textContent = 'Access changed. Reload to check permissions.';
      checked.textContent = 'Last successful health read: unknown';
      attention('');
    });
    // Join the console's ordinary load lifecycle. Installing the script alone
    // (for an embedded view or a fixture) must not start unrelated background I/O.
    window.addEventListener('load', () => {
      document.addEventListener('visibilitychange', () => document.hidden ? pause() : schedule());
      window.addEventListener('pagehide', () => { pageStopped = true; pause(); });
      window.addEventListener('pageshow', () => { pageStopped = false; schedule(); });
      schedule();
    });
    return Object.freeze({render});
  }
  return Object.freeze({install, validate, readHealth, reasonCodes:Object.freeze([...reasons])});
});
