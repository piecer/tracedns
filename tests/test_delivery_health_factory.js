'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {test} = require('node:test');
const filename = path.resolve(__dirname, '../delivery_health.js');
const drain = async () => { for(let i = 0; i < 80; i++) await Promise.resolve(); };
const api = () => {
  assert(fs.existsSync(filename), 'delivery health must have a separately importable factory');
  return require(filename);
};
function environment(role = 'admin') {
  let now = 0, serial = 0;
  const timers = new Map(), nodes = new Map(), calls = [], invalidators = [];
  function events(target = {}) {
    const handlers = new Map();
    target.addEventListener = (name, fn) => {
      if(!handlers.has(name)) handlers.set(name, []);
      handlers.get(name).push(fn);
    };
    target.fire = name => { for(const fn of handlers.get(name) || []) fn(); };
    return target;
  }
  const element = () => events({textContent:'', hidden:true, children:[], open:true, attributes:new Map(),
    setAttribute(name, value){ this.attributes.set(name, value); },
    getAttribute(name){ return this.attributes.get(name); },
    removeAttribute(name){ this.attributes.delete(name); },
    appendChild(child){ this.children.push(child); },
    replaceChildren(fragment){ this.children = fragment ? fragment.children : []; }});
  for(const id of ['deliveryHealth','deliveryStatus','deliveryWarnings','deliveryDetails','deliveryChecked','deliveryDisclosure','menuDelivery','deliveryAttention']) nodes.set(id, element());
  const document = events({hidden:false, getElementById:id => nodes.get(id),
    createDocumentFragment:element, createElement:element});
  const window = events({TraceAuth:{ready:Promise.resolve({role}), onInvalidated:fn => invalidators.push(fn)},
    fetch:(url, options) => { calls.push({url, options, at:now}); return new Promise(() => {}); }});
  const deps = {window, document, performance:{now:() => now},
    setTimeout:(fn, ms) => { timers.set(++serial, {fn, at:now + ms}); return serial; },
    clearTimeout:id => timers.delete(id)};
  return {deps, window, document, nodes, timers, calls, invalidators,
    async tick(ms = 0) {
      now += ms;
      for(const [id, timer] of [...timers]) if(timer.at <= now) { timers.delete(id); timer.fn(); }
      await drain();
    }};
}
function health() {
  const channel = {enabled:false, pending:0, blocked:0, last_success_at:null, last_error:null};
  return {status:'disabled', observation_policy:'continue', storage_ok:true, worker_running:false,
    coverage:'covered', accounting_complete:true, missed_total:0, missed_unpersisted:0, failed_total:0,
    acked_total:0, pending:0, retry_wait:0, blocked:0, oldest_pending_age_seconds:null,
    capacity:{used_receipts:0, max_receipts:10, used_payload_bytes:0, max_payload_bytes:100},
    channels:{teams:{...channel}, misp:{...channel}}, tracking_complete:true, counts_stale:false, last_error:null};
}

test('CommonJS and classic script only define the API; importing does not install', () => {
  const exported = api();
  for(const name of ['install','validate','readHealth']) assert.equal(typeof exported[name], 'function');
  const forbidden = () => { throw new Error('import performed a browser effect'); };
  const browser = {addEventListener:forbidden};
  Object.defineProperty(browser, 'TraceAuth', {get:forbidden});
  const context = vm.createContext({window:browser, document:{getElementById:forbidden},
    fetch:forbidden, setTimeout:forbidden, setInterval:forbidden});
  vm.runInContext(fs.readFileSync(filename, 'utf8'), context, {filename});
  assert.equal(typeof browser.TraceDeliveryHealth.install, 'function');
  assert(Object.isFrozen(exported.reasonCodes));
});

test('explicit install waits for load and uses the current auth-wrapped fetch', async () => {
  const env = environment();
  const instance = api().install(env.deps);
  assert.equal(typeof instance.render, 'function');
  await drain();
  assert.equal(env.timers.size, 0);
  assert.equal(env.calls.length, 0);
  const original = env.window.fetch;
  let wrapped = 0;
  env.window.fetch = (...args) => { wrapped++; return original(...args); };
  env.window.fire('load'); await env.tick();
  assert.equal(wrapped, 1);
  assert.equal(env.calls[0].url, '/delivery-health?progress=1');
  assert.equal(env.calls[0].options.cache, 'no-store');
  assert.equal(env.calls[0].options.method, undefined, 'installation never mutates');
});

test('viewer and absent panel cannot poll', async () => {
  const env = environment('viewer');
  api().install(env.deps);
  env.window.fire('load'); await env.tick(); await env.tick(60000);
  assert.equal(env.calls.length, 0);
  assert.equal(env.nodes.get('deliveryHealth').hidden, true);
  const absent = environment();
  absent.nodes.delete('deliveryHealth');
  api().install(absent.deps);
  absent.window.fire('load'); await absent.tick();
  assert.equal(absent.timers.size, 0);
  assert.equal(absent.calls.length, 0);
});

test('deadline aborts stalled work and completion pacing survives visibility churn', async () => {
  const env = environment(); api().install(env.deps);
  env.window.fire('load'); await env.tick();
  const signal = env.calls[0].options.signal;
  await env.tick(9999); assert.equal(signal.aborted, false);
  await env.tick(1); assert.equal(signal.aborted, true);
  for(let i = 0; i < 3; i++) {
    env.document.hidden = true; env.document.fire('visibilitychange');
    env.document.hidden = false; env.document.fire('visibilitychange');
  }
  await env.tick(14999); assert.equal(env.calls.length, 1);
  await env.tick(1); assert.equal(env.calls.length, 2);
  assert.equal(env.calls[1].at, 25000);
});

test('auth wait shares the deadline and a late auth resolution cannot dispatch', async () => {
  const env = environment(); let resolve;
  env.window.TraceAuth.ready = new Promise(done => { resolve = done; });
  api().install(env.deps); env.window.fire('load'); await env.tick();
  await env.tick(10000); resolve({role:'admin'}); await drain();
  assert.equal(env.calls.length, 0);
  await env.tick(14999); assert.equal(env.calls.length, 0);
  await env.tick(1); assert.equal(env.calls.length, 1);
});

test('last-good survives failure, pagehide pauses, and invalidation clears evidence', async () => {
  const env = environment(); let reads = 0;
  env.window.fetch = async () => {
    if(++reads > 1) throw new Error('offline');
    return new Response(JSON.stringify(health()));
  };
  api().install(env.deps); env.window.fire('load'); await env.tick();
  const details = env.nodes.get('deliveryDetails');
  const previous = details.children;
  assert.match(env.nodes.get('deliveryStatus').textContent, /Backend delivery status: disabled/);
  await env.tick(15000);
  assert.match(env.nodes.get('deliveryStatus').textContent, /stale last successful snapshot/);
  assert.equal(details.children, previous);
  env.window.fire('pagehide'); await env.tick(60000); assert.equal(reads, 2);
  env.window.fire('pageshow'); await env.tick(); assert.equal(reads, 3);
  for(const invalidate of env.invalidators) invalidate();
  assert.equal(details.children.length, 0);
  assert.equal(env.nodes.get('deliveryWarnings').textContent, '');
  assert.equal(env.nodes.get('deliveryHealth').hidden, true);
  env.window.fire('pageshow'); await env.tick(60000); assert.equal(reads, 3);
});

test('bounded parser rejects excess bytes and malformed UTF-8 without rendering', async () => {
  const {readHealth, validate} = api();
  await assert.rejects(readHealth(new Response(' '.repeat(4097)), new AbortController().signal), /too large/);
  await assert.rejects(readHealth(new Response(new Uint8Array([0xff])), new AbortController().signal));
  const value = health();
  Object.defineProperty(value, 'pending', {enumerable:true, get(){throw new Error('must not invoke accessors');}});
  assert.throws(() => validate(value), /Invalid health/);
});

test('default timer and clock lookup remains live after installing browser instrumentation', async () => {
  const env = environment(); let oldCalls = 0, timerCalls = 0, clockCalls = 0;
  const context = vm.createContext({...env.deps, AbortController, TextDecoder,
    setTimeout:(...args) => { oldCalls++; return env.deps.setTimeout(...args); },
    clearTimeout:(...args) => { oldCalls++; return env.deps.clearTimeout(...args); },
    performance:{now:() => { oldCalls++; return env.deps.performance.now(); }}});
  vm.runInContext(fs.readFileSync(filename, 'utf8'), context, {filename});
  env.window.TraceDeliveryHealth.install({window:env.window, document:env.document});
  context.setTimeout = (...args) => { timerCalls++; return env.deps.setTimeout(...args); };
  context.clearTimeout = (...args) => { timerCalls++; return env.deps.clearTimeout(...args); };
  context.performance = {now:() => { clockCalls++; return env.deps.performance.now(); }};
  env.window.fire('load'); await env.tick();
  assert.equal(oldCalls, 0, 'do not capture pre-instrumentation globals');
  assert(timerCalls > 0); assert(clockCalls > 0);
  assert.equal(env.calls.length, 1);
});

test('two installed owners do not share last-good or incomplete-accounting state', () => {
  const first = environment(), second = environment();
  const one = api().install(first.deps), two = api().install(second.deps);
  one.render({...health(), accounting_complete:false});
  two.render(health());
  assert.match(first.nodes.get('deliveryWarnings').textContent, /lower bound/);
  assert.match(second.nodes.get('deliveryWarnings').textContent, /Accounting complete for this epoch/);
  first.invalidators.forEach(fn => fn());
  assert.equal(first.nodes.get('deliveryDetails').children.length, 0);
  assert(second.nodes.get('deliveryDetails').children.length > 0);
});

test('delivery menu highlights an issue and clears after a healthy snapshot', () => {
  const env = environment(), owner = api().install(env.deps);
  const menu = env.nodes.get('menuDelivery'), badge = env.nodes.get('deliveryAttention');
  owner.render(health());
  assert.equal(badge.hidden, true, 'ordinary disabled integrations are not an incident');
  owner.render({...health(), status:'degraded', storage_ok:false});
  assert.equal(badge.hidden, false);
  assert.equal(menu.getAttribute('data-attention'), 'true');
  assert.match(menu.getAttribute('aria-label'), /Delivery.*attention/);
  owner.render(health());
  assert.equal(badge.hidden, true);
  assert.equal(menu.getAttribute('data-attention'), 'false');
  assert.equal(menu.getAttribute('aria-label'), 'Delivery');
});

function progressHealth(){
  return {...health(), progress_version:1, counts_age_seconds:0,
    progress:{state:'idle', operation:null, channel:null, last_progress_at:0,
      last_progress_age_seconds:0, in_flight_age_seconds:null, stall_after_seconds:60,
      channels:Object.fromEntries(['teams','misp'].map(key=>[key,
        {state:'disabled',last_attempt_at:null,in_flight_age_seconds:null}]))},
    recovery:{state:'ready',retry_in_seconds:null,targets_rebaselining:0,absence_state:'ready'},
    lookup:{last_attempt_at:null,last_success_at:null,in_flight:0,failed_targets:0,
      uncertain_targets:0,coverage:'complete',counts_stale:false}};
}

for(const [label, mutate] of Object.entries({
  blocked:h=>{h.blocked=1;}, retry:h=>{h.retry_wait=1;},
  missed:h=>{h.missed_total=1;}, volatile:h=>{h.missed_unpersisted=1;}, historical:h=>{h.failed_total=1;},
  accounting:h=>{h.accounting_complete=false;}, precision:h=>{h.acked_total=2**53;},
  coverage:h=>{h.coverage='gap';}, tracking:h=>{h.tracking_complete=false;}, stale:h=>{h.counts_stale=true;},
  reason:h=>{h.last_error='delivery_unknown';},
  channel:h=>{h.channels.teams.last_error='provider_tls';}, channelBlocked:h=>{h.channels.teams.blocked=1;},
  worker:h=>{h.channels.teams.enabled=true;},
  stalled:h=>{h.progress.state='stalled';}, failed:h=>{h.progress.state='failed';},
  dispatch:h=>{h.progress.channels.teams.state='stalled';},
  unavailable:h=>{h.channels.teams.enabled=true;h.worker_running=true;h.progress.channels.teams.state='unavailable';},
  recovery:h=>{h.recovery.state='backoff';}, rebaselining:h=>{h.recovery.targets_rebaselining=1;},
  absence:h=>{h.recovery.absence_state='awaiting_full';},
  lookupCoverage:h=>{h.lookup.coverage='partial';}, lookupStale:h=>{h.lookup.counts_stale=true;},
  lookupFailed:h=>{h.lookup.failed_targets=1;}, lookupUncertain:h=>{h.lookup.uncertain_targets=1;}
})) test(`delivery attention retains ${label} evidence even with a quiet backend headline`, () => {
  const env=environment(), owner=api().install(env.deps), h=progressHealth();
  mutate(h); owner.render(h);
  assert.equal(env.nodes.get('deliveryAttention').hidden,false);
});

test('queued work and disabled/stopped integrations are quiet; incomplete history stays flagged', () => {
  const env=environment(), owner=api().install(env.deps), h=progressHealth();
  h.progress.state='stopped'; h.recovery.state='stopped';
  owner.render(h); assert.equal(env.nodes.get('deliveryAttention').hidden,true);
  h.status='ok'; h.worker_running=true; h.channels.teams.enabled=true;
  h.pending=2; h.progress.state='active'; h.recovery.state='ready'; h.progress.channels.teams.state='queued';
  owner.render(h); assert.equal(env.nodes.get('deliveryAttention').hidden,true);
  owner.render({...h,accounting_complete:false}); owner.render(h);
  assert.equal(env.nodes.get('deliveryAttention').hidden,false);
  assert.match(env.nodes.get('deliveryWarnings').textContent,/lower bound/);
});

test('failed and paused health reads highlight the menu; recovery and revocation update it', async () => {
  const env=environment(); let fail=false;
  env.window.fetch=async()=>{if(fail)throw new Error('offline');return new Response(JSON.stringify(health()));};
  api().install(env.deps); env.window.fire('load'); await env.tick();
  const badge=env.nodes.get('deliveryAttention'); assert.equal(badge.hidden,true);
  fail=true; await env.tick(15000); assert.equal(badge.hidden,false);
  assert.match(env.nodes.get('menuDelivery').getAttribute('aria-label'),/unavailable/);
  fail=false; await env.tick(15000); assert.equal(badge.hidden,true);
  env.window.fire('pagehide'); assert.equal(badge.hidden,false);
  env.invalidators.forEach(fn=>fn()); assert.equal(badge.hidden,true);
  assert.equal(env.nodes.get('menuDelivery').getAttribute('aria-label'),'Delivery');
});
