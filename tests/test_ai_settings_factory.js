'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {test} = require('node:test');
const filename = path.resolve(__dirname, '../ai_settings.js');
const drain = async () => { for(let i = 0; i < 50; i++) await Promise.resolve(); };
const api = () => {
  assert(fs.existsSync(filename), 'AI settings must have a separately importable factory');
  return require(filename);
};
function environment(user = {role:'admin'}) {
  const nodes = new Map(), calls = [], order = [], invalidators = [];
  function events(target = {}) {
    const handlers = new Map();
    target.addEventListener = (name, fn) => {
      if(!handlers.has(name)) handlers.set(name, []);
      handlers.get(name).push(fn);
    };
    target.fire = (name, event = {}) => { for(const fn of handlers.get(name) || []) fn(event); };
    return target;
  }
  const node = id => {
    if(!nodes.has(id)) nodes.set(id, events({id, value:'', checked:false, hidden:false, textContent:'',
      disabled:['aiSettingsFields','loadAISettings','saveAISettings'].includes(id),
      isConnected:true, matches:() => true}));
    return nodes.get(id);
  };
  const auth = {user, ready:Promise.resolve(user), accessInvalidated:false,
    onInvalidated:fn => invalidators.push(fn),
    readJSON:(url, options) => {
      order.push(options.method || 'GET');
      return new Promise((resolve, reject) => calls.push({url, options, resolve, reject}));
    }};
  const window = events({TraceAuth:auth});
  const document = events({hidden:false, getElementById:node});
  const deps = {window, document, retireLocalAI:() => order.push('retire')};
  return {deps, window, document, node, auth, calls, order, invalidators,
    edit(id, value) { node(id).value = value; node('aiSettingsForm').fire('input', {target:node(id)}); },
    load() { node('loadAISettings').fire('click'); },
    submit() { node('aiSettingsForm').fire('submit', {preventDefault(){}}); }};
}
const receipt = (revision = 7, model = 'fixture-model') => ({revision,
  settings:{enabled:false, provider:'openai_compatible', base_url:'http://127.0.0.1:9/v1', model,
    endpoint_policy:'loopback', token_limit_field:'max_tokens', configured:{api_key:true}},
  runtime:{applied:true, state:'disabled'}});
async function loaded() {
  const env = environment(); env.panel = api().install(env.deps);
  env.panel.open(); await drain(); env.calls[0].resolve(receipt()); await drain();
  return env;
}

test('CommonJS and classic script imports only define the factory', () => {
  assert.equal(typeof api().install, 'function');
  const forbidden = () => { throw new Error('import performed a browser effect'); };
  const browser = {addEventListener:forbidden};
  Object.defineProperty(browser, 'TraceAuth', {get:forbidden});
  const context = vm.createContext({window:browser, document:{getElementById:forbidden},
    fetch:forbidden, setTimeout:forbidden, setInterval:forbidden});
  vm.runInContext(fs.readFileSync(filename, 'utf8'), context, {filename});
  assert.equal(typeof browser.TraceAISettings.install, 'function');
});

test('install has no read or mutation; only first explicit open loads', async () => {
  const env = environment(); const panel = api().install(env.deps);
  await drain(); assert.deepEqual(env.order, []);
  env.submit(); await drain(); assert.deepEqual(env.order, []);
  panel.open(); panel.open(); await drain();
  assert.equal(env.calls.length, 1);
  assert.equal(env.calls[0].url, '/ai/settings');
  assert.equal(env.calls[0].options.cache, 'no-store');
  assert.deepEqual(env.order, ['GET']);
});

test('absent form, viewer, operator and password-change users cannot read or save', async () => {
  for(const user of [{role:'viewer'}, {role:'operator'}, {role:'admin', must_change_password:true}]) {
    const env = environment(user); const panel = api().install(env.deps);
    panel.open(); env.submit(); await drain(); assert.deepEqual(env.order, []);
  }
  const env = environment(); env.document.getElementById = () => null;
  api().install(env.deps).open(); await drain(); assert.deepEqual(env.order, []);
});

test('save retires local AI before POST and locks reads/writes until its receipt', async () => {
  const env = await loaded();
  env.edit('aiModel', 'submitted'); env.submit(); await drain();
  assert.deepEqual(env.order, ['GET','retire','POST']);
  const request = env.calls[1];
  assert.equal(JSON.parse(request.options.body).revision, 7);
  assert.equal(JSON.parse(request.options.body).settings.model, 'submitted');
  env.load(); env.submit(); await drain(); assert.equal(env.calls.length, 2);
  request.resolve({...receipt(8, 'submitted'), status:'ok', warnings:[]}); await drain();
  assert.match(env.node('aiSettingsStatus').textContent, /Saved local settings/);
  assert.equal(env.node('saveAISettings').disabled, false);
  env.submit(); await drain();
  assert.equal(JSON.parse(env.calls[2].options.body).revision, 8);
});

test('draft/key ABA edits survive a receipt and cannot automatically retry', async () => {
  const env = await loaded();
  env.edit('aiApiKey', 'SYNTHETIC-A'); env.submit(); await drain();
  env.edit('aiModel', 'later-draft'); env.edit('aiApiKey', 'SYNTHETIC-B'); env.edit('aiApiKey', 'SYNTHETIC-A');
  env.calls[1].resolve({...receipt(8), status:'ok', warnings:[]}); await drain();
  assert.equal(env.node('aiApiKey').value, 'SYNTHETIC-A');
  assert.equal(env.node('aiModel').value, 'later-draft');
  assert.match(env.node('aiSettingsStatus').textContent, /Later draft retained/);
  assert.equal(env.node('saveAISettings').disabled, true);
  env.submit(); env.panel.open(); await drain(); assert.equal(env.calls.length, 2);
});

test('page retirement clears secrets, aborts ownership, and ignores late POST receipts', async () => {
  const env = await loaded();
  env.edit('aiApiKey', 'SYNTHETIC-A'); env.submit(); await drain();
  env.window.fire('pagehide');
  const status = env.node('aiSettingsStatus').textContent;
  assert.equal(env.node('aiApiKey').value, '');
  assert.equal(env.calls[1].options.signal.aborted, true);
  env.calls[1].resolve({...receipt(8), status:'ok', warnings:[]}); await drain();
  assert.equal(env.node('aiSettingsStatus').textContent, status);
  env.window.fire('pageshow'); env.panel.open(); env.submit(); await drain();
  assert.equal(env.node('loadAISettings').disabled, false);
  assert.equal(env.node('aiSettingsFields').disabled, true);
  assert.equal(env.calls.length, 2, 'resuming requires explicit Load, not automatic I/O');
  env.load(); await drain(); assert.equal(env.calls.length, 3);
});

test('permanent auth invalidation cannot resume or publish a pending read', async () => {
  const env = environment(); const panel = api().install(env.deps);
  panel.open(); await drain();
  for(const invalidate of env.invalidators) invalidate();
  const status = env.node('aiSettingsStatus').textContent;
  assert.equal(env.calls[0].options.signal.aborted, true);
  env.calls[0].resolve(receipt()); await drain();
  env.window.fire('pageshow'); env.load(); env.submit(); await drain();
  assert.equal(env.node('aiSettingsStatus').textContent, status);
  assert.equal(env.node('aiSettingsFields').disabled, true);
  assert.equal(env.node('loadAISettings').disabled, true);
  assert.equal(env.calls.length, 1);
});
