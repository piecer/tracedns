'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const asset = path.join(__dirname, '../static/domain_verify_view.js');

test('classic script defines only a factory; creating it does not touch the page', () => {
  const context = vm.createContext({});
  context.window = context;
  vm.runInContext(fs.readFileSync(asset, 'utf8'), context);
  assert.deepEqual(Object.keys(context).sort(), ['TraceDomainVerifyView', 'window']);
  const view = context.TraceDomainVerifyView.create({});
  assert.equal(typeof view.renderDomainVerifyEvidence, 'function');
  assert.equal(typeof view.renderDomainVerifySummary, 'function');
});

test('disclosures use the current result, bind once and release cached evidence on reset', () => {
  const {create} = require(asset);
  const summary = {}, pre = {}, listeners = new Map();
  const panels = ['verifyServers', 'verifyRaw'].map(id => ({
    id, open:false, querySelector:selector => selector === 'pre' ? pre : null,
    addEventListener(event, listener){
      assert.equal(event, 'toggle');
      assert(!listeners.has(id));
      listeners.set(id, listener);
    },
  }));
  const document = {
    getElementById:id => id === 'domainVerifySummary' ? summary : panels.find(p => p.id === id),
    querySelectorAll:selector => selector === '#domainverify .verify-evidence' ? panels : [],
    querySelector:() => null,
  };
  let current = null;
  const view = create({document, getResult:()=>current,
    rpcEvidenceText:(result, observation)=>`${result.domain}: ${observation.status}`});
  view.bindPanels();
  view.bindPanels();
  current = Object.freeze({domain:'<example>', selected_type:'rpc', can_add:false,
    rpc_observation:{status:'error'}, notes:['<raw>']});
  view.renderDomainVerifySummary(current);
  assert.match(summary.textContent, /Registration: not eligible/);
  assert.match(summary.textContent, /<example>: error\nNotes: <raw>/);
  const [servers, raw] = panels;
  servers.open = true;
  listeners.get(servers.id)();
  assert.equal(pre.textContent, '');
  raw.open = true;
  listeners.get(raw.id)();
  assert.equal(servers.open, false);
  assert.equal(pre.textContent, JSON.stringify(current, null, 2));
  current = null;
  view.reset();
  assert.equal(raw.open, false);
  assert.equal(pre.textContent, '');
  assert.equal(summary.textContent, 'No validation result.');
});

test('paging projects eight rows at a time and restarts for a new response', () => {
  const {create} = require(asset);
  const pager = {
    replaceChildren(){ this.children = []; },
    append(...children){ this.children.push(...children); },
    remove(){ this.removed = true; },
  };
  const panel = {open:true, querySelector:selector => selector === '.verify-pager' ? pager : null};
  const document = {getElementById:()=>panel, createElement:()=>({setAttribute(){}})};
  const view = create({document});
  const rows = Object.freeze(Array.from({length:17}, (_,i)=>i));
  const response = Object.freeze({by_server:rows});
  let page;
  const render = result => { page = view.domainVerifyPage(result, 'by_server', 'verifyServers', render); };
  render(response);
  assert.deepEqual(page, rows.slice(0,8));
  assert.equal(pager.children[0].disabled, true);
  pager.children[2].onclick();
  assert.deepEqual(page, rows.slice(8,16));
  pager.children[2].onclick();
  assert.deepEqual(page, [16]);
  assert.equal(pager.children[2].disabled, true);
  pager.children[0].onclick();
  assert.equal(pager.children[1].textContent, '9–16 of 17');
  render({...response});
  assert.deepEqual(page, rows.slice(0,8));
  panel.open = false;
  render(response);
  assert.equal(page, null);
  assert.equal(pager.removed, true);
});
