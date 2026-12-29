'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const asset = path.resolve(__dirname, '../ui_query_results.js');

test('loading query presentation needs neither DOM nor application services', () => {
  assert.ok(fs.existsSync(asset), 'missing Query presentation module');
  const context = vm.createContext({window:{}});
  vm.runInContext(fs.readFileSync(asset, 'utf8'), context);
  assert.deepEqual(Object.keys(context.window), ['TraceQueryResults']);
  assert.equal(typeof context.window.TraceQueryResults.create, 'function');
});

function fixture() {
  const queryParts = {local:['current'], history:['previous'], misp:['external']};
  const queryResultViews = new Map();
  const roots = {};
  const document = {
    getElementById: id => ({replaceChildren: fragment => { roots[id] = fragment.children; }}),
    createDocumentFragment: () => ({children:[], appendChild(child){ this.children.push(child); }})
  };
  const render = require(asset).create({
    document, queryParts, queryResultViews,
    viewNode: (tag, text) => ({tag, text}),
    lazyViewDetails: (title, build) => ({title, build}),
    formatUnixTsLocal: ts => `time:${ts}`
  });
  return {render, roots, queryResultViews};
}

test('each source has its own empty label and no enabled pager', () => {
  const {render, roots} = fixture();
  for(const [part, root, label] of [['local','current','current'], ['history','previous','history'], ['misp','external','MISP']]) {
    render(part, 'sample', []);
    const [summary, prev, next] = roots[root];
    assert.equal(summary.text, `No ${label} matches · query: sample · recorded data only`);
    assert.equal(prev.disabled, true);
    assert.equal(next.disabled, true);
  }
});

test('page and disclosure callbacks retire on same-query replacement or owner clear', () => {
  const {render, roots, queryResultViews} = fixture();
  const rows = Array.from({length:51}, (_, i) => ({domain:`host-${i}.test`, rtype:'A', ts:i}));
  render('history', 'same', rows);
  const first = roots.previous;
  assert.equal(first.length, 53);
  assert.equal(first[3].title, 'host-0.test · A · time:0');
  first[2].onclick();
  const last = roots.previous;
  assert.equal(last.length, 4);
  assert.equal(last[2].disabled, true);
  assert.equal(last[3].title, 'host-50.test · A · time:50');
  const body = [];
  const target = {appendChild: node => body.push(node)};
  last[3].build(target);
  assert.deepEqual(body, [{tag:'pre', text:JSON.stringify(rows[50], null, 2)}]);
  render('history', 'same', rows.slice(0, 50));
  const replacement = roots.previous;
  assert.equal(replacement[2].disabled, true);
  last[1].onclick();
  last[3].build(target);
  assert.equal(roots.previous, replacement);
  queryResultViews.clear();
  replacement[3].build(target);
  assert.equal(body.length, 1);
});
