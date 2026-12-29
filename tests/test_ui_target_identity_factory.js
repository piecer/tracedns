'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const asset = path.resolve(__dirname, '../ui_target_identity.js');

test('standalone target identity loads without the application, DOM or network', () => {
  assert.ok(fs.existsSync(asset), 'missing target identity module');
  const context = vm.createContext({window:{}});
  vm.runInContext(fs.readFileSync(asset, 'utf8'), context);
  const api = context.window.TraceTargetIdentity;
  assert.deepEqual(Object.keys(context.window), ['TraceTargetIdentity']);
  assert.deepEqual(Object.keys(api).sort(), [
    'domainConfigIdentity', 'domainConfigRows', 'domainStorageName', 'normalizeDomainName'
  ]);
  for(const [key, helper] of Object.entries(api)) {
    assert.equal(typeof helper, 'function');
    assert.equal(helper.toString(), require(asset)[key].toString());
  }
});

test('first saved identity wins without collapsing DNS views or splitting labels', () => {
  const {domainConfigRows, domainConfigIdentity, domainStorageName} = require(asset);
  const view = Object.freeze({name:'Host.test.', type:'AAAA', resolver_group_id:'office'});
  const rpc = Object.freeze({name:'Lab,East.', type:'RPC'});
  const rows = domainConfigRows(Object.freeze([' Host.TEST.,other.test\u0085last.test',
    {name:'host.test', type:'TXT'}, view, {...view, type:'A'}, {...view, resolver_group_id:'other'}, rpc, null]));
  assert.deepEqual(rows.map(domainConfigIdentity), [
    'host.test', 'other.test', 'last.test', 'host.test|DNS|AAAA|office',
    'host.test|DNS|A|office', 'host.test|DNS|AAAA|other', 'lab,east.|RPC|polygon_aes_gcm_v1'
  ]);
  assert.deepEqual(rows[0], {name:'Host.TEST.', type:'A'});
  assert.equal(rows[3], view);
  assert.equal(domainStorageName(rows[3]), 'host.test [DNS:AAAA:office]');
  assert.equal(domainStorageName(rows[6]), 'Lab,East. [RPC:polygon_aes_gcm_v1]');
  assert.throws(() => domainConfigRows([view, 1]), /Invalid saved configuration/);
});

test('ENS pins belong to identity and storage retains their exact spelling', () => {
  const {domainConfigRows, domainConfigIdentity, domainStorageName} = require(asset);
  const first = {name:'Mixed.ETH.', type:'ENS', ens_text_key:'Key', ens_node:'0xAB', ens_resolver:'0xCD'};
  const rows = domainConfigRows([first, {...first, ens_node:'0xab'}, {...first, ens_node:'0xEF'},
    {...first, ens_resolver:'0xEF'}, {...first, ens_text_key:'key'}]);
  assert.equal(rows.length, 4);
  assert.equal(domainConfigIdentity(rows[0]), 'mixed.eth|ENS|Key|0xab|0xcd');
  assert.equal(domainStorageName(rows[0]), 'Mixed.ETH [ENS:Key node:0xAB resolver:0xCD]');
});
