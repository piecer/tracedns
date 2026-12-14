'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const {create, retentionNotice} = require('../static/history_view.js');

test('rotation is exact when recorded, conservative for old full histories', () => {
  assert.equal(retentionNotice({events:[]}), '');
  assert.match(retentionNotice({events:Array(1000)}), /may be missing/);
  assert.match(retentionNotice({events:[], meta:{events_discarded:23}}), /at least 23 older/);
});

test('history owner formats only the requested page and never interprets raw text', () => {
  let calls = 0;
  const {historyPageText} = create({formatUnixTsLocal:t => {calls++; return String(t);}});
  const events = Array.from({length:51}, (_,i)=>({ts:i, values:['<img>']}));
  assert.match(historyPageText('a.test',{events}), /<img>/);
  assert.equal(calls,50);
  assert.match(historyPageText('a.test',{events},50), /50 /);
  assert.equal(calls,51);
});

test('ENS watch history separates candidate addresses from the raw record', () => {
  const {historyPageText} = create({formatUnixTsLocal:String});
  const side = (raw,ip) => ({values:[raw], decoded_ips:[ip], ens_watch:{role:'distribution'}});
  const events = [{ts:1, type:'ENS', server:'fixture', old:side('0x5eadce29','185.221.64.112'),
    new:side('0x5eadce28','185.221.64.113')}];
  const text = historyPageText('source',{events});
  assert.match(text, /Payload distribution candidate/);
  assert.ok(text.includes('185.221.64.112 → 185.221.64.113'));
  assert.ok(text.includes('0x5eadce29') && text.includes('0x5eadce28'));
  assert.doesNotMatch(text, /C2/);
});
