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
