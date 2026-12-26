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

test('ENS state transitions distinguish parked from a failed lookup', () => {
  const {historyPageText} = create({formatUnixTsLocal:String});
  const events = [{ts:1, type:'ENS', server:'fixture', old:{record_state:'parked', values:['::100:7f']},
    new:{record_state:'candidate', values:['::403:201'], decoded_ips:['1.2.3.4']}}];
  const text = historyPageText('source', {events});
  assert.match(text, /parked → candidate/);
  assert.match(text, /1\.2\.3\.4/);
  assert.match(text, /::100:7f/);
});

test('ENS watch history separates candidate addresses from the raw record', () => {
  const {historyPageText} = create({formatUnixTsLocal:String});
  const side = (raw,ip) => ({values:[raw], decoded_ips:[ip], ens_watch:{name:'alpha.eth',text_key:'Test_IP'}});
  const events = [{ts:1, type:'ENS', server:'fixture', old:side('0xef788651','8.8.8.8'),
    new:side('0xef788650','8.8.8.9')}];
  const text = historyPageText('source',{events});
  assert.match(text, /IPv4 candidate/);
  assert.ok(text.includes('8.8.8.8 → 8.8.8.9'));
  assert.ok(text.includes('0xef788651') && text.includes('0xef788650'));
  assert.doesNotMatch(text, /C2/);
});
