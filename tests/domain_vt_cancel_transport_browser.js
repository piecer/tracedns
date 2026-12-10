'use strict';
// Native Chromium fetch and a real loopback peer, never a routed/mock response.
const {chromium, expect} = require('@playwright/test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const [mode, output] = process.argv.slice(2);
assert.ok(['native', 'cancel-reject', 'cancel-hang'].includes(mode));
const ROOT = '/domain-precheck/vt-jobs', ID = 'b'.repeat(32);
const observation = {scope:'native-chromium-cancel-transport', mode, create_posts:0,
  cancel_posts:0, cancel_response_closed:false, cancel_request_failed:false,
  cancel_request_finished:false, page_errors:[]};
const sockets = new Set();
let browser, page, createResponse, cancelStarted;
const server = http.createServer((req, res) => {
  req.resume();
  if(req.url === '/'){
    res.writeHead(200, {'Content-Type':'text/html'});
    res.end('<!doctype html><div id="domainVerifyVTStatus"></div>');
  } else if(req.url === ROOT && req.method === 'POST'){
    observation.create_posts++;
    createResponse = res; // ACK is released only after presentation retirement.
  } else if(req.url === `${ROOT}/${ID}/cancel` && req.method === 'POST'){
    observation.cancel_posts++;
    cancelStarted = performance.now();
    res.on('close', () => {
      observation.cancel_response_closed = true;
      observation.cancel_close_ms = performance.now() - cancelStarted;
    });
    res.writeHead(200, {'Content-Type':'application/json', 'Content-Length':'64'});
    res.flushHeaders();
    res.write('{'); // Headers and first byte arrive, but the body NEVER completes.
  } else {
    res.writeHead(req.url === '/favicon.ico' ? 204 : 404);
    res.end();
  }
});
server.on('connection', socket => {
  sockets.add(socket);
  socket.on('close', () => sockets.delete(socket));
});
(async () => {
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const watchdog = setTimeout(() => {
    process.stderr.write('cancel transport browser watchdog\n');
    process.exit(2);
  }, 20000);
  try {
    browser = await chromium.launch({headless:true});
    page = await browser.newPage();
    page.on('pageerror', error => observation.page_errors.push(error.message));
    page.on('requestfailed', req => {
      if(req.url().endsWith('/cancel')) observation.cancel_request_failed = true;
    });
    page.on('requestfinished', req => {
      if(req.url().endsWith('/cancel')) observation.cancel_request_finished = true;
    });
    await page.goto(`http://127.0.0.1:${server.address().port}/`);
    await page.evaluate(mode => {
      const nativeFetch = window.fetch.bind(window);
      window.published = [];
      window.cancelSignal = null;
      window.cancelResponse = null;
      window.bodyCancelCalls = 0;
      window.TraceAuth = {accessInvalidated:false,
        readJSON:async (url, opts) => (await window.fetch(url, opts)).json()};
      window.fetch = async (url, opts) => {
        const cleanup = String(url).endsWith('/cancel');
        if(cleanup) window.cancelSignal = opts.signal;
        else if(opts.method === 'POST') window.createSignal = opts.signal;
        const response = await nativeFetch(url, opts);
        if(cleanup){
          window.cancelResponse = response;
          // Fault only the optional disposal API; fetch/body transport stay native.
          // Direct AbortController disposal need not invoke this API at all.
          if(mode !== 'native') response.body.cancel = () => {
            window.bodyCancelCalls++;
            return mode === 'cancel-reject' ? Promise.reject(new Error('disposal failed')) : new Promise(() => {});
          };
        }
        return response;
      };
    }, mode);
    await page.addScriptTag({content:fs.readFileSync(path.join(__dirname, '../domain_verify_vt.js'), 'utf8')});
    await page.evaluate(() => {
      window.oldResult = {include_vt:true, ip_rows:[{ip:'8.8.8.8'}], decoder_candidates:[],
        domain_object:{name:'old.test', type:'A'},
        vt_plan:{version:1, status:'ready', ips:['8.8.8.8'], candidates:[], budget:1, workers:1}};
      window.oldRun = window.TraceDomainVerifyVT.run(window.oldResult, {
        current:() => true, onUpdate:r => window.published.push(`old:${r.vt.status}`)});
    });
    await expect.poll(() => !!createResponse).toBe(true);
    observation.create_alive_after_retire = await page.evaluate(async () => {
      window.TraceDomainVerifyVT.retire();
      window.TraceDomainVerifyVT.retire();
      await window.TraceDomainVerifyVT.run({include_vt:false, vt_plan:{status:'disabled'}}, {
        current:() => true, onUpdate:r => window.published.push(`new:${r.vt.status}`)});
      return !window.createSignal.aborted;
    });
    assert.equal(observation.create_alive_after_retire, true, 'late create ACK must retain its independent lifetime');
    const body = JSON.stringify({job_id:ID, status:'running', remaining_ms:20000,
      counts:{selected:1, completed:0, pending:1}, reports:{}});
    createResponse.writeHead(202, {'Content-Type':'application/json', 'Content-Length':Buffer.byteLength(body)});
    createResponse.end(body);
    await page.evaluate(() => window.oldRun);
    await expect.poll(() => observation.cancel_posts).toBe(1);
    await expect.poll(() => page.evaluate(() => !!window.cancelResponse)).toBe(true);
    // Assert BOTH ends before closing the page/server. Promise settlement alone
    // cannot satisfy this oracle. The outer allowance is not a product timeout.
    await expect.poll(() => observation.cancel_response_closed && observation.cancel_request_failed,
      {timeout:6500, message:'cancel response transport must end within the 5000ms cleanup budget'}).toBe(true);
    assert.ok(observation.cancel_close_ms < 5500, 'native response survived the cleanup deadline');
    const state = await page.evaluate(() => ({aborted:window.cancelSignal.aborted,
      published:window.published, status:document.getElementById('domainVerifyVTStatus').textContent,
      oldVT:window.oldResult.vt.status, bodyCancelCalls:window.bodyCancelCalls}));
    assert.equal(state.aborted, true);
    assert.deepEqual(state.published, ['old:pending', 'new:disabled']);
    assert.equal(state.oldVT, 'pending');
    assert.equal(state.status, 'VT disabled');
    assert.equal(observation.create_posts, 1);
    assert.equal(observation.cancel_posts, 1);
    assert.equal(observation.cancel_request_finished, false);
    assert.deepEqual(observation.page_errors, []);
    observation.state = state;
    observation.passed = true;
  } finally {
    // Preserve the oracle BEFORE teardown can itself close the native response.
    fs.writeFileSync(output, JSON.stringify(observation, null, 2) + '\n');
    if(browser) await browser.close();
    for(const socket of sockets) socket.destroy();
    await new Promise(resolve => server.close(resolve));
    clearTimeout(watchdog);
  }
  console.log(JSON.stringify(observation));
})().catch(error => { console.error(error); process.exitCode = 1; });
