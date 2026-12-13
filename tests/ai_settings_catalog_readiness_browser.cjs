'use strict';
// Catalog-to-draft only. No route mocks, altered payloads, fake revisions or sleeps.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {chromium, expect} = require('@playwright/test');
const [origin, mode, evidence] = process.argv.slice(2);
assert(['startup', 'reload'].includes(mode));
const {openDecoderDraft, success} = require('./ai_settings_decoder_draft.cjs');

function installGate({target, success}) {
  window.addEventListener('load', () => {
    const state = window.__catalogReadiness = {
      events: [], dropped: 0, reads: 0, held: false, released: false,
      startupDone: false, reloadDone: false, handlerDone: false,
    };
    state.snapshot = () => ({revision: decoderRevision, reads: state.reads,
      held: state.held, released: state.released, startupDone: state.startupDone,
      reloadDone: state.reloadDone, handlerDone: state.handlerDone,
      panel: !!document.querySelector('#decoderLocalAIPanel .local-ai'),
      samples: document.querySelectorAll('#decoderLocalAIPanel [data-ai="sample"]').length});
    state.record = (label, extra = {}) => {
      if (state.events.length < 48) state.events.push({label, ...state.snapshot(), ...extra});
      else state.dropped++;
    };
    let release;
    const gate = new Promise(resolve => { release = resolve; });
    state.maybeRelease = () => {
      const boundary = target === 'startup' ? state.startupRead : state.completionWait;
      if (state.held && boundary && !state.released) {
        state.record('release');
        state.released = true;
        release();
      }
    };
    const preview = document.getElementById('customPreviewResult');
    state.observedWait = () => {
      state.completionWait = true;
      state.record('completion-wait', {markerPresent: preview.textContent === success});
      state.maybeRelease();
    };
    let caller = null;
    const fetch = window.fetch;
    window.fetch = async function(...args) {
      const owner = args[0] === '/decoders' ? caller : null;
      const response = await fetch.apply(this, args);
      if (owner === target) {
        state.held = true;
        state.record('real-response-held', {status: response.status, nativeResponse: response instanceof Response});
        state.maybeRelease();
        await gate;
      }
      return response;
    };
    const apply = window.applyDecoderCatalog;
    window.applyDecoderCatalog = function(value) {
      const sameRevision = decoderRevision === value.revision;
      const sameCatalog = JSON.stringify([window.DECODERS, window.CUSTOM_DECODERS, window.CUSTOM_A_DECODERS,
        window.A_DECODERS, window.ENS_DECODERS]) === JSON.stringify([value.decoders, value.custom,
        value.custom_a, value.a_decoders, value.ens_decoders]);
      const answer = apply.apply(this, arguments);
      state.record('catalog-applied', {sameRevision, sameCatalog});
      return answer;
    };
    const load = window.loadDecoders;
    window.loadDecoders = function(...args) {
      const owner = ++state.reads === 1 ? 'startup' : 'reload';
      state.record(owner + '-start');
      caller = owner;
      let pending;
      try { pending = load.apply(this, args); } finally { caller = null; }
      return pending.then(value => {
        state[owner + 'Done'] = true;
        state.record(owner + '-done');
        return value;
      });
    };
    new MutationObserver(() => {
      if (preview.textContent === success && !state.handlerDone) {
        state.handlerDone = true;
        state.record('handler-completed');
      }
    }).observe(preview, {childList: true, characterData: true, subtree: true});
    // Observe the real actions independently of the driver waits below.
    for (const [id, event, label] of [['reloadCustom', 'click', 'reload-attempt'],
      ['custom_decoder_type', 'input', 'draft-attempt'], ['decoderLocalAI', 'click', 'panel-attempt']]) {
      document.getElementById(id).addEventListener(event, () => state.record(label), {capture: true});
    }
  }, {once: true});
}

async function exercise(page) {
  await page.goto(origin + '/login.html');
  await page.evaluate(() => TraceAuth.ready);
  await expect(page.locator('#login-submit')).toBeEnabled();
  await page.locator('#username').fill('fixture');
  await page.locator('#password').fill('fixture-only-password');
  // Arm before the authenticated navigation, not after an AI settings Save.
  await page.addInitScript(installGate, {target: mode, success});
  await page.locator('#login-submit').click();
  await page.waitForURL(origin + '/dns_frontend.html');
  await page.waitForLoadState('load');
  await page.locator('#menuSettings').click();
  await openDecoderDraft(page, 0, 'catalog_draft', {
    startupPending: () => page.evaluate(() => {
      const s = window.__catalogReadiness;
      if (!s.startupRead) {
        s.startupRead = true;
        s.record('startup-read-null');
        s.maybeRelease();
      }
    }),
    observeReload(preview) {
      if (mode !== 'reload') return;
      // Release only on entry to the shared driver's native text matcher.
      const match = preview._expect.bind(preview);
      preview._expect = async (expression, options) => {
        assert.equal(expression, 'to.have.text');
        const [result] = await Promise.all([match(expression, options),
          page.evaluate(() => window.__catalogReadiness.observedWait())]);
        return result;
      };
    },
  });
  const panel = page.locator('#decoderLocalAIPanel .local-ai');
  await expect(panel).toBeVisible();
  const samples = panel.locator('[data-ai="sample"]');
  const expected = 'Expected IPv4 (comma or space separated)';
  await samples.first().getByLabel(expected, {exact: true}).fill('192.0.2.1');
  await page.evaluate(() => window.__catalogReadiness.record('before-add'));
  await panel.getByRole('button', {name: 'Add sample', exact: true}).click();
  await page.evaluate(() => window.__catalogReadiness.record('after-add'));
  await expect(samples).toHaveCount(2);
  await expect(samples.first().getByLabel('Raw data', {exact: true})).toHaveValue('MTkyLjAuMi4x');
  await expect(samples.first().getByLabel(expected, {exact: true})).toHaveValue('192.0.2.1');
  await samples.nth(1).getByLabel('Usage', {exact: true}).selectOption('validation');
  await expect(page.locator('#custom_name')).toHaveValue('catalog_draft');
}

(async () => {
  const http = {login_ok: 0, catalog_gets: 0, catalog_ok: 0, other_decoder_requests: 0, ai_requests: 0, off_origin: 0};
  const report = {scope: 'authenticated-catalog-draft-only', mode, http, page_errors: 0,
    context_closed: false, browser_closed: false};
  const browser = await chromium.launch({headless: true});
  let context, failure;
  const remember = error => { failure ??= error; };
  const deadline = setTimeout(() => {
    remember(new Error('catalog readiness browser deadline'));
    void browser.close().catch(remember);
  }, 80000);
  try {
    context = await browser.newContext();
    context.on('request', request => {
      const url = new URL(request.url());
      if (url.origin !== origin) http.off_origin++;
      const path = url.pathname.replace(/^\/api\/v1\//, '/');
      if (path.startsWith('/ai/')) http.ai_requests++;
      if (path === '/decoders' && request.method() === 'GET') http.catalog_gets++;
      else if (path.startsWith('/decoders')) http.other_decoder_requests++;
    });
    context.on('response', response => {
      if (response.status() !== 200) return;
      if (response.url() === origin + '/auth/login' && response.request().method() === 'POST') http.login_ok++;
      if (response.url() === origin + '/decoders' && response.request().method() === 'GET') http.catalog_ok++;
    });
    const page = await context.newPage();
    page.on('pageerror', () => report.page_errors++);
    await exercise(page);
    report.page = await page.evaluate(() => {
      const s = window.__catalogReadiness;
      return {events: s.events, dropped: s.dropped, final: s.snapshot()};
    });
  } catch (error) { remember(error); }
  finally {
    try { if (context) { await context.close(); report.context_closed = true; } } catch (error) { remember(error); }
    try { await browser.close(); report.browser_closed = true; } catch (error) { remember(error); }
    clearTimeout(deadline);
  }
  if (failure) throw failure;
  fs.writeFileSync(evidence, JSON.stringify(report, null, 2) + '\n', {flag: 'wx'});
})().catch(error => { console.error(error); process.exitCode = 1; });
