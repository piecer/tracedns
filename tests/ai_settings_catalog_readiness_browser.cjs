'use strict';
// Test-only scheduling of real Responses in the unchanged browser entrypoint.
// No route mocks, altered payloads, fake revisions, sleeps or deadline changes.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {chromium} = require('@playwright/test');
const mode = process.env.AI_CATALOG_GATE;
assert(['startup', 'reload'].includes(mode));
const report = {mode, pages: [], capture_errors: [], process_exit: null};
const installed = new WeakSet();

function installGate(target) {
  window.addEventListener('load', () => {
    const success = 'Catalog reloaded; draft retained — review it before saving.';
    const state = window.__catalogReadiness = {
      events: [], dropped: 0, reads: 0, held: false, released: false,
      startupDone: false, reloadDone: false, handlerDone: false,
      startupRead: false, completionWait: false,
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
    state.observedRead = value => {
      if (target === 'startup' && value === null && decoderRevision === null && !state.startupRead) {
        state.startupRead = true;
        state.record('startup-read-null');
        state.maybeRelease();
      }
      if (target === 'reload' && value === 1 && state.reads === 2)
        state.record('same-revision-read');
    };
    state.observedWait = () => {
      if (state.reads === 2 && !state.completionWait) {
        state.completionWait = true;
        state.record('completion-wait', {markerPresent:
          document.getElementById('customPreviewResult').textContent === success});
        state.maybeRelease();
      }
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
      if (document.getElementById('customPreviewResult').textContent === success && !state.handlerDone) {
        state.handlerDone = true;
        state.record('handler-completed');
      }
    }).observe(document.getElementById('customPreviewResult'), {childList: true, characterData: true, subtree: true});
  }, {once: true});
}

const launch = chromium.launch;
chromium.launch = async function(...args) {
  const browser = await launch.apply(this, args);
  const newContext = browser.newContext;
  browser.newContext = async function(...args) {
    const context = await newContext.apply(this, args);
    const newPage = context.newPage;
    context.newPage = async function(...args) {
      const page = await newPage.apply(this, args);
      const evaluate = page.evaluate.bind(page), reload = page.reload.bind(page);
      let armed = false;
      page.reload = async function(...args) {
        assert(!armed, 'gate covers the single post-settings page reload');
        armed = true;
        await page.addInitScript(installGate, mode);
        const response = await reload(...args);
        // This control deliberately establishes startup-before-explicit-reload.
        // The other mode holds startup and tests that ordering independently.
        if (mode === 'reload') await page.waitForFunction(() => window.__catalogReadiness?.startupDone);
        return response;
      };
      page.evaluate = async function(...args) {
        const value = await evaluate(...args);
        if (armed && (value === null || value === 1))
          await evaluate(value => window.__catalogReadiness.observedRead(value), value);
        return value; // Never substitute the value actually read by expect.poll.
      };
      const snapshot = label => evaluate(label => {
        const s = window.__catalogReadiness;
        s.record(label);
        return s.snapshot();
      }, label);
      const prototype = Object.getPrototypeOf(page.locator('html'));
      assert(!installed.has(prototype), 'one application page owns this probe');
      installed.add(prototype);
      const click = prototype.click, select = prototype.selectOption, expect = prototype._expect;
      prototype.click = async function(...args) {
        const selector = this.toString();
        if (selector.includes('#reloadCustom')) {
          if (mode === 'startup') await page.waitForFunction(() => window.__catalogReadiness.held);
          const state = await snapshot('reload-attempt');
          assert(state.startupDone, 'startup catalog must apply before explicit Reload');
        }
        if (selector.includes('#decoderLocalAI')) {
          const state = await snapshot('panel-attempt');
          assert(state.handlerDone, 'Reload handler must complete before opening the AI panel');
        }
        const adding = selector.includes('Add sample');
        if (adding) await snapshot('before-add');
        const value = await click.apply(this, args);
        if (adding) await snapshot('after-add');
        return value;
      };
      prototype.selectOption = async function(...args) {
        if (this.toString().includes('#custom_decoder_type')) {
          if (mode === 'reload') await page.waitForFunction(() => window.__catalogReadiness.held);
          const state = await snapshot('draft-attempt');
          assert(state.reloadDone && state.handlerDone,
            'explicit Reload handler must complete before decoder draft editing');
        }
        return select.apply(this, args);
      };
      prototype._expect = async function(expression, options) {
        const pending = expect.call(this, expression, options);
        // Observe the real native matcher entering its wait, not its eventual
        // result. Releasing at an edit would deadlock the corrected test.
        void pending.catch(() => {});
        if (armed && expression === 'to.have.text' && this.toString().includes('#customPreviewResult'))
          await evaluate(() => window.__catalogReadiness.observedWait());
        return pending;
      };
      return page;
    };
    const close = context.close;
    context.close = async function(...args) {
      for (const page of this.pages()) {
        try {
          const data = await page.evaluate(() => {
            const s = window.__catalogReadiness;
            return s ? {events: s.events, dropped: s.dropped, final: s.snapshot()} : null;
          });
          if (data) report.pages.push(data);
        } catch (_) { report.capture_errors.push('final-snapshot-failed'); }
      }
      return close.apply(this, args);
    };
    return context;
  };
  return browser;
};
process.once('exit', code => {
  report.process_exit = code;
  fs.writeFileSync(process.env.AI_CATALOG_EVIDENCE, JSON.stringify(report, null, 2) + '\n', {flag: 'wx'});
});
