'use strict';
// Real login + initial hashLoad only. No interception or refused-body reader.
const fs = require('node:fs'), path = require('node:path'), assert = require('node:assert/strict');
const {chromium, expect} = require('@playwright/test');
const [origin, observer, endpoint, phase, output] = process.argv.slice(2);

(async () => {
  assert(['initial', 'final'].includes(phase));
  let browser, context, page, deadline, failure, failed = false, stage = 'launch';
  let contextClosed = false, browserClosed = false, readScopes = 0;
  const counts = {settings_gets: 0, settings_posts: 0, other_settings: 0,
    get_503s: 0, other_responses: 0, job_posts: 0, provider_requests: 0, page_errors: 0};
  const count = name => { counts[name] = Math.min(1000000, counts[name] + 1); };
  const remember = error => { if (!failed) { failed = true; failure = error; } };
  const onRequest = request => {
    const url = new URL(request.url()), method = request.method();
    if (url.pathname === '/ai/settings') count(method === 'GET' ? 'settings_gets' : method === 'POST' ? 'settings_posts' : 'other_settings');
    if (url.pathname === '/ai/jobs' && method === 'POST') count('job_posts');
    if (url.origin === new URL(endpoint).origin) count('provider_requests');
  };
  const onResponse = response => {
    if (new URL(response.url()).pathname !== '/ai/settings') return;
    // TraceAuth rejects this non-2xx stream without decoding it. The original
    // server _write observer checks its envelope; never call text/json/body here.
    count(response.request().method() === 'GET' && response.status() === 503 ? 'get_503s' : 'other_responses');
  };
  const onPageError = () => count('page_errors'); // Do not retain exception prose.
  const control = async action => {
    const response = await fetch(observer + '/settings/' + action, {
      method: 'POST', signal: AbortSignal.timeout(10000),
    });
    assert.equal(response.status, 200);
    const state = await response.json();
    assert.equal(state.action, action);
    assert.deepEqual(state.failures, []);
    return state;
  };
  try {
    browser = await chromium.launch({headless: true, timeout: 15000});
    deadline = setTimeout(() => {
      remember(new Error('load_refusal_browser_deadline'));
      void browser.close().catch(remember);
    }, 80000);
    context = await browser.newContext();
    context.setDefaultTimeout(10000);
    context.on('request', onRequest);
    context.on('response', onResponse);

    await context.addInitScript(() => {
      window.__loadRefusalSawLoaded = false;
      new MutationObserver(() => {
        if (document.getElementById('aiSettingsStatus')?.textContent.includes('Loaded saved AI settings')) {
          window.__loadRefusalSawLoaded = true;
        }
      }).observe(document, {subtree: true, childList: true, characterData: true});
    });
    page = await context.newPage();
    page.on('pageerror', onPageError);
    stage = 'login';
    await page.goto(origin + '/login.html');
    await page.evaluate(() => TraceAuth.ready);
    await expect(page.locator('#login-submit')).toBeEnabled();
    await page.locator('#username').fill('fixture');
    await page.locator('#password').fill('fixture-only-password');
    await page.locator('#login-submit').click();
    await page.waitForURL('**/dns_frontend.html');
    await page.waitForLoadState('load');
    stage = 'initial-load';
    // Always controlled, including inherited AI_SETTINGS_NATIVE_SCHEDULE=1.
    // Attempt end even if begin's acknowledgement or the body fails.
    let bodyFailed = false;
    try {
      await control('begin');
      readScopes++;
      await page.goto(origin + '/dns_frontend.html#settings-ai');
      await expect(page.locator('#aiSettingsStatus')).toContainText('Load failed; explicitly Load to retry');
      await expect(page.locator('#aiSettingsStatus')).not.toContainText('Loaded');
      await expect(page.locator('#saveAISettings')).toBeDisabled();
      await expect(page.locator('#loadAISettings')).toBeEnabled();
      await expect(page.locator('#aiSettingsFields')).toHaveJSProperty('disabled', true);
      await expect(page.locator('#aiApiKey')).toHaveValue('');
      for (const id of ['aiEnabled', 'aiProvider', 'aiBaseURL', 'aiModel', 'aiModelDigest',
        'aiEndpointPolicy', 'aiTokenLimitField', 'aiApiKey', 'aiClearKey']) {
        await expect(page.locator('#' + id)).toBeDisabled();
      }
      assert.equal(await page.evaluate(() => window.__loadRefusalSawLoaded), false);
    } catch (error) {
      bodyFailed = true;
      throw error;
    } finally {
      try { await control('end'); } catch (error) { if (!bodyFailed) throw error; }
    }
    stage = 'server-receipt';
    const response = await fetch(observer, {signal: AbortSignal.timeout(10000)});
    assert.equal(response.status, 200);
    const state = await response.json();
    assert.deepEqual(state, {revision: 0, config_absent: true, compatible_calls: 0,
      native_calls: 0, jobs: 0, response: {status: 503, code: 'privacy_unavailable',
        receipt_absent: true, closed_error_envelope: true}});
  } catch (error) {
    remember(error);
  } finally {
    // Keep metadata listeners through closure so late retries cannot disappear.
    try { if (context) { await context.close(); contextClosed = true; } } catch (error) { remember(error); }
    try { if (browser) { await browser.close(); browserClosed = true; } } catch (error) { remember(error); }
    clearTimeout(deadline);
    try {
      if (context) {
        context.removeListener('request', onRequest);
        context.removeListener('response', onResponse);
      }
      if (page) page.removeListener('pageerror', onPageError);
    } catch (error) { remember(error); }
  }
  try {
    assert(contextClosed && browserClosed);
    assert.equal(readScopes, 1);
    assert.deepEqual(counts, {settings_gets: 1, settings_posts: 0, other_settings: 0,
      get_503s: 1, other_responses: 0, job_posts: 0, provider_requests: 0, page_errors: 0});
  } catch (error) { remember(error); }
  const receipt = {scope: 'native-get-no-progress-initial-load-characterization', phase,
    settings_schedule: 'controlled-strict-refusal', read_scopes: readScopes, ...counts,
    context_closed: contextClosed, browser_closed: browserClosed, passed: !failed,
    failure_stage: failed ? stage : null};
  try { fs.writeFileSync(path.join(output, 'load-refusal-browser.json'), JSON.stringify(receipt, null, 2)); }
  catch (error) { remember(error); }
  if (failed) throw failure;
})().catch(() => {
  // No payloads, URLs, credentials, headers, environment or error prose in receipts.
  console.error('load_refusal_browser_failed');
  process.exitCode = 1;
});
