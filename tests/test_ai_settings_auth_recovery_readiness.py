"""Auth-recovery driver-policy RED; not Chromium/native-privacy acceptance.

Evaluate the complete, unmodified browser-mode driver in a bounded Node VM.
Playwright and observer I/O are synthetic; node:assert, the driver's assertions
and its outer catch are real. Settings bytes come from the existing pure UI
fixture producer, not an invented settings response. CDP observations use the
actual local source bytes, but do NOT establish real browser execution.

GREEN's test-only interface appends observerURL after the existing browser CLI
arguments. Both normal Loads are always controlled, including when the parent
sets AI_SETTINGS_NATIVE_SCHEDULE=1. The intentional auth-failure reload is not.
The real fixture must later own/release SettingsReadiness and its observer;
this VM neither imports the app fixture nor starts HTTP, Chromium or providers.
"""
import ast
import json
from pathlib import Path
import shutil
import subprocess

import pytest


ROOT = Path(__file__).resolve().parents[1]
DRIVER = 'tests/ai_settings_auth_recovery_browser.js'
READS = ('initial', 'explicit')
ENVIRONMENTS = (pytest.param(False, id='unset'), pytest.param(True, id='native-set'))

# Pattern shared with test_ai_settings_load_readiness.py: evaluate real driver
# bytes without source rewriting or an assertion shim; compare the exact event
# trace and the caught primary object's identity. The fs substitute can only
# return preloaded source buffers or suppress the driver's one report write.
VM = r"""
'use strict';
const fs = require('node:fs'), vm = require('node:vm');
const assert = require('node:assert/strict'), path = require('node:path');
const crypto = require('node:crypto');
(async () => {
  const cfg = JSON.parse(process.argv[1]);
  assert.equal(cfg.driver, 'tests/ai_settings_auth_recovery_browser.js');
  const root = process.cwd(), source = fs.readFileSync(cfg.driver, 'utf8');
  const names = ['dns_frontend.js', 'auth_frontend.js', 'delivery_health.js', 'ai_settings.js','ui_target_identity.js','ui_query_results.js','static/relationship_map.js','static/relationship_graph.js'];
  const sources = new Map(names.map(name => [name, fs.readFileSync(path.join(root, name))]));
  const origin = 'http://application.invalid', observer = 'http://observer.invalid';
  const out = 'synthetic-output-never-written', events = [], listeners = new Map();
  const primary = new Error('SYNTHETIC auth-recovery Load failure');
  const secondary = new Error('SYNTHETIC readiness end failure');
  let box, active = false, current = 'login', thrown = false, routeAuth, parsed, waiting;
  let status = '', fieldsDisabled = true, saveDisabled = true, loadDisabled = false;
  const realmJSON = value => vm.runInContext('JSON', box).parse(JSON.stringify(value));
  function failAt(point) {
    if (current === cfg.read && point === cfg.fault) {
      assert.equal(thrown, false, 'the selected action/matcher must not be retried');
      thrown = true;
      events.push(['throw-primary', point]);
      throw primary;
    }
  }
  function request(url, method = 'GET') {
    const callback = listeners.get('request');
    assert.equal(typeof callback, 'function');
    callback({url: () => origin + url, method: () => method});
  }
  const response = {
    url: () => origin + '/ai/settings',
    status() {
      events.push(['response-status', active]);
      return cfg.foreign === 'non-200' ? 503 : 200;
    },
    async json() {
      events.push(['response-json', active]);
      // These bytes were emitted by ai_settings_ui_fixture.produce in Python.
      return vm.runInContext('JSON', box).parse(cfg.receipt);
    },
  };
  async function dispatch(read) {
    current = read;
    events.push(['action', read, active]);
    failAt('action');
    status = 'Loaded saved AI settings';
    fieldsDisabled = read === 'explicit' && cfg.foreign === 'fields-disabled-after-load';
    saveDisabled = read === 'explicit' && cfg.foreign === 'save-disabled-after-load';
    request('/ai/settings');
    if (read === 'explicit') {
      assert(waiting && waiting.predicate(response), 'original response waiter must select this GET');
      waiting.resolve(response);
      waiting = undefined;
    }
  }
  const selectors = new Set(['#login-submit', '#username', '#password', '#aiSettingsStatus',
    '#current-user', '#loadAISettings', '#aiSettingsFields', '#saveAISettings', '#security-nav']);
  function locator(selector) {
    assert(selectors.has(selector), 'unexpected action beyond the original auth-recovery scenario');
    return {
      selector,
      async fill(value) {
        assert(['#username', '#password'].includes(selector));
        assert.equal(value, selector === '#username' ? 'fixture' : 'fixture-only-password');
      },
      async click() {
        if (selector === '#login-submit') return;
        assert.equal(selector, '#loadAISettings');
        return dispatch('explicit');
      },
    };
  }
  function expect(node, ...options) {
    assert.equal(options.length, 0, 'keep original matcher configuration');
    return {
      async toBeEnabled(...overrides) {
        assert.equal(overrides.length, 0);
        assert(['#login-submit', '#loadAISettings', '#saveAISettings'].includes(node.selector));
        const disabled = node.selector === '#loadAISettings' ? loadDisabled
          : node.selector === '#saveAISettings' ? saveDisabled : false;
        assert.equal(disabled, false);
      },
      async toBeDisabled(...overrides) {
        assert.equal(overrides.length, 0);
        assert.equal(node.selector, '#saveAISettings');
        assert.equal(saveDisabled, true);
      },
      async toContainText(value, ...overrides) {
        if (node.selector === '#current-user') {
          assert.equal(value, 'fixture (admin)');
          assert.equal(overrides.length, 1);
          assert.equal(overrides[0].timeout, 12000);
          assert.deepEqual(Object.keys(overrides[0]), ['timeout']);
          return;
        }
        assert.equal(node.selector, '#aiSettingsStatus');
        assert.equal(overrides.length, 0, 'no Load matcher timeout extension');
        assert(['Loaded', 'explicitly Load'].includes(value));
        if (value === 'Loaded') {
          assert(['initial', 'explicit'].includes(current));
          events.push(['loaded', current, active]);
          failAt('loaded');
        }
        assert(status.includes(value));
      },
      async toHaveJSProperty(name, value, ...overrides) {
        assert.equal(overrides.length, 0);
        assert.equal(node.selector, '#aiSettingsFields');
        assert.equal(name, 'disabled');
        assert.equal(fieldsDisabled, value);
      },
      async toHaveCount(value, ...overrides) {
        assert.equal(overrides.length, 0);
        assert.equal(node.selector, '#security-nav');
        assert.equal(value, 1);
      },
    };
  }
  const page = {
    locator,
    on(name, callback) {
      assert(['request', 'pageerror'].includes(name));
      listeners.set(name, callback);
    },
    async goto(url) {
      if (url === origin + '/login.html') return;
      assert.equal(url, origin + '/dns_frontend.html#settings-ai');
      return dispatch('initial');
    },
    async waitForURL(url) { assert.equal(url, '**/dns_frontend.html'); },
    async waitForLoadState(state) { assert.equal(state, 'load'); },
    async evaluate(callback) { return callback(); },
    waitForResponse(predicate) {
      assert.equal(waiting, undefined, 'no additional settings response waiter');
      return new Promise(resolve => { waiting = {predicate, resolve}; });
    },
    async reload() {
      current = 'auth-reload';
      events.push(['auth-reload', active]);
      failAt('action');
      assert.equal(typeof routeAuth, 'function');
      const route = {
        async abort(reason) { assert.equal(reason, 'failed'); },
        async continue() {},
      };
      request('/auth/me');
      await routeAuth(route);
      if (cfg.foreign !== 'missing-auth-retry') {
        request('/auth/me');
        await routeAuth(route);
      }
      box.TraceAuth = realmJSON({user: {role: cfg.foreign === 'foreign-role' ? 'viewer' : 'admin'}});
      box.window = realmJSON({aiRecoveryStatuses: cfg.foreign === 'missing-failure-feedback'
        ? ['Authentication restored; explicitly Load to review']
        : ['Load failed; explicitly Load to retry', 'Authentication restored; explicitly Load to review']});
      status = 'Authentication restored; explicitly Load to review';
      fieldsDisabled = cfg.foreign !== 'fields-enabled-before-load';
      saveDisabled = cfg.foreign !== 'save-enabled-before-load';
      loadDisabled = cfg.foreign === 'load-disabled';
      if (cfg.foreign === 'automatic-get') request('/ai/settings');
      if (cfg.foreign === 'automatic-post') request('/ai/settings', 'POST');
      if (cfg.foreign === 'automatic-job') request('/ai/jobs', 'POST');
    },
  };
  const cdp = {
    on(name, callback) { assert.equal(name, 'Debugger.scriptParsed'); parsed = callback; },
    async send(command, options) {
      if (command === 'Debugger.enable') {
        assert.equal(typeof parsed, 'function');
        for (const name of names) parsed({url: origin + '/' + name, scriptId: name});
        return;
      }
      assert.equal(command, 'Debugger.getScriptSource');
      assert(sources.has(options.scriptId));
      const bytes = sources.get(options.scriptId).toString('utf8');
      return {scriptSource: bytes + (cfg.foreign === 'foreign-source'
        && options.scriptId === 'ai_settings.js' ? '\n' : '')};
    },
  };
  const context = {
    async newPage() { return page; },
    async newCDPSession(owner) { assert.equal(owner, page); return cdp; },
    async addInitScript(callback) { assert.equal(typeof callback, 'function'); },
    async route(pattern, callback) {
      assert.equal(pattern, '**/auth/me', 'settings API must not be intercepted');
      assert.equal(routeAuth, undefined);
      routeAuth = callback;
    },
    async close() { events.push(['context-close']); },
  };
  const browser = {
    async newContext() { return context; },
    async close() { events.push(['browser-close']); },
  };
  const fakeProcess = {
    argv: ['node', cfg.driver, 'browser', root, origin, out, observer],
    env: cfg.native ? {AI_SETTINGS_NATIVE_SCHEDULE: '1'} : {},
    exitCode: 0,
  };
  box = vm.createContext({
    URL, Buffer, process: fakeProcess,
    require(name) {
      if (name === 'node:assert/strict') return assert;
      if (name === 'node:path') return path;
      if (name === 'node:vm') return vm;
      if (name === 'node:crypto') return crypto;
      if (name === 'node:fs') return {
        readFileSync(filename) {
          const name = path.relative(root, filename);
          assert.equal(filename, path.join(root, name));
          assert(sources.has(name), 'only the original source checks may read files');
          return Buffer.from(sources.get(name));
        },
        writeFileSync(filename, value) {
          assert.equal(filename, path.join(out, 'auth-recovery.json'));
          assert.equal(typeof value, 'string');
          events.push(['artifact-suppressed']); // Do not write or validate report metadata.
        },
      };
      assert.equal(name, path.join(root, 'node_modules/@playwright/test'));
      return {expect, chromium: {async launch(options) {
        assert.equal(options.headless, true);
        return browser;
      }}};
    },
    async fetch(url, options) {
      assert.equal(options.method, 'POST');
      let action;
      if (url === observer + '/settings/begin') {
        action = 'begin';
        assert.equal(active, false, 'readiness scopes must not overlap');
        active = true;
      } else {
        assert.equal(url, observer + '/settings/end', 'no product/provider fetch');
        action = 'end';
        assert.equal(active, true, 'end must own a successful begin');
        active = false;
      }
      events.push([action]);
      if (action === 'end' && cfg.end_failure && current === cfg.read) {
        events.push(['end-error']);
        throw secondary; // Release already happened; preserve an earlier primary.
      }
      return {status: 200, async json() { return realmJSON({action, failures: []}); }};
    },
    console: {
      log() { assert.fail('only browser mode may execute'); },
      error(error, ...rest) {
        assert.equal(rest.length, 0);
        events.push(['outer-error', error === primary, error === secondary,
          error != null && error.code === 'ERR_ASSERTION']);
      },
    },
  });
  // No driver transformation, helper extraction or assertion replacement.
  // This promise includes the original driver's outer .catch.
  await vm.runInContext(source, box, {filename: cfg.driver, timeout: 1000});
  events.push(['exit', fakeProcess.exitCode], ['active', active]);
  process.stdout.write(JSON.stringify(events));
})().catch(() => {
  process.stdout.write(JSON.stringify([['harness-error']]));
  process.exitCode = 1;
});
"""


def _trace(*, read='none', fault='none', end_failure=False, native=False, foreign=None):
    from ai_settings_ui_fixture import produce

    node = shutil.which('node')
    assert node is not None, 'Node is required for the unmodified-driver VM contract'
    receipt = produce({'revision': 1} if foreign == 'foreign-revision' else {})['wire']
    result = subprocess.run(
        [node, '-e', VM, json.dumps(dict(driver=DRIVER, read=read, fault=fault,
                                       end_failure=end_failure, native=native,
                                       foreign=foreign, receipt=receipt))],
        cwd=ROOT, env={}, capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stderr == ''
    return json.loads(result.stdout)


def _expected(*, read='none', fault='none', end_failure=False):
    events = []
    outcome = None
    for boundary in READS:
        selected = boundary == read
        events += [['begin'], ['action', boundary, True]]
        if selected and fault == 'action':
            events.append(['throw-primary', 'action'])
            outcome = 'primary'
        else:
            if boundary == 'explicit':
                events += [['response-status', True], ['response-json', True]]
            events.append(['loaded', boundary, True])
            if selected and fault == 'loaded':
                events.append(['throw-primary', 'loaded'])
                outcome = 'primary'
        events.append(['end'])
        if selected and end_failure:
            events.append(['end-error'])
            outcome = outcome or 'secondary'
        if outcome:
            break
        if boundary == 'initial':
            events.append(['auth-reload', False])
            if read == 'auth-reload':
                events.append(['throw-primary', 'action'])
                outcome = 'primary'
                break
    events += [['artifact-suppressed'], ['context-close'], ['browser-close']]
    if outcome:
        events.append(['outer-error', outcome == 'primary', outcome == 'secondary', False])
    return events + [['exit', 1 if outcome else 0], ['active', False]]


@pytest.mark.parametrize('native', ENVIRONMENTS)
@pytest.mark.parametrize('read,fault,end_failure', [
    pytest.param(read, fault, end_failure, id=f'{read}-{fault}-{label}')
    for read in READS
    for fault in ('action', 'loaded')
    for label, end_failure in (('end-ok', False), ('end-error', True))
])
def test_auth_recovery_load_scope_releases_and_preserves_primary(read, fault, end_failure, native):
    """Missing begin/end is RED; an end failure cannot replace the exact primary."""
    assert _trace(read=read, fault=fault, end_failure=end_failure, native=native) == _expected(
        read=read, fault=fault, end_failure=end_failure)


@pytest.mark.parametrize('native', ENVIRONMENTS)
def test_auth_recovery_success_scopes_exclude_intentional_auth_reload(native):
    """Both successful Loads are controlled even with the unrelated opt-in set."""
    assert _trace(native=native) == _expected()


@pytest.mark.parametrize('native', ENVIRONMENTS)
@pytest.mark.parametrize('read', READS)
def test_auth_recovery_end_failure_without_primary_remains_fatal(read, native):
    assert _trace(read=read, end_failure=True, native=native) == _expected(
        read=read, end_failure=True)


@pytest.mark.parametrize('native', ENVIRONMENTS)
def test_auth_recovery_reload_failure_does_not_own_readiness(native):
    assert _trace(read='auth-reload', fault='action', end_failure=True, native=native) == _expected(
        read='auth-reload', fault='action', end_failure=True)


@pytest.mark.parametrize('foreign', [
    'foreign-role', 'missing-auth-retry', 'missing-failure-feedback',
    'automatic-get', 'automatic-post', 'automatic-job', 'non-200', 'foreign-revision',
    'load-disabled', 'fields-enabled-before-load', 'save-enabled-before-load',
    'fields-disabled-after-load', 'save-disabled-after-load', 'foreign-source',
])
def test_auth_recovery_original_negative_oracles_remain_fatal(foreign):
    """Unchanged real assertions must reject hostile synthetic observations.

    This is not a privacy refusal test. Deliberately do not make these controls
    depend on the new gate trace: they also characterize the old driver's
    independent auth, receipt, field-state, request and exact-source checks.
    """
    events = _trace(foreign=foreign)
    assert [event for event in events if event[0] == 'outer-error'] == [
        ['outer-error', False, False, True]]
    assert events[-2:] == [['exit', 1], ['active', False]]
    assert events.count(['artifact-suppressed']) == 1
    assert events.count(['context-close']) == events.count(['browser-close']) == 1
    assert events.index(['context-close']) < events.index(['browser-close'])


def test_auth_recovery_original_body_oracles_and_80s_fixture_bound_are_retained():
    """Narrow source/AST guard; later real-fixture acceptance is still required."""
    source = (ROOT / DRIVER).read_text()
    loaded = "await expect(page.locator('#aiSettingsStatus')).toContainText('Loaded');"
    assert source.count(loaded) == 2
    for literal in (
        "await page.goto(origin + '/dns_frontend.html#settings-ai');",
        "await context.route('**/auth/me', route => !faults++ ? route.abort('failed') : route.continue());",
        'requests.length = 0;',
        'await page.reload(); // Same hash alone does not create a new auth lifetime.',
        "await expect(page.locator('#current-user')).toContainText('fixture (admin)', {timeout:12000});",
        "assert.equal(await page.evaluate(() => TraceAuth.user.role), 'admin');",
        "assert(faults >= 2, 'actual auth retry must complete');",
        'report.status_history = await page.evaluate(() => window.aiRecoveryStatuses);',
        "await expect(page.locator('#loadAISettings')).toBeEnabled();",
        "assert(report.status_history.some(text => /Load failed/.test(text)), 'failed auth must leave truthful retryable feedback');",
        "await expect(page.locator('#aiSettingsStatus')).toContainText('explicitly Load');",
        "await expect(page.locator('#aiSettingsFields')).toHaveJSProperty('disabled', true);",
        "await expect(page.locator('#saveAISettings')).toBeDisabled();",
        "assert.equal(requests.filter(r => r.path === '/ai/settings').length, 0, 'recovery cannot auto-load or save');",
        "await expect(page.locator('#security-nav')).toHaveCount(1);",
        "const receipt = page.waitForResponse(r => new URL(r.url()).pathname === '/ai/settings');",
        "await page.locator('#loadAISettings').click();",
        'const response = await receipt;',
        'assert.equal(response.status(), 200);',
        'const wire = await response.json();',
        'assert.equal(wire.revision, 0);',
        "await expect(page.locator('#aiSettingsFields')).toHaveJSProperty('disabled', false);",
        "await expect(page.locator('#saveAISettings')).toBeEnabled();",
        "assert.equal(requests.filter(r => r.path === '/ai/settings' && r.method === 'GET').length, 1);",
        "assert(!requests.some(r => r.path === '/ai/settings' && r.method === 'POST'));",
        "assert(!requests.some(r => r.path.startsWith('/ai/jobs')));",
        'assert.deepEqual(errors, []);',
        "assert(bytes.equals(expected), 'executed JS must equal the tested source');",
        "if(report.passed) for(const name of ['dns_frontend.js','auth_frontend.js','delivery_health.js','ai_settings.js','ui_target_identity.js','ui_query_results.js','static/relationship_map.js','static/relationship_graph.js']) assert(sources.some(row => row.name === name));",
        "assert.deepEqual(errors, [], 'page execution and exact source observation must succeed');",
        'try { if(context) await context.close(); } finally { await browser.close(); }',
    ):
        assert source.count(literal) == 1, literal

    # Parse only; do not import the actual application/browser fixture.
    fixture = (ROOT / 'tests/test_ai_settings_auth_recovery.py').read_text()
    tree = ast.parse(fixture)
    function = next(node for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == 'test_ai_settings_auth_recovery')
    runs = [node for node in ast.walk(function)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == 'subprocess' and node.func.attr == 'run']
    assert len(runs) == 1
    assert [ast.literal_eval(keyword.value) for keyword in runs[0].keywords
            if keyword.arg == 'timeout'] == [80]
    for literal in (
        "assert source == ROOT / (name.replace('.', '/') + '.py')",
        "assert app.config['config_revision'] == 0",
        'assert not Path(app.core.service.config_path).exists()',
        'assert not app.native_requests',
    ):
        assert literal in fixture
