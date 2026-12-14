"""Driver-contract RED, not Chromium/product/privacy acceptance.

Evaluate the complete, unmodified on-disk JS drivers in Node's VM. Only their
Playwright/observer/process/filesystem dependencies are synthetic. A selected
dispatch, Save completion or UI matcher throws one fixed object; the
real driver's outer catch must see that same object after releasing readiness.
No browser, server, provider, response collector or production module runs.

The real 5000ms default matcher is NOT exercised here: literal, option-free
Loaded assertions are retained, as are the 80000ms/100s acceptance bounds.
"""
import ast
import json
from pathlib import Path
import shutil
import subprocess

import pytest


ROOT = Path(__file__).resolve().parents[1]
APPLICATION = 'tests/ai_settings_application_browser.js'
REFUSAL = 'tests/ai_settings_privacy_refusal_browser.js'
SCENARIOS = ('delivery-en', 'delivery-ko', 'decoder', 'auth-error',
             'request-error', 'rate-error', 'uncertain', 'reconfigure')
READS = ('initial', 'explicit', 'reload')

# Do not replace source text, export an invented helper, or stub node:assert.
# Observer JSON is materialized in the VM realm so real deepEqual sees the
# same Array prototype as the unchanged driver; no assertion shim is needed.
VM = r"""
'use strict';
const fs = require('node:fs'), vm = require('node:vm');
const assert = require('node:assert/strict'), path = require('node:path');
(async () => {
  const cfg = JSON.parse(process.argv[1]);
  assert(['tests/ai_settings_application_browser.js',
          'tests/ai_settings_privacy_refusal_browser.js'].includes(cfg.driver));
  const source = fs.readFileSync(cfg.driver, 'utf8');
  const events = [], primary = new Error('SYNTHETIC load body failure');
  const cleanup = new Error('SYNTHETIC readiness end failure');
  const origin = 'http://application.invalid', observer = 'http://observer.invalid';
  const endpoint = 'http://provider.invalid/v1', timer = {};
  let active = false, current = 'login', thrown = false, box, finishSave;
  const realmJSON = value => vm.runInContext('JSON', box).parse(JSON.stringify(value));
  function failAt(point) {
    if (current === cfg.read && point === cfg.fault) {
      assert.equal(thrown, false, 'the selected read must not be replayed');
      thrown = true;
      events.push(['throw-primary', point]);
      throw primary;
    }
  }
  async function dispatch(read) {
    current = read;
    events.push(['action', read, active]);
    failAt('action');
  }
  const selectors = new Set([
    '#login-submit', '#username', '#password', '#aiSettingsStatus', '#aiProvider',
    '#aiEnabled', '#aiEndpointPolicy', '#aiTokenLimitField', '#aiBaseURL',
    '#aiModel', '#aiApiKey', '#saveAISettings', '#loadAISettings',
    '#aiKeyConfigured', '.local-ai',
  ]);
  function locator(selector) {
    assert(selectors.has(selector), 'unexpected locator beyond the settings prefix');
    return {
      selector,
      async fill() {
        assert(['#username', '#password', '#aiBaseURL', '#aiModel', '#aiApiKey'].includes(selector));
      },
      async selectOption() {
        assert(['#aiProvider', '#aiEndpointPolicy', '#aiTokenLimitField'].includes(selector));
      },
      async check() { assert.equal(selector, '#aiEnabled'); },
      async click() {
        if (selector === '#login-submit') return;
        if (selector === '#saveAISettings') {
          await dispatch('save');
          if (finishSave) setImmediate(finishSave); // Receipt arrives after click returns.
          return;
        }
        assert.equal(selector, '#loadAISettings');
        return dispatch('explicit');
      },
    };
  }
  function expect(node, ...options) {
    assert.equal(options.length, 0, 'keep the existing matcher configuration');
    return {
      async toBeEnabled() { assert.equal(node.selector, '#login-submit'); },
      async toContainText(value, ...overrides) {
        assert.equal(overrides.length, 0, 'no matcher timeout extension');
        if (node.selector === '#aiKeyConfigured') {
          assert.equal(value, 'Key configured');
          return;
        }
        assert.equal(node.selector, '#aiSettingsStatus');
        if (value === 'Loaded') {
          assert(['initial', 'explicit', 'reload'].includes(current));
          events.push(['loaded', current, active]);
          failAt('loaded');
          return;
        }
        assert.equal(value, 'Saved local settings');
        assert.equal(current, 'save');
        events.push(['saved', active]);
        failAt('saved');
      },
      async toHaveValue(value) {
        assert.equal(node.selector, '#aiApiKey');
        assert.equal(value, '');
      },
      async toHaveCount(value) {
        assert.equal(node.selector, '.local-ai');
        assert.equal(value, 0);
      },
    };
  }
  const page = {
    locator,
    async waitForResponse(predicate, {timeout}) {
      assert.equal(timeout, 15000);
      assert.equal(finishSave, undefined, 'only one Save in this prefix');
      events.push(['arm-save', active]);
      await new Promise(resolve => { finishSave = resolve; });
      const response = (method, url) => ({url: () => url, request: () => ({method: () => method})});
      const target = origin + '/ai/settings';
      assert(!await predicate(response('GET', target)));
      assert(!await predicate(response('POST', origin + '/ai/jobs')));
      assert(!await predicate(response('POST', observer + '/ai/settings')));
      const post = {...response('POST', target), status: () => {
          if (cfg.fault !== 'status') return 200;
          thrown = true;
          return 503;
        },
        async finished() {
          await new Promise(resolve => setImmediate(resolve));
          events.push(['finished', active]);
          failAt('receipt');
          return null;
        }};
      assert(await predicate(post));
      return post;
    },
    on(name) { assert(['pageerror', 'console'].includes(name)); },
    async goto(url) {
      if (url === origin + '/login.html') return;
      assert.equal(url, origin + '/dns_frontend.html#settings-ai');
      return dispatch('initial');
    },
    async evaluate() { assert.equal(current, 'login'); },
    async waitForURL(url) { assert.equal(url, '**/dns_frontend.html'); },
    async waitForLoadState(state) { assert.equal(state, 'load'); },
    async reload() { return dispatch('reload'); },
  };
  const context = {
    on(name) { assert(['request', 'response'].includes(name)); },
    removeListener(name) { assert.equal(name, 'response'); },
    async newPage() { return page; },
    async close() { events.push(['context-close']); },
  };
  const browser = {
    async newContext() { return context; },
    async close() { events.push(['browser-close']); },
  };
  const fakeProcess = {
    argv: ['node', cfg.driver, origin, observer, endpoint, cfg.scenario,
           'synthetic-output-never-written'],
    env: {
      AI_TEST_NATIVE_SETTINGS: JSON.stringify({base_url: 'http://provider.invalid',
        model: 'synthetic-native', model_digest: 'sha256:' + 'a'.repeat(64)}),
      ...(cfg.native ? {AI_SETTINGS_NATIVE_SCHEDULE: '1'} : {}),
    },
    exitCode: 0,
  };
  box = vm.createContext({
    URL, process: fakeProcess,
    require(name) {
      if (name === 'node:assert/strict') return assert;
      if (name === 'node:path') return path;
      if (name === 'node:fs') return {
        writeFileSync() { assert.fail('the driver must not write acceptance artifacts'); },
      };
      assert.equal(name, '@playwright/test', 'unexpected dependency');
      return {expect, chromium: {async launch() { return browser; }}};
    },
    async fetch(url, options) {
      if (url === observer) {
        assert.equal(options, undefined);
        events.push(['observe', active]);
        return {status: 200, async json() {
          return realmJSON({compatible_calls: 0, native_calls: 0});
        }};
      }
      assert.equal(options.method, 'POST');
      let action;
      if (url === observer + '/settings/begin') {
        action = 'begin';
        assert.equal(active, false, 'readiness scopes must not overlap');
        active = true;
      } else {
        assert.equal(url, observer + '/settings/end', 'no product/provider fetch');
        action = 'end';
        assert.equal(active, true, 'end must have a matching begin');
        active = false;
      }
      events.push([action]);
      // Model an end response failure *after* release, like observer cleanup.
      if (action === 'end' && thrown && cfg.end_failure) {
        events.push(['end-error']);
        throw cleanup;
      }
      return {status: 200, async json() { return realmJSON({action, failures: []}); }};
    },
    console: {error(error, ...rest) {
      assert.equal(rest.length, 0);
      events.push(['outer-error', cfg.fault === 'status'
        ? error.code === 'ERR_ASSERTION' && error.actual === 503 && error.expected === 200
        : error === primary]);
    }},
    setTimeout(callback, milliseconds) {
      assert.equal(typeof callback, 'function');
      assert.equal(milliseconds, 80000);
      events.push(['watchdog', milliseconds]);
      return timer;
    },
    clearTimeout(value) {
      assert.equal(value, timer);
      events.push(['clear-watchdog']);
    },
  });
  // The returned promise includes the driver's ORIGINAL outer .catch.
  // VM timeout bounds synchronous evaluation; Python bounds the whole process.
  await vm.runInContext(source, box, {filename: cfg.driver, timeout: 1000});
  events.push(['exit', fakeProcess.exitCode], ['active', active]);
  process.stdout.write(JSON.stringify(events));
})().catch(() => {
  // Never print source, exception objects, env values or fake acceptance data.
  process.stdout.write(JSON.stringify([['harness-error']]));
  process.exitCode = 1;
});
"""


def _trace(driver, scenario, read, fault, end_failure=False, *, native=False):
    node = shutil.which('node')
    assert node is not None, 'Node is required for the real-driver VM contract'
    result = subprocess.run(
        [node, '-e', VM, json.dumps(dict(driver=driver, scenario=scenario,
                                       read=read, fault=fault,
                                       end_failure=end_failure, native=native))],
        cwd=ROOT, env={}, capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stderr == ''
    return json.loads(result.stdout)


def _expected(read, fault, end_failure=False, *, native=False):
    events = [['watchdog', 80000]]
    for boundary in ('initial', 'save', 'explicit', 'reload'):
        if not native:
            events.append(['begin'])
        if boundary == 'save':
            events.append(['arm-save', not native])
        events.append(['action', boundary, not native])
        selected = boundary == read
        if not (selected and fault in ('action', 'status')):
            if boundary == 'save':
                events.append(['finished', not native])
                if not (selected and fault == 'receipt'):
                    events.append(['saved', not native])
            else:
                events.append(['loaded', boundary, not native])
        if selected and fault != 'status':
            events.append(['throw-primary', fault])
        if not native:
            events.append(['end'])
            if selected and end_failure:
                events.append(['end-error'])
        if selected:
            break
        if boundary == 'save':
            events.append(['observe', False])
    return events + [['clear-watchdog'], ['context-close'], ['browser-close'],
                     ['outer-error', True], ['exit', 1], ['active', False]]


CONTROLLED_CASES = [
    pytest.param(driver, scenario, read, fault, end_failure,
                 id=f'{label}-{scenario}-{read}-{fault}-{cleanup}')
    for label, driver, scenarios, reads in (
        ('application', APPLICATION, SCENARIOS, READS),
        ('refusal', REFUSAL, ('initial', 'final', 'final-key'), ('initial',)),
    )
    for scenario in scenarios
    for read in reads
    for fault in ('action', 'loaded')
    for cleanup, end_failure in (('end-ok', False), ('end-error', True))
]


@pytest.mark.parametrize('driver,scenario,read,fault,end_failure', CONTROLLED_CASES)
def test_load_scope_releases_and_preserves_primary(driver, scenario, read, fault, end_failure):
    """Exact trace requires begin/action/Loaded/end, no replay or lost primary."""
    assert _trace(driver, scenario, read, fault, end_failure) == _expected(
        read, fault, end_failure)


@pytest.mark.parametrize('fault', ['action', 'status', 'receipt', 'saved'])
def test_save_waits_for_its_post_before_matching_and_preserves_primary(fault):
    assert _trace(APPLICATION, 'delivery-ko', 'save', fault, True) == _expected('save', fault, True)


@pytest.mark.parametrize('read,fault', [
    pytest.param(read, fault, id=f'{read}-{fault}')
    for read in READS for fault in ('action', 'loaded')
])
def test_native_opt_in_keeps_load_and_save_unarranged(read, fault):
    """VM only: the existing opt-in auth-error control sends no begin/end."""
    assert _trace(APPLICATION, 'auth-error', read, fault, True, native=True) == _expected(
        read, fault, True, native=True)


def test_original_load_oracles_and_acceptance_bounds_are_retained():
    """Structural guard, not a replacement for later real Chromium acceptance."""
    loaded = "await expect(page.locator('#aiSettingsStatus')).toContainText('Loaded');"
    initial = "await page.goto(origin+'/dns_frontend.html#settings-ai');"
    for driver, count in ((APPLICATION, 3), (REFUSAL, 1)):
        source = (ROOT / driver).read_text()
        assert source.count(loaded) == count
        assert source.count(initial) == 1
        assert source.count('setTimeout(()=>void browser.close().catch(remember),80000);') == 1
        assert "await expect(page.locator('#aiApiKey')).toHaveValue('');" in source
    application = (ROOT / APPLICATION).read_text()
    for literal in (
        "await page.locator('#loadAISettings').click();",
        'await page.reload();',
        "await expect(page.locator('#aiSettingsStatus')).toContainText('Saved local settings');",
        'await expect(panel(page)).toHaveCount(0);',
        "await expect(page.locator('#aiKeyConfigured')).toContainText('Key configured');",
        "await expect(page.locator('#aiBaseURL')).toHaveValue(endpoint);",
    ):
        assert application.count(literal) == 1
    refusal = (ROOT / REFUSAL).read_text()
    assert "await expect(page.locator('#aiSettingsStatus')).toContainText('Save outcome unknown');" in refusal
    assert "await expect(page.locator('#aiSettingsStatus')).not.toContainText('Saved local settings');" in refusal

    # Parse only: do not import fixtures, collect cases, or run native controls.
    tree = ast.parse((ROOT / 'tests/test_ai_settings_application_browser.py').read_text())
    functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
    for name, scenarios in (
        ('test_actual_ai_settings_application_browser', SCENARIOS),
        ('test_actual_ai_settings_privacy_refusal_browser', ('initial', 'final', 'final-key')),
    ):
        function = functions[name]
        parameters = [node for node in function.decorator_list
                      if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                      and node.func.attr == 'parametrize']
        assert len(parameters) == 1
        assert ast.literal_eval(parameters[0].args[0]) == 'scenario'
        assert tuple(ast.literal_eval(parameters[0].args[1])) == scenarios
        runs = [node for node in ast.walk(function)
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == 'subprocess' and node.func.attr == 'run']
        assert len(runs) == 1
        assert [ast.literal_eval(keyword.value) for keyword in runs[0].keywords
                if keyword.arg == 'timeout'] == [100]
