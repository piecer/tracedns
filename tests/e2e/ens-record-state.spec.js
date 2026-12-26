const {test: base, expect} = require('@playwright/test');
const {spawn} = require('node:child_process');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const readline = require('node:readline');

const method = 'ipv6_last4_xor32_le_v1';
const legacy = 'ipv6_last4_xor32';
const target = 'alpha.eth [ENS:description]';
const offered = `option[value="${method}"]:not(:disabled):not([hidden])`;

// Never mutate the shared Playwright server. This worker uses its own config,
// accounts, scheduled monitor, history directory and loopback RPC listener.
const test = base.extend({
  monitor: async ({page}, use) => {
    const root = await fs.mkdtemp(path.join(os.tmpdir(), 'ens-record-'));
    const executable = process.env.PYTHON || '.venv/bin/python';
    const python = executable.includes(path.sep) ? path.resolve(__dirname, '../..', executable) : executable;
    const env = {...process.env, NO_PROXY: '127.0.0.1', no_proxy: '127.0.0.1'};
    delete env.PYTHONPATH;
    const child = spawn(python, [path.resolve(__dirname, '../ens_record_loopback.py'), root],
      {cwd: root, env, stdio: ['ignore', 'pipe', 'pipe']});
    const closed = new Promise(resolve => child.once('close', (code, signal) => resolve({code, signal})));
    let errors = '', port;
    child.on('error', error => { errors += error.message; });
    child.stderr.on('data', chunk => { errors = (errors + chunk).slice(-8000); });
    readline.createInterface({input: child.stdout}).on('line', line => {
      if (line.startsWith('{"port":')) port = JSON.parse(line).port;
    });
    try {
      await expect.poll(async () => {
        if (!port) return 0;
        try { return (await fetch(`http://127.0.0.1:${port}/healthz`)).status; }
        catch { return 0; }
      }, {timeout: 15000}).toBe(200);
      const origin = `http://127.0.0.1:${port}`;
      await page.route('**/*', route => new URL(route.request().url()).origin === origin
        ? route.continue() : route.abort());
      await use({origin, root});
    } finally {
      child.kill('SIGTERM');
      const timer = setTimeout(() => child.kill('SIGKILL'), 10000);
      const outcome = await closed;
      clearTimeout(timer);
      await fs.rm(root, {recursive: true, force: true});
      expect(outcome, errors).toEqual({code: 0, signal: null});
    }
  },
});

async function post(page, pathname, button) {
  const response = page.waitForResponse(r => new URL(r.url()).pathname === pathname && r.request().method() === 'POST');
  await page.click(button);
  const reply = await response;
  expect(reply.status()).toBe(200);
  return {sent: reply.request().postDataJSON(), data: await reply.json()};
}

async function showObservation(page, origin, raw, ips, state) {
  await post(page, '/resolve', '#force');
  await expect(page.locator('#forceResolveStatus')).toContainText('admitted');
  // Admission is not completion. Read the actual authenticated snapshot before
  // switching sections; the status table consumes a separate prepared view.
  await expect.poll(async () => {
    const response = await page.request.get(origin + '/api/v1/results?include_raw=1');
    const payload = await response.json();
    return payload.results_agg?.[target]?.values;
  }, {timeout: 15000}).toEqual([raw]);
  const response = await page.request.get(origin + '/results?include_raw=1');
  const results = await response.json();
  const snapshots = Object.values(results.results[target]);
  expect(snapshots).toHaveLength(1);
  for (const item of [snapshots[0], results.results_agg[target]]) {
    expect(item).toMatchObject({values: [raw], decoded_ips: ips, decoded_endpoints: []});
    if (state) expect(item.record_state).toBe(state);
    else expect(item).not.toHaveProperty('record_state');
  }
  await page.click('#menuStatus');
  const row = page.locator('#resultsTable tbody tr').filter({hasText: target});
  if (state) await expect(row).toContainText(new RegExp(state, 'i'), {timeout: 15000});
  const managed = row.locator('.managed-summary');
  if (ips.length) await expect(managed).toContainText(ips[0], {timeout: 15000});
  else await expect(managed).not.toContainText(/\b(?:\d+\.){3}\d+\b/);
  await row.getByRole('button', {name: 'Details', exact: true}).click();
  await page.click('#targetEvidence > summary');
  await expect(page.locator('#targetEvidence')).toContainText(raw);
  if (state) await expect(page.locator('#targetDetail')).toContainText(new RegExp(state, 'i'));
  await page.getByText('Raw projection and explicit actions', {exact: true}).click();
  await page.getByText('Show complete selected JSON', {exact: true}).click();
  const projection = page.locator('#targetDetail details details pre');
  await expect(projection).toBeVisible();
  const item = JSON.parse(await projection.innerText()).info;
  if (state) expect(item.record_state).toBe(state);
  else expect(item).not.toHaveProperty('record_state');
}

for (const decoder of [legacy, method]) {
  test(`ENS Verify → Settings → monitor → history: ${decoder}`, async ({page, monitor}) => {
    const modern = decoder === method;
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    if (!modern) {
      // Simulate an older catalog only; every observation and write remains real.
      await page.route(monitor.origin + '/decoders', async route => {
        const response = await route.fetch();
        const catalog = await response.json();
        catalog.ens_decoders = catalog.ens_decoders.filter(name => name !== method);
        await route.fulfill({response, json: catalog});
      });
    }
    await page.goto(monitor.origin + '/login.html');
    await page.fill('#username', 'admin');
    await page.fill('#password', 'test-admin-password');
    await page.click('#login-submit');
    await expect(page).not.toHaveURL(/login\.html/);
    await page.waitForLoadState('load');
    await expect(page.locator('#domainSettingsStatus')).toContainText('Loaded saved configuration');
    await page.click('#menuDomainVerify');
    await page.selectOption('#verifyDomainType', 'SNS');
    await expect(page.locator(`#verifySnsDecode ${offered}`)).toHaveCount(0);
    await page.selectOption('#verifyDomainType', 'ENS');
    await expect(page.locator('#verifyEnsDecode option[value="ipv4_literals"]')).toHaveCount(1);
    await expect(page.locator(`#verifyEnsDecode ${offered}`)).toHaveCount(modern ? 1 : 0);
    await page.selectOption('#verifyEnsDecode', decoder);
    await page.fill('#verifyDomainName', 'alpha.eth');
    await page.fill('#verifyEnsTextKey', 'description');
    await page.click('#verifyAdvanced > summary');
    await page.fill('#verifyEnsOptions', '{"key_u32":0}');
    if (await page.isEnabled('#verifyIncludeVt')) await page.uncheck('#verifyIncludeVt');
    const domain = {name: 'alpha.eth', type: 'ENS', ens_text_key: 'description',
      ens_decode: decoder, ens_options: {key_u32: 0}};
    const verify = await post(page, '/domain-precheck', '#runDomainVerifyBtn');
    expect(verify.sent).toMatchObject({domain: domain.name, type: 'ENS', ens_text_key: domain.ens_text_key,
      ens_decode: decoder, ens_options: domain.ens_options, vt_mode: 'prepare'});
    expect(verify.sent).not.toHaveProperty('ens_rpc_url');
    const firstIps = modern ? [] : ['1.0.0.127'];
    expect(verify.data).toMatchObject({can_add: true, managed_ips: firstIps, decoded_endpoints: []});
    if (modern) {
      expect(verify.data.record_state).toBe('parked');
      expect(verify.data.by_server[0]).toMatchObject({record_state: 'parked', status: 'ok'});
      await expect(page.locator('#domainVerifySummary')).toContainText(/parked/i);
    } else expect(verify.data).not.toHaveProperty('record_state');
    const added = await post(page, '/config', '#addVerifiedDomainBtn');
    expect(added.data.config.domains).toEqual([domain]);
    await expect(page.locator('#domainVerifyStatus')).toContainText('Added domain');

    await page.reload();
    await page.click('#menuSettings');
    const editor = page.locator('#domainTable tbody tr').filter({hasText: domain.name});
    await editor.locator('summary').click();
    await expect(editor.locator('.ens-text-key')).toHaveValue(domain.ens_text_key);
    await expect(editor.locator('.ens-decode')).toHaveValue(decoder);
    expect(JSON.parse(await editor.locator('.ens-options').inputValue())).toEqual(domain.ens_options);
    await editor.locator('.domain-type').selectOption('SNS');
    await expect(editor.locator(`.ens-decode ${offered}`)).toHaveCount(0);
    await editor.locator('.domain-type').selectOption('ENS');
    await expect(editor.locator(`.ens-decode ${offered}`)).toHaveCount(modern ? 1 : 0);
    await editor.locator('.ens-decode').selectOption(decoder);
    await editor.locator('.ens-options').fill('{"key_u32": 0}');
    const saved = await post(page, '/config', '#save');
    expect(saved.data.config.domains).toEqual([domain]);
    await expect(page.locator('#domainSettingsStatus')).toContainText('Settings saved');
    await showObservation(page, monitor.origin, '::100:7f', firstIps, modern ? 'parked' : null);
    await fs.mkdir(path.join(monitor.root, 'candidate'));
    await page.click('#menuSettings');
    await showObservation(page, monitor.origin, '::808:808', ['8.8.8.8'], modern ? 'candidate' : null);

    const history = page.waitForResponse(r => new URL(r.url()).pathname === '/history');
    await page.click('#targetHistory');
    const events = (await (await history).json()).history.events;
    expect(events).toHaveLength(1);
    const event = page.locator('#historyBox .history-event');
    await event.locator('summary').click();
    await expect(event.locator('pre')).toContainText('::100:7f');
    await expect(event.locator('pre')).toContainText('::808:808');
    if (modern) {
      expect(events[0].old.record_state).toBe('parked');
      expect(events[0].new.record_state).toBe('candidate');
      await expect(event.locator('pre')).toContainText(/parked[\s\S]*candidate/i);
    } else {
      expect(events[0].old).not.toHaveProperty('record_state');
      expect(events[0].new).not.toHaveProperty('record_state');
    }
    // A saved, retired ID can be injected for round-trip editing. Only a
    // blank Settings row proves whether the catalog actually offers the ID.
    await page.click('#menuSettings');
    await page.click('#addDomain');
    const blank = page.locator('#domainTable tbody tr').last();
    await blank.locator('.domain-type').selectOption('ENS');
    await expect(blank.locator(`.ens-decode ${offered}`)).toHaveCount(modern ? 1 : 0);
    expect(errors).toEqual([]);
  });
}
