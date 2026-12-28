const {test, expect} = require('@playwright/test');

async function config(page, data) {
  return page.evaluate(async data => {
    const response = await fetch('/config', data ? {
      method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(data)
    } : {});
    return response.json();
  }, data);
}

const longName = `${'long-domain-'.repeat(5)}.${'another-label-'.repeat(4)}.example.test`;

const view = {name:'app.example', type:'TXT', resolver_group_id:'west', resolver_servers:['192.0.2.1']};
const underscore = {...view, name:'_Dmarc.Example.'};
const plain = {name:'app.example', type:'A'};
const other = {name:'other.example', type:'A'};
for (const [shape, raw, expected] of [
  ['mixed CSV and view', ['app.example,other.example', view], [plain, other, view]],
  // Each new spelling needs a separate identity: the shared server retains the first registration.
  ['multiline string', ' Multi.Example. , \r\nother.example\nMULTI.EXAMPLE ', [{...plain, name:'Multi.Example.'}, other]],
  ['single view', underscore, [underscore]],
]) {
  test(`Settings and Verify preserve startup targets: ${shape}`, async ({page}) => {
    await page.goto('/login.html');
    await expect(page.locator('#login-submit')).toBeEnabled();
    await page.fill('#username', 'admin');
    await page.fill('#password', 'test-admin-password');
    await page.click('#login-submit');
    await expect(page).not.toHaveURL(/login\.html/);
    await page.waitForLoadState('load');
    await expect(page.locator('#domainSettingsStatus')).toHaveText('Loaded saved configuration');
    const seed = await config(page, {revision:(await config(page)).revision, servers:view.resolver_servers, domains:expected});
    expect(seed.status).toBe('ok');
    expect(seed.config.domains).toEqual(expected);
    // A normal POST canonicalizes domains. Reproduce the legacy startup shape
    // only on reads; exercise real Force admission, saves and readback.
    const legacyRead = async route => {
      if (route.request().method() !== 'GET') return route.continue();
      const response = await route.fetch();
      await route.fulfill({response, json:{...await response.json(), domains:raw}});
    };
    await page.route('**/config', legacyRead);
    await page.click('#menuSettings');
    await page.click('#load');
    await expect.poll(() => page.evaluate(() => configRevision)).toBe(seed.revision);
    await expect(page.locator('#domainSettingsStatus')).toHaveText('Loaded saved configuration');
    await page.unroute('**/config', legacyRead);
    const cards = page.locator('#domainTable tbody tr');
    expect.soft(await cards.locator('.domain-name').evaluateAll(inputs => inputs.map(el => el.value)))
      .toEqual(expected.map(d => d.name));
    await expect(cards.locator('.domain-created time')).toHaveCount(expected.length);
    const force = page.waitForResponse(r => r.url().endsWith('/resolve'));
    await page.click('#force');
    const admission = await force;
    expect.soft(admission.status()).toBe(200);
    expect.soft(admission.request().postDataJSON()).toEqual({domains:expected});
    await page.click('#save');
    await expect(page.locator('#domainSettingsStatus')).toHaveText('Settings saved');
    const saved = await config(page);
    expect.soft(saved.domains).toEqual(expected);
    expect.soft(saved.domain_metadata).toEqual(seed.config.domain_metadata);

    const added = {name:'verified.example', type:'A'};
    await page.route('**/config', legacyRead);
    await page.route('**/domain-precheck', route => route.fulfill({json:{
      domain:added.name, selected_type:added.type, domain_object:added, can_add:true,
      by_server:[], decoder_candidates:[], ip_rows:[], notes:[]
    }}));
    await page.click('#menuDomainVerify');
    await page.fill('#verifyDomainName', added.name);
    await page.click('#runDomainVerifyBtn');
    await expect(page.locator('#domainVerifyStatus')).toContainText('Validation complete');
    await page.click('#addVerifiedDomainBtn');
    await expect(page.locator('#domainVerifyStatus')).toContainText('Added domain');
    await page.unroute('**/config', legacyRead);
    const verified = await config(page);
    expect(verified.domains).toEqual([...expected, added]);
    expect(verified.domain_metadata).toMatchObject(seed.config.domain_metadata);
  });
}

test('settings shows full names, dates, safe editing and narrow reflow', async ({page}) => {
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  await page.goto('/login.html');
  await page.fill('#username', 'admin');
  await page.fill('#password', 'test-admin-password');
  await page.click('#login-submit');
  await expect(page).not.toHaveURL(/login\.html/);
  await page.waitForLoadState('load');
  const initial = await config(page);
  await config(page, {revision: initial.revision, domains: [
    {name: longName, type: 'A'},
    {name: 'node.eth', type: 'ENS', ens_text_key: 'WoAh', ens_decode: 'none',
      ens_node: '0x' + 'a'.repeat(64), ens_resolver: '0x' + 'b'.repeat(40)}
  ]});
  await page.reload();
  await page.click('#menuSettings');
  await expect(page.locator('.domain-full-name').first()).toHaveText(longName);
  await expect(page.locator('#domainSettingsSummary')).toContainText('2');
  const card = page.locator('#domainTable tbody tr').first();
  await expect(card.locator('.domain-created time')).toHaveAttribute('datetime', /\+00:00$/);
  await expect(card.locator('.domain-updated time')).toHaveAttribute('datetime', /\+00:00$/);
  await expect(page.locator('#domainTable tbody tr').nth(1).locator('.domain-created time')).toHaveAttribute('datetime', /\+00:00$/);
  const before = await config(page);
  await page.fill('#domainSettingsSearch', 'node.eth');
  await expect(page.locator('#domainSettingsSummary')).toHaveText('1 of 2 targets shown');
  await page.click('#save');
  await expect(page.locator('#domainSettingsStatus')).toHaveText('Settings saved');
  const after = await config(page);
  expect(after.domain_metadata).toEqual(before.domain_metadata);
  expect(after.domains).toEqual(before.domains);
  await page.fill('#domainSettingsSearch', '');
  await card.locator('summary').click();
  await card.locator('.domain-type').selectOption('AAAA');
  await page.click('#save');
  await expect(page.locator('#domainSettingsStatus')).toHaveText('Settings saved');
  const changed = await config(page);
  expect(changed.domain_metadata[longName].created_at).toBe(before.domain_metadata[longName].created_at);
  expect(changed.domain_metadata[longName].updated_at).not.toBe(before.domain_metadata[longName].updated_at);
  for (const width of [1280, 390]) {
    await page.setViewportSize({width, height: 900});
    const geometry = await page.locator('.domain-full-name').first().evaluate(el => {
      const box = el.getBoundingClientRect();
      return {scroll: el.scrollWidth, client: el.clientWidth, left: box.left, right: box.right, viewport: innerWidth};
    });
    expect(geometry.scroll <= geometry.client + 1 && geometry.left >= 0 && geometry.right <= geometry.viewport, JSON.stringify(geometry)).toBe(true);
    expect(await page.locator('#domainSettingsSection').evaluate(el => el.scrollWidth <= el.clientWidth + 1)).toBe(true);
  }
  // A stale write must keep the draft and the displayed server-owned dates.
  await card.locator('summary').click();
  await card.locator('.domain-name').fill('draft.example.test');
  await config(page, {revision: changed.revision, interval: 61});
  await page.click('#save');
  await expect(page.locator('#domainSettingsStatus')).toContainText('Save failed');
  await expect(card.locator('.domain-name')).toHaveValue('draft.example.test');
  expect((await config(page)).domains).toEqual(changed.domains);
  page.on('dialog', d => d.accept());
  await card.getByRole('button', {name: 'Remove'}).click();
  await expect(page.locator('#domainSettingsStatus')).toContainText('Remove failed');
  await expect(page.locator('#domainTable tbody tr')).toHaveCount(2);
  await expect(card.locator('.domain-name')).toHaveValue('draft.example.test');
  await page.click('#load');
  await expect(card.locator('.domain-full-name')).toHaveText(longName);
  // Successful deletion must not depend on a subsequent GET succeeding.
  await page.route('**/config', route => route.request().method() === 'GET'
    ? route.fulfill({status: 503, contentType: 'application/json', body: '{"error":"unavailable"}'})
    : route.continue());
  await card.getByRole('button', {name: 'Remove'}).click();
  await expect(page.locator('#domainSettingsStatus')).toHaveText('Removed domain and saved');
  await expect(page.locator('#domainTable tbody tr')).toHaveCount(1);
  await page.unroute('**/config');
  const removed = await config(page);
  expect(removed.domains).toEqual([changed.domains[1]]);
  expect(removed.domain_metadata[longName]).toBeUndefined();
  expect(errors).toEqual([]);
});

test('settings keeps same-name DNS views separate through edits, force and removal', async ({page}) => {
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.goto('/login.html');
  await page.fill('#username', 'admin');
  await page.fill('#password', 'test-admin-password');
  await page.click('#login-submit');
  await expect(page).not.toHaveURL(/login\.html/);
  await page.waitForLoadState('load');
  const name = 'App.Example.';
  const servers = ['192.0.2.1', '192.0.2.2'];
  const plain = {name, type:'A'};
  const txt = {name, type:'TXT', resolver_group_id:'west', resolver_servers:[servers[0]]};
  const initial = await config(page, {revision:(await config(page)).revision, servers, domains:[plain, txt]});
  expect(initial.status).toBe('ok');
  await page.reload();
  await page.click('#menuSettings');
  const cards = page.locator('#domainTable tbody tr');
  const status = page.locator('#domainSettingsStatus');
  await expect(cards).toHaveCount(2);
  await expect(cards.nth(1).locator('.domain-full-name')).toHaveText('app.example [DNS:TXT:west]');
  await expect(cards.nth(1).locator('.domain-created time')).toHaveAttribute('datetime',
    initial.config.domain_metadata['app.example|DNS|TXT|west'].created_at);
  const save = async (editedServers = false) => {
    const response = page.waitForResponse(r => r.url().endsWith('/config') && r.request().method() === 'POST');
    await page.click('#save');
    const saved = await response;
    expect(saved.ok()).toBeTruthy();
    const body = saved.request().postDataJSON();
    if(editedServers) expect(body.servers).toEqual(servers);
    else expect(body).not.toHaveProperty('servers');
    await expect(status).toHaveText('Settings saved');
    return config(page);
  };
  await save();  // Saving targets must not grant unedited fallback resolvers.
  await page.click('#serverSettingsAdvanced > summary');
  await page.fill('#servers', servers.join(', '));
  await save(true);
  await page.click('#serverSettingsAdvanced > summary');
  const beforeInvalid = await config(page);
  await page.click('#addDomain');
  const added = cards.nth(2);
  await added.locator('.domain-name').fill(name);
  await added.locator('.domain-type').selectOption('MX');
  await expect(added.getByLabel(/Resolver group ID/)).toBeHidden();
  await added.locator('.domain-type').selectOption('A');
  await added.getByLabel(/Resolver group ID/).fill('west');
  await page.click('#save');
  await expect(status).toContainText('Save failed');
  expect((await config(page)).revision).toBe(beforeInvalid.revision);
  await added.getByLabel(/Group servers/).fill(servers[0]);
  const first = await save();
  const scoped = {...txt, type:'A'};
  expect(first.domains).toEqual([plain, txt, scoped]);
  const unchanged = await save();
  expect(unchanged.domains).toEqual(first.domains);
  expect(unchanged.domain_metadata).toEqual(first.domain_metadata);
  await cards.nth(1).locator('summary').click();
  await cards.nth(1).getByLabel(/Resolver group ID/).fill('east');
  await cards.nth(1).getByLabel(/Group servers/).fill(servers[1]);
  const east = {...txt, resolver_group_id:'east', resolver_servers:[servers[1]]};
  const changed = await save();
  expect(changed.domains).toEqual([plain, east, scoped]);
  await page.click('#force');
  await expect(page.locator('#forceResolveStatus')).toContainText('admitted');
  await page.setViewportSize({width:390, height:900});
  await added.locator('summary').click();
  await expect(added.getByLabel(/Group servers/)).toHaveValue(servers[0]);
  expect(await page.locator('#domainSettingsSection').evaluate(el => el.scrollWidth <= el.clientWidth + 1)).toBe(true);
  let confirmation;
  page.once('dialog', d => { confirmation = d.message(); return d.accept(); });
  await added.locator('.remove-target').click();
  await expect(status).toHaveText('Removed domain and saved');
  expect(confirmation).toContain('app.example [DNS:A:west]');
  const removed = await config(page);
  expect(removed.domains).toEqual([plain, east]);
  expect(removed.domain_metadata['app.example|DNS|A|west']).toBeUndefined();
  expect(removed.domain_metadata['app.example|DNS|TXT|east']).toEqual(changed.domain_metadata['app.example|DNS|TXT|east']);
  expect(errors).toEqual([]);
});
