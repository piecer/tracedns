const {test, expect} = require('@playwright/test');
const {execFileSync} = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const {withViewServer, loginView} = require('./view-helpers');

for(const raw of ['False', 'True']) test(`producer mixed AAAA and text retain only attributed addresses (raw=${raw})`, async ({page}) => {
  const bodies = JSON.parse(execFileSync(process.env.PYTHON || '.venv/bin/python',
    ['tests/ui_observation_fixture.py', 'mixed'], {encoding: 'utf8'}));
  await withViewServer({delivery: 'disabled'}, async origin => {
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    await loginView(page, origin);
    const shipped = await page.request.get(origin + '/dns_frontend.js');
    expect((await shipped.body()).equals(fs.readFileSync(path.resolve(__dirname, '../../dns_frontend.js')))).toBe(true);
    await page.click('#pauseRefreshBtn');
    let body = bodies.plain[raw];
    await page.route('**/results?**', route => route.fulfill({json: body}));
    const row = page.locator('#resultsTable tbody tr');
    for(const phase of ['plain', 'mixed', 'all']) {
      body = bodies[phase][raw];
      await page.fill('#statusFilter', '');
      await page.evaluate(() => refreshResults());
      await expect(row).toContainText('retained.test');
      await expect(row.locator('.managed-summary')).toContainText('2001:db8::8');
      if(phase !== 'plain') {
        await expect(row.locator('.managed-summary')).toContainText('192.0.2.17');
        await expect(row.locator('.managed-summary')).not.toContainText('2001:db8::bad');
        await expect(row.locator('.managed-summary')).not.toContainText('192.0.2.99');
        await expect(row.locator('.managed-summary')).not.toContainText('2001:db8::9');
      }
      if(phase === 'all') await expect(row.locator('.managed-summary')).toContainText('192.0.2.8');
      await page.fill('#statusFilter', '2001:db8::8');
      await expect(row).toBeVisible();
      for(const text of ['2001:db8::bad', '192.0.2.99']) {
        await page.fill('#statusFilter', text);
        await expect(row).toBeHidden();
      }
    }
    // Older aggregates without attribution and malformed optional fields must
    // not promote raw TXT. Pure address-only mixed records remain supported.
    const safety = await page.evaluate(() => [
      managedIpsForResult({type:'MIXED', record_types:['AAAA','TXT'], values:['2001:db8::bad'], decoded_ips:[]}),
      managedIpsForResult({type:'MIXED', record_types:['AAAA','TXT'], values:['2001:db8::bad'], managed_aaaa_ips:'2001:db8::bad', decoded_ips:[]}),
      managedIpsForResult({type:'MIXED', record_types:['A','AAAA'], values:['192.0.2.8','2001:db8::8'], decoded_ips:[]})
    ]);
    expect(safety).toEqual([[], [], ['192.0.2.8','2001:db8::8']]);
    expect(errors).toEqual([]);
  });
});
