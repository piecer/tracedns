const {test, expect} = require('@playwright/test');
const fs = require('node:fs');
const path = require('node:path');
const {withViewServer, loginView} = require('./view-helpers');

for(const [section, menu, table, refresh] of [
  ['ips', 'menuIPs', 'ipsTable', 'refreshIPs'],
  ['validips', 'menuValidIPs', 'validIpsTable', 'refreshValidIPs']
]) {
  async function select(page, origin) {
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    await loginView(page, origin);
    const shipped = await page.request.get(origin + '/dns_frontend.js');
    expect((await shipped.body()).equals(fs.readFileSync(path.resolve(__dirname, '../../dns_frontend.js')))).toBe(true);
    await page.click('#pauseRefreshBtn');
    await page.click('#' + menu);
    const button = page.locator(`#${table} tbody tr`).first().getByRole('button', {name: 'Details', exact: true});
    await expect(button).toBeVisible();
    await button.click();
    await expect(page.locator('#ipDetail h4')).toBeFocused();
    const initial = await page.evaluate(section => TraceAuth.readJSON(preparedQuery(section)), section);
    await page.evaluate(() => {
      window.priorIpRaw = document.querySelector('#ipDetail details');
      window.priorIpQuery = document.querySelector('#ipDetail button[data-access]').onclick;
    });
    return {initial, errors, button};
  }

  for(const change of ['content', 'timestamp', 'removed', 'pagination']) {
    test(`${section} retires already-open detail on accepted ${change} page`, async ({page}) => {
      await withViewServer({delivery: 'disabled', rows: 102}, async origin => {
        const {initial, errors, button} = await select(page, origin);
        if(change === 'pagination') {
          // Keep keyboard focus in the panel while a next-page read is accepted.
          await page.evaluate(section => navigatePreparedPage(section, 'next'), section);
          await expect(page.locator(`#${section}_page_meta`)).toContainText('101-102');
        } else {
          const payload = structuredClone(initial);
          delete payload.unchanged;
          payload.view_version += '-' + change;
          if(change === 'timestamp') payload.ips[0].last_ts += 3600;
          if(change === 'content') { payload.ips[0].count += 1; payload.ips[0].domains = ['replacement.test']; }
          if(change === 'removed') {
            payload.ips.shift();
            payload.page.displayed -= 1;
          }
          await page.route('**/ips?**', route => route.fulfill({json: payload}));
          await page.evaluate(refresh => window[refresh](), refresh);
        }
        await expect(page.locator('#ipDetail')).toHaveCount(0);
        await expect(page.locator(`#${section}-refresh-status`)).toContainText('IP details closed after page update');
        if(['content', 'timestamp'].includes(change)) await expect(button).toBeFocused();
        else await expect(page.locator(`#${section} h3`).first()).toBeFocused();
        // Detached raw/query callbacks cannot publish or navigate after retirement.
        await page.evaluate(() => {
          window.priorIpRaw.open = true;
          window.priorIpRaw.dispatchEvent(new Event('toggle'));
          window.priorIpQuery();
        });
        expect(await page.evaluate(() => window.priorIpRaw.querySelectorAll('pre').length)).toBe(0);
        expect(await page.evaluate(() => getActiveSectionId())).toBe(section);
        await expect(page.locator('#ipDetail')).toHaveCount(0);
        // Explicit re-selection binds disclosure data to the new accepted row.
        await button.click();
        await page.locator('#ipDetail summary').click();
        const raw = JSON.parse(await page.locator('#ipDetail details pre').textContent());
        const timestamp = await page.locator(`#${table} tbody tr`).first().locator('td').nth(2).textContent();
        await expect(page.locator('#ipDetail')).toContainText('Last observed: ' + timestamp);
        if(change === 'content') expect(raw.domains).toEqual(['replacement.test']);
        if(change === 'timestamp') expect(raw.last_ts).toBe(initial.ips[0].last_ts + 3600);
        if(['removed', 'pagination'].includes(change)) expect(raw.ip).not.toBe(initial.ips[0].ip);
        expect(errors).toEqual([]);
      });
    });
  }

  test(`${section} unchanged read preserves live detail; rejected reads do not retire it`, async ({page}) => {
    await withViewServer({delivery: 'disabled'}, async origin => {
      const {initial, errors} = await select(page, origin);
      const panel = await page.locator('#ipDetail').elementHandle();
      // Freeze the transport: All-IP enrichment can legitimately change the
      // real server's next version even when the underlying addresses do not.
      const unchanged = {...initial, unchanged: true}; delete unchanged.ips;
      let status = 200;
      await page.route('**/ips?**', route => route.fulfill({status,
        json: status === 200 ? unchanged : {snapshot: {ready: false}}}));
      await page.evaluate(refresh => window[refresh](), refresh);
      expect(await panel.evaluate(el => el.isConnected)).toBe(true);
      await expect(page.locator('#ipDetail h4')).toBeFocused();
      await page.locator('#ipDetail summary').click();
      expect(JSON.parse(await page.locator('#ipDetail details pre').textContent())).toEqual(initial.ips[0]);
      for(status of [503, 202]) {
        await page.evaluate(refresh => window[refresh](), refresh);
        expect(await panel.evaluate(el => el.isConnected)).toBe(true);
      }
      expect(errors).toEqual([]);
    });
  });

  test(`${section} detail retirement does not steal focus outside the panel`, async ({page}) => {
    await withViewServer({delivery: 'disabled'}, async origin => {
      const {initial, errors} = await select(page, origin);
      initial.ips[0].last_ts += 3600;
      initial.view_version += '-timestamp';
      await page.route('**/ips?**', route => route.fulfill({json: initial}));
      await page.locator('#' + menu).focus();
      await page.evaluate(refresh => window[refresh](), refresh);
      await expect(page.locator('#ipDetail')).toHaveCount(0);
      await expect(page.locator('#' + menu)).toBeFocused();
      expect(errors).toEqual([]);
    });
  });
}
