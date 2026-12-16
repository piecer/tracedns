const {test, expect} = require('@playwright/test');
const {withViewServer, loginView} = require('./view-helpers');

const rows = '#resultsTable tbody tr';

test('workspace switcher uses the available navigation, restores focus and does not run an action', async ({page}) => {
  await withViewServer({}, async origin => {
    await loginView(page, origin);
    const posts = [];
    page.on('request', r => { if (r.method() === 'POST') posts.push(new URL(r.url()).pathname); });
    const trigger = page.getByRole('button', {name:'Switch workspace'});
    const dialog = page.getByRole('dialog', {name:'Switch workspace'});
    await trigger.click();
    const search = dialog.getByRole('combobox', {name:'Find a workspace'});
    await expect(search).toBeFocused();
    await search.fill('missing');
    await expect(dialog).toContainText('No matching workspaces');
    await search.press('Escape');
    await expect(dialog).toBeHidden();
    await expect(trigger).toBeFocused();
    await page.keyboard.press('Control+k');
    await search.fill('domain');
    await search.press('ArrowDown');
    await page.keyboard.press('Enter');
    await expect(page.locator('#menuDomainAnalysis')).toHaveAttribute('aria-current','page');
    await expect(page.locator('#domainAnalysisHeading')).toBeFocused();
    await expect(dialog).toBeHidden();
    await page.locator('#menuStatus').click();
    await page.locator('#statusOpenVerify').click();
    await expect(page.locator('#verifyDomainName')).toBeFocused();
    await page.setViewportSize({width:320,height:800});
    await page.locator('#switchWorkspace').click();
    await dialog.getByRole('option', {name:/Settings/}).click();
    await page.locator('#settingsTabCustom').click();
    await expect(page.locator('#reloadCustom')).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    expect(posts).toEqual([]);
  });
});

test('Status filtering is scoped to this page and keeps counts, evidence and refresh ownership intact', async ({page}) => {
  await withViewServer({rows:105, documentation:true}, async origin => {
    await loginView(page, origin);
    await page.locator('#pauseRefreshBtn').click();
    const filter = page.getByRole('searchbox', {name:'Filter targets on this page'});
    const requests = [];
    page.on('request', r => { if (new URL(r.url()).pathname === '/results') requests.push(r.url()); });
    await expect(page.locator('#metricStatusRows')).toHaveText('105');
    await expect(page.locator('#metricWithIps')).toHaveText('100 / 100');
    await filter.fill('TARGET-099');
    await expect(page.locator(rows + ':visible')).toHaveCount(1);
    const details = page.locator(rows + ':visible button');
    await details.click();
    await expect(details).toHaveAttribute('aria-expanded','true');
    await expect(page.locator('#targetDetailHeading')).toHaveText('target-099.test');
    await filter.fill('192.0.2.99');
    await expect(page.locator('#targetDetail')).toBeHidden();
    await expect(page.locator(rows + ':visible')).toHaveText(/target-098/);
    await filter.fill('not-on-this-page');
    await expect(page.locator('#statusEmpty')).toContainText('No matching targets');
    await expect(page.locator('#metricDecoded')).toHaveText('100');
    expect(requests).toEqual([]);
    await page.locator('#status_next_btn').click();
    await expect(page.locator('#metricWithIps')).toHaveText('5 / 5');
    await expect(filter).toHaveValue('');
    await expect(page.locator(rows + ':visible')).toHaveCount(5);
    await expect(page.locator('#metricStatusRows')).toHaveText('105');
    await filter.fill('target-104');
    await page.evaluate(() => refreshResults());
    await expect(page.locator(rows + ':visible')).toHaveCount(1);
    await filter.press('Escape');
    await expect(page.locator(rows + ':visible')).toHaveCount(5);
  });
});

test('a filter entered before the first snapshot waits for data and survives its arrival', async ({page}) => {
  await withViewServer({documentation:true}, async origin => {
    await page.route('**/results?**', route => route.fulfill({status:202,json:{snapshot:{ready:false}}}));
    await loginView(page, origin, undefined, undefined, false);
    await expect(page.locator('#status-refresh-status')).toContainText('Preparing snapshot');
    const filter = page.locator('#statusFilter');
    await filter.fill('target-005');
    await expect(page.locator('#statusEmpty')).toBeHidden();
    await page.unroute('**/results?**');
    await expect.poll(async () => {
      await page.evaluate(() => refreshResults());
      return page.locator(rows).count();
    }).toBe(12);
    await expect(filter).toHaveValue('target-005');
    await expect(page.locator(rows + ':visible')).toHaveText(/target-005/);
  });
});

test('a refreshed row owns the details button when its IP falls out of the filter', async ({page}) => {
  await withViewServer({documentation:true,rows:1}, async origin => {
    await loginView(page, origin);
    await page.locator('#pauseRefreshBtn').click();
    const filter = page.locator('#statusFilter');
    const opener = page.locator(rows + ' button');
    await filter.fill('192.0.2.1');
    await opener.click();
    let ip = '192.0.2.70';
    await page.route('**/results?**', route => route.fulfill({json:{
      snapshot:{ready:true},page:{offset:0,displayed:1,total:1,unit:'domains'},
      results_agg:{'target-000.test':{type:'A',values:[ip],ts:99}}
    }}));
    await page.evaluate(() => refreshResults());
    await expect(page.locator('#targetDetail')).toBeHidden();
    await filter.clear();
    await expect(opener).toHaveAttribute('aria-expanded','false');
    await opener.click();
    ip = '192.0.2.71';
    await page.evaluate(() => refreshResults());
    await page.locator('#targetDetailUpdate').click();
    await expect(opener).toHaveAttribute('aria-expanded','true');
    await page.locator('#closeTargetDetail').click();
    await expect(opener).toBeFocused();
    await expect(opener).toHaveAttribute('aria-expanded','false');
  });
});

test('coverage counts address-bearing targets, not raw text, and retires with the session', async ({page}) => {
  await withViewServer({rows:4}, async origin => {
    await loginView(page, origin);
    await page.locator('#pauseRefreshBtn').click();
    await page.route('**/results?**', route => route.fulfill({json:{
      snapshot:{ready:true,stale:true,generated_at:100}, page:{offset:0,displayed:4,total:4,unit:'domains'},
      results_agg:{
        'ipv6.test':{type:'AAAA',values:['2001:db8::1'],ts:99},
        'alias.test':{type:'CNAME',values:['example.test'],ts:99},
        'text.test':{type:'TXT',values:['private text'],decoded_ips:['192.0.2.4'],ts:99},
        'other.test':{type:'A',values:['192.0.2.4'],ts:99}
      }, domain_meta:{'other.test':{dns_error_only_active:true}}
    }}));
    await page.evaluate(() => refreshResults());
    await expect(page.locator('#metricWithIps')).toHaveText('3 / 4');
    await expect(page.locator('#coverageArc')).toHaveAttribute('stroke-dasharray','75 100');
    await expect(page.locator('#metricDecoded')).toHaveText('2');
    await expect(page.locator('#status-refresh-status')).toContainText('stale');
    await expect(page.locator('#status-refresh-status')).toHaveClass(/is-stale/);
    await expect(page.locator('.observation-warning')).toContainText('Latest attempts failed');
    await page.locator('#statusFilter').fill('192.0.2.4');
    await expect(page.locator(rows + ':visible')).toHaveCount(2);
    await page.locator('#switchWorkspace').click();
    await page.route('**/retirement-denied',route => route.fulfill({status:403,json:{error:'forbidden'}}));
    await page.evaluate(() => fetch('/retirement-denied').catch(() => {}));
    await expect(page.locator('#workspacePicker')).toBeHidden();
    await expect(page.locator('#switchWorkspace')).toBeDisabled();
    await expect(page.locator('#statusFilter')).toHaveValue('');
    await expect(page.locator('#statusMatches')).toBeEmpty();
    await expect(page.locator('#metricWithIps')).toHaveText('—');
    await expect(page.locator('#metricDecoded')).toHaveText('—');
    await expect(page.locator(rows)).toHaveCount(0);
  });
});

test('narrow monitoring rows expose every fact and action without dragging the page sideways', async ({page}) => {
  await withViewServer({documentation:true}, async origin => {
    await page.setViewportSize({width:390, height:844});
    await loginView(page, origin);
    for (const [menu, table] of [['Status','resultsTable'],['IPs','ipsTable'],['ValidIPs','validIpsTable']]) {
      await page.locator('#menu'+menu).click();
      const first = page.locator('#'+table+' tbody tr').first();
      await expect(first).toContainText('192.0.2.');
      for (const width of [390, 320, 683, 1280]) {
        await page.setViewportSize({width,height:844});
        expect(await first.evaluate(tr => [...tr.cells].every(td => {
          const rect = td.getBoundingClientRect();
          return rect.width > 0 && rect.left >= 0 && rect.right <= innerWidth + 1 && td.scrollWidth <= td.clientWidth + 1;
        })), `${menu} at ${width}`).toBe(true);
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
        if (width === 390) {
          await expect(first.getByRole('button', {name:'Details'})).toBeInViewport({ratio:1});
        }
      }
      await page.setViewportSize({width:390,height:844});
    }
  });
});
