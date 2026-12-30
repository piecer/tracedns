const {test, expect} = require('@playwright/test');
const {withViewServer, loginView} = require('./view-helpers');

test('Settings applies one filter and overview update per batch, including empty replacement', async ({page}) => {
  await withViewServer({documentation:true}, async origin => {
    await loginView(page, origin);
    await page.click('#menuSettings');
    await expect(page.locator('#domainSettingsStatus')).toHaveText('Loaded saved configuration');
    const batches = await page.evaluate(() => {
      const filter = window.filterDomainSettings, overview = window.updateOverviewPanel;
      let filters, updates;
      window.filterDomainSettings = () => { filters++; return filter(); };
      window.updateOverviewPanel = () => { updates++; return overview(); };
      try {
        return [0, 32, 64].map(n => {
          filters = updates = 0;
          document.getElementById('domainSettingsSearch').value = 'TXT';
          const domains = Array.from({length:n}, (_, i) => ({name:`d${i}.test`, type:i % 2 ? 'TXT' : 'A'}));
          window.applyDomainConfig({revision:1, domains});
          const rows = [...document.querySelectorAll('#domainTable tbody tr')];
          return {filters, updates, summary:document.getElementById('domainSettingsSummary').textContent,
            matched:rows.length === n && rows.every((row, i) => row.hidden === !(i % 2) &&
              row.querySelector('.domain-full-name').textContent === domains[i].name)};
        });
      } finally {
        window.filterDomainSettings = filter;
        window.updateOverviewPanel = overview;
      }
    });
    await page.click('#addDomain');
    await expect(page.locator('#domainSettingsSearch')).toHaveValue('');
    await expect(page.locator('#domainSettingsSummary')).toHaveText('65 of 65 targets shown');
    await expect(page.locator('#metricConfigured')).toHaveText('65');
    await expect(page.locator('#domainTable tbody tr:last-child .domain-name')).toBeFocused();
    expect(batches).toEqual([0, 32, 64].map(n => ({filters:1, updates:1, matched:true,
      summary:`${n / 2} of ${n} targets shown`})));
  });
});
