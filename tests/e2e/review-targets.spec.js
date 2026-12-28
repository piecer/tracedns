const {test, expect} = require('@playwright/test');
const {withViewServer, loginView} = require('./view-helpers');

async function replaceTarget(page, type) {
  return page.evaluate(async type => {
    const cfg = await TraceAuth.json('/config');
    const others = cfg.domains.filter(d => (d.name || d) !== 'pending.test');
    const result = await TraceAuth.json('/config', {
      revision: cfg.revision, domains: [...others, {name:'pending.test', type}],
    });
    return result.revision;
  }, type);
}

function configWrites(page) {
  const writes = [];
  page.on('request', r => {
    if (new URL(r.url()).pathname === '/config' && r.method() === 'POST') writes.push(r.method());
  });
  return writes;
}

for (const action of ['bulk', 'single']) test(`removal keeps a replacement target: ${action}`, async ({page}) => {
  await withViewServer({rows:2, documentation:true}, async origin => {
    await loginView(page, origin);
    await page.click('#pauseRefreshBtn');
    await replaceTarget(page, 'A');
    await page.click('#menuDomainAnalysis');
    const row = page.locator('tr[data-domain="pending.test"]');
    await expect(row).toContainText('No-data');
    await page.click('#domainAnalysisManageBtn');
    await row.getByRole('checkbox').check();
    const revision = await replaceTarget(page, 'TXT');
    const writes = configWrites(page);
    page.once('dialog', dialog => dialog.accept());
    if (action === 'bulk') await page.click('#removeSelectedDomainsBtn');
    else await row.getByRole('button', {name:'Remove', exact:true}).click();
    await expect(page.locator('#domainRemoveStatus')).toHaveText(/changed|Removed|failed/i);
    expect(writes).toEqual([]);
    await expect(page.locator('#domainRemoveStatus')).toContainText(/changed/i);
    const saved = await page.evaluate(() => TraceAuth.json('/config'));
    expect(saved.revision).toBe(revision);
    expect(saved.domains).toContainEqual({name:'pending.test',type:'TXT'});
    await page.evaluate(() => refreshDomainAnalysis());
    await expect(row).toContainText('TXT');
    await expect(row.getByRole('checkbox')).not.toBeChecked();
  });
});

for (const action of ['save', 'remove other']) test(`a blank saved name cannot silently delete a target: ${action}`, async ({page}) => {
  await withViewServer({rows:2, documentation:true}, async origin => {
    await loginView(page, origin);
    await page.click('#menuSettings');
    await page.evaluate(() => loadCfg());
    const before = await page.evaluate(() => TraceAuth.json('/config'));
    const rows = page.locator('#domainTable tbody tr');
    await rows.first().locator('summary').click();
    const input = rows.first().locator('.domain-name');
    await input.fill('   ');
    const writes = configWrites(page);
    if (action === 'save') await page.click('#save');
    else {
      await rows.nth(1).locator('summary').click();
      page.once('dialog', d => d.accept());
      await rows.nth(1).locator('.remove-target').click();
    }
    const status = page.locator('#domainSettingsStatus');
    await expect(status).toContainText(/failed|saved/i);
    expect(writes).toEqual([]);
    await expect(status).toContainText(/name.*Remove/i);
    expect(await page.evaluate(() => TraceAuth.json('/config'))).toEqual(before);
    await input.fill('target-000.test');
    await page.click('#addDomain'); // An untouched new row is not a deletion.
    await page.click('#save');
    await expect(status).toContainText('Settings saved');
    expect(writes).toEqual(['POST']);
    await expect(rows).toHaveCount(2);
  });
});

test('positive AAAA and TXT are protected; IPv6 contributes to both page counts', async ({page}) => {
  await withViewServer({rows:1, documentation:true, dnsAnswers:true}, async origin => {
    await loginView(page, origin);
    await page.click('#pauseRefreshBtn');
    await page.click('#menuDomainAnalysis');
    await page.click('#domainAnalysisManageBtn');
    const row = name => page.locator(`#domainDomainStatsTable tr[data-domain="${name}.test"]`);
    await expect(row('zero').getByRole('checkbox')).toBeEnabled();
    for (const name of ['v6', 'text']) {
      await expect(row(name)).toContainText('Normal');
      await expect(row(name).getByRole('checkbox')).toBeDisabled();
      await expect(row(name).getByRole('button', {name:'Remove'})).toBeDisabled();
    }
    await row('v6').getByRole('button', {name:'View'}).click();
    await page.click('#domainAnalysisEvidence > summary');
    await expect(page.locator('#domainAnalysisEvidence')).toContainText('1 resolved / 0 decoded');
    await expect(page.locator('#domainAnalysisTable')).toContainText('2001:db8::5');
    await page.click('#domainAnalysisSummaries > summary');
    await expect(page.locator('#domainAsSummaryTable')).toContainText('2 (2 / 0)');
  });
});

for (const section of ['domain', 'ips']) test(`VT missing, partial, zero and off: ${section}`, async ({page}) => {
  await withViewServer({rows:3, documentation:true}, async origin => {
    await loginView(page, origin);
    await page.click('#pauseRefreshBtn');
    const domain = section === 'domain';
    const path = domain ? 'domain-analysis' : 'ips';
    await page.route(`**/${path}?**`, async route => {
      const response = await route.fetch();
      const data = await response.json();
      if (data.include_vt && !data.unchanged) {
        const rows = domain ? data.domains.map(d => d.ip_rows[0]) : data.ips;
        expect(rows[0].vt).toBeNull(); // No provider data for the fixture addresses.
        rows[1].vt = {asn:42, suspicious:1};
        rows[2].vt = {malicious:0, suspicious:0};
        return route.fulfill({response, json:data});
      }
      await route.fulfill({response});
    });
    await page.click(domain ? '#menuDomainAnalysis' : '#menuIPs');
    async function score(index, expected) {
      if (domain) {
        await page.locator('#domainDomainStatsTable tbody tr').nth(index).getByRole('button', {name:'View', exact:true}).click();
        await page.click('#domainAnalysisEvidence > summary');
        await expect(page.locator('#domainAnalysisTable tbody td:last-child')).toHaveText(expected);
      } else {
        await expect(page.locator('#ipsTable tbody tr').nth(index).locator('td').nth(3)).toHaveText(expected);
      }
    }
    await score(0, 'unknown');
    await score(1, 'unknown/1');
    await score(2, '0/0');
    await page.uncheck(domain ? '#domain_analysis_include_vt' : '#ips_include_vt');
    await score(0, 'off');
  });
});

test('a new search cannot page through a pending or failed first response', async ({page}) => {
  await withViewServer({rows:103, documentation:true}, async origin => {
    await loginView(page, origin);
    await page.click('#pauseRefreshBtn');
    await page.click('#menuDomainAnalysis');
    const next = page.locator('#domainanalysis_next_btn');
    await expect(next).toBeEnabled();
    const offsets = [];
    let release;
    const gate = new Promise(resolve => { release = resolve; });
    await page.route('**/domain-analysis?**', async route => {
      const params = new URL(route.request().url()).searchParams;
      offsets.push(params.get('offset'));
      if (offsets.length === 1) {
        await gate;
        return route.fulfill({status:503, json:{error:'test unavailable'}});
      }
      return route.continue();
    });
    try {
      await page.fill('#domain_analysis_query', 'target-000');
      await expect.poll(() => offsets.length).toBe(1);
      await expect(next).toBeDisabled();
      await next.dispatchEvent('click'); // The handler must reject a stale event too.
    } finally { release(); }
    await expect(page.locator('#domainanalysis-refresh-status')).toContainText('Refresh failed');
    await expect(next).toBeDisabled();
    await page.click('#refreshDomainAnalysisBtn');
    await expect(page.locator('#domainDomainStatsTable tbody tr')).toHaveCount(1);
    expect(offsets).toEqual(['0', '0']);
    await page.fill('#domain_analysis_query', '');
    await expect(next).toBeEnabled();
    await next.click();
    await expect(page.locator('#domainanalysis_page_meta')).toContainText('101-103 / 103');
  });
});

test('an empty page after the dataset shrinks has a zero range and a working Previous', async ({page}) => {
  await withViewServer({rows:103, documentation:true}, async origin => {
    await loginView(page, origin);
    await page.click('#pauseRefreshBtn');
    await page.click('#menuIPs');
    await expect(page.locator('#ips_next_btn')).toBeEnabled();
    await page.evaluate(async () => {
      const cfg = await TraceAuth.json('/config');
      await TraceAuth.json('/config', {revision:cfg.revision, domains:cfg.domains.slice(0, 8)});
    });
    await expect.poll(() => page.evaluate(async () => (await TraceAuth.readJSON('/ips?read_mode=background&include_vt=0')).ips_total_count)).toBe(8);
    await page.click('#ips_next_btn');
    await expect(page.locator('#ipsTable tbody tr')).toHaveCount(0);
    await expect(page.locator('#ips_page_meta')).toContainText('Showing 0-0 / 8');
    await expect(page.locator('#ips_meta')).toContainText('showing 0-0 / total 8');
    await page.click('#ips_prev_btn');
    await expect(page.locator('#ipsTable tbody tr')).toHaveCount(8);
    await expect(page.locator('#ips_page_meta')).toContainText('Showing 1-8 / 8');
  });
});

test('removing an effective target cannot activate its hidden duplicate', async ({page}) => {
  await withViewServer({rows:1, documentation:true, duplicates:true}, async origin => {
    await loginView(page, origin);
    await page.click('#pauseRefreshBtn');
    const before = await page.evaluate(() => TraceAuth.json('/config'));
    expect(before.domains).toHaveLength(3);
    await page.click('#menuDomainAnalysis');
    await expect(page.locator('#domainDomainStatsTable tbody tr')).toHaveCount(2);
    await page.click('#domainAnalysisManageBtn');
    await page.click('#selectNonResolvingDomainsBtn');
    const writes = configWrites(page);
    page.once('dialog', dialog => dialog.accept());
    await page.click('#removeSelectedDomainsBtn');
    const status = page.locator('#domainRemoveStatus');
    await expect(status).toHaveText(/ambiguous|removed|failed/i);
    expect(writes).toEqual([]);
    await expect(status).toContainText(/ambiguous/i);
    expect(await page.evaluate(() => TraceAuth.json('/config'))).toEqual(before);
  });
});
