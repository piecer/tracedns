const {test, expect} = require('@playwright/test');
const {execFileSync} = require('node:child_process');
const {mkdirSync, writeFileSync} = require('node:fs');
const path = require('node:path');
const {withViewServer, loginView} = require('./view-helpers');
const root = path.resolve(__dirname, '../..');
const sample = path.join(root, 'tests/fixtures/research');
const longName = ['a'.repeat(63), 'b'.repeat(63), 'c'.repeat(63), 'test'].join('.');
const file = buffer => ({name:'research.json', mimeType:'application/json', buffer});
function produce(dir, ...options) {
  return execFileSync(process.env.PYTHON || path.join(root, '.venv/bin/python'), [
    '-m', 'tracedns.research_iocs', '--root', dir, '--revision', 'edition-2', ...options,
  ], {cwd:root});
}
function synthetic(info) {
  const dir = info.outputPath('inputs');
  const put = (family, name, data) => {
    const folder = path.join(dir, family, 'iocs');
    mkdirSync(folder, {recursive:true});
    writeFileSync(path.join(folder, name), data);
  };
  put('alpha', 'ips.csv', 'ip,port,role,first_seen,status,notes\n192.0.2.1,80,delivery,2025-11,active,hidden\n' +
      '192.0.2.2,"80,443",c2_dns_decoy,2025-10,decoy,hidden\n192.0.2.3,,delivery,,active,hidden\n');
  put('beta', 'domains.csv', 'domain,c2_method,first_seen,status,notes\n' +
      Array.from({length:50}, (_, i) => `${i === 49 ? longName : `site${i}.test`},dns,2025-12,active,hidden\n`).join(''));
  const status = info.outputPath('status-full.json');
  const a = {type:'A', a_decode:'transform', ts:1720000000, values:[], decoded_ips:[], decoded_endpoints:[]};
  const providers = {
    a:{...a, values:['192.0.2.1']}, b:{...a, raw_a_omitted:true, raw_a_count:4097}, c:{...a, raw_a_values:[]},
    d:{type:'TXT', ts:1710000000, values:['private-text'], decoded_ips:[], decoded_endpoints:['192.0.2.2:443']},
  };
  writeFileSync(status, JSON.stringify({results:{'unit.test':providers}, domain_meta:{},
    results_agg:{'unit.test':{type:'MIXED', servers:Object.keys(providers), server_count:4}}}));
  return produce(dir, '--results', status);
}
async function open(page, origin) {
  await loginView(page, origin);
  await page.click('#pauseRefreshBtn');
  await page.click('#menuIpIntel');
  await page.fill('#ipIntelInput', '192.0.2.99');
  const panel = page.locator('#researchEvidence');
  await expect(panel.locator(':scope > summary')).toHaveText('Research evidence');
  await panel.locator(':scope > summary').click();
  await page.waitForLoadState('networkidle');
  return panel;
}
for (const width of [360,1280]) test(`local review and last page at ${width}px`, async ({page}, info) => {
  const bytes = synthetic(info);
  await page.setViewportSize({width, height:800});
  await withViewServer({}, async origin => {
    const panel = await open(page, origin);
    const traffic = [];
    page.on('request', req => traffic.push(new URL(req.url()).pathname));
    const storage = () => page.evaluate(() => [JSON.stringify(localStorage), JSON.stringify(sessionStorage)]);
    const before = await storage();
    const picker = panel.getByLabel('Local report');
    await picker.setInputFiles(file(bytes));
    const rows = panel.locator('tbody tr');
    await expect(rows).toHaveCount(50);
    for (const text of ['edition-2', 'No baseline', 'Changes: not calculated', 'IP only: 1', '0/2 files',
      'Legacy missing: 1', 'Omitted by limit: 1', 'Empty: 1', 'Insufficient evidence: 1']) {
      await expect(panel).toContainText(text);
    }
    await expect(panel.getByRole('columnheader', {name:'Source date'})).toBeVisible();
    await expect(panel.getByRole('columnheader', {name:'Retained snapshot (UTC)'})).toBeVisible();
    await expect(rows.first()).toContainText('2025-11');
    await expect(rows.first()).toContainText('2024-07-03');
    for (const [label, value] of [['Family','alpha'],['Role','c2_dns_decoy'],['Status','decoy'],['Match','endpoint_match']]) {
      await panel.getByLabel(label, {exact:true}).selectOption(value);
    }
    await expect(rows).toHaveCount(1);
    await rows.locator('summary').press('Enter');
    await expect(rows).toContainText('Matched ports: 443');
    await expect(rows).toContainText('alpha/iocs/ips.csv:3');
    for (const label of ['Family','Role','Status','Match']) await panel.getByLabel(label, {exact:true}).selectOption('');
    await panel.getByRole('button', {name:'Next'}).press('Enter');
    await expect(rows).toHaveCount(3);
    await expect(panel.getByRole('button', {name:'Next'})).toBeDisabled();
    const last = rows.last().locator('summary');
    await last.focus(); await page.keyboard.press('Enter');
    await expect(last).toBeFocused();
    await expect(last).toHaveText(longName);
    await expect(rows.last()).toContainText('beta/iocs/domains.csv:51');
    expect(await last.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
    expect(await panel.evaluate(el => el.scrollWidth <= el.clientWidth && el.getBoundingClientRect().right <= innerWidth)).toBe(true);
    await panel.getByRole('button', {name:'Previous'}).click();
    await expect(rows).toHaveCount(50);
    await picker.setInputFiles(file(produce(sample, '--previous-root', sample, '--previous-revision', 'edition-1')));
    await expect(panel).toContainText('edition-1');
    await expect(panel).toContainText('Changes: 0');
    await expect(panel).toContainText('3/3 files');
    await expect(panel).toContainText('No local snapshots supplied');
    await expect(panel.locator('a, img')).toHaveCount(0);
    await expect(page.locator('#ipIntelInput')).toHaveValue('192.0.2.99');
    expect(await storage()).toEqual(before);
    expect(traffic).toEqual([]);
  });
});

test('full status download and partial source coverage remain separate', async ({page}, info) => {
  const input = info.outputPath('current');
  const dir = path.join(input,'sample','iocs');
  mkdirSync(dir,{recursive:true});
  writeFileSync(path.join(dir,'domains.csv'),'domain,c2_method,first_seen,status,notes\n');
  writeFileSync(path.join(dir,'ips.csv'),'ip,port,role,first_seen,status,notes\n192.0.2.1,"80,443",STUN server,2025-12-23,down,\n');
  await withViewServer({documentation:true, rows:3}, async origin => {
    await loginView(page, origin);
    await page.click('#pauseRefreshBtn');
    await page.click('#status .raw-export summary');
    const downloading = page.waitForEvent('download');
    await page.click('a[download="status-full.json"]');
    const status = await downloading;
    const bytes = produce(input, '--previous-root', sample, '--previous-revision', 'edition-1', '--results', await status.path());
    await page.click('#menuIpIntel');
    const panel = page.locator('#researchEvidence');
    await panel.locator(':scope > summary').click();
    await panel.getByLabel('Local report').setInputFiles(file(bytes));
    for (const text of ['1/3 files','Changes: 3','Changed: 1','Not listed: 2','Missing file: 1','Header only: 1','Snapshots: 3']) {
      await expect(panel).toContainText(text);
    }
    await panel.getByText('File coverage and SHA-256').click();
    await expect(panel).toContainText('sample/iocs/relays.csv · file_missing');
    await expect(panel).toContainText('sample/iocs/domains.csv · header_only');
    const changed = panel.locator('tbody tr').filter({hasText:'down · changed'});
    await expect(changed).toContainText('ip_only');
    await changed.locator('summary').press('Enter');
    await expect(changed).toContainText('Previous: sample/iocs/ips.csv:2 · active');
  });
});

test('full status preserves transformed A evidence through the CLI and local picker', async ({page}, info) => {
  const input = info.outputPath('current');
  const dir = path.join(input,'sample','iocs');
  mkdirSync(dir,{recursive:true});
  writeFileSync(path.join(dir,'ips.csv'),'ip,port,role,first_seen,status,notes\n192.0.2.9,,delivery,,unknown,\n192.0.2.8,,delivery,,unknown,\n');
  await withViewServer({documentation:true, rows:2, aEvidence:true}, async origin => {
    await loginView(page, origin, undefined, undefined, false);
    await expect(page.locator('#resultsTable tbody')).toContainText('mixed.test');
    await page.click('#pauseRefreshBtn');
    await page.click('#status .raw-export summary');
    const downloading = page.waitForEvent('download');
    await page.click('a[download="status-full.json"]');
    const status = await downloading;
    const bytes = produce(input, '--results', await status.path());
    const report = JSON.parse(bytes);
    expect(report.rows.map(r=>[r.match_state,r.snapshot_count,r.snapshot_ts])).toEqual([
      ['raw_only',3,30], ['ip_only',3,20],
    ]);
    expect(report.raw_coverage).toEqual({complete:4,empty:1,legacy_missing:0,omitted_limit:1});
    expect(bytes.toString()).not.toContain('fixture-txt');
    await page.click('#menuIpIntel');
    const panel = page.locator('#researchEvidence');
    await panel.locator(':scope > summary').click();
    await panel.getByLabel('Local report').setInputFiles(file(bytes));
    await expect(panel.locator('tbody tr').first()).toContainText('raw_only');
    await expect(panel.locator('tbody tr').last()).toContainText('ip_only');
    await expect(panel).toContainText('Omitted by limit: 1');
  });
});

test('masked addresses and paired source warnings survive private status changes', async ({page}, info) => {
  for (const [edition, status] of [['current', 'unknown'], ['old', 'private-unlisted']]) {
    const dir = info.outputPath(edition,'sample','iocs');
    mkdirSync(dir,{recursive:true});
    writeFileSync(path.join(dir,'ips.csv'),`ip,port,role,first_seen,status,notes\n192.0.2.1,80,delivery,,${status},\n[redacted],80,delivery,,active,\n`);
  }
  const bytes = produce(info.outputPath('current'), '--previous-root', info.outputPath('old'), '--previous-revision', 'older');
  expect(bytes.toString()).not.toContain('private-unlisted');
  await withViewServer({}, async origin => {
    const panel = await open(page, origin);
    await panel.getByLabel('Local report').setInputFiles(file(bytes));
    await expect(panel).toContainText('Unknown source codes: 1');
    await expect(panel).toContainText('Unidentified rows: 2');
    await expect(panel).toContainText('Changes: 1');
    await expect(panel.locator('tbody tr').first()).toContainText('unknown · changed');
  });
});

test('rejects forged wire data atomically and checks size before reading', async ({page}, info) => {
  const bytes = synthetic(info);
  await withViewServer({}, async origin => {
    const panel = await open(page, origin);
    const picker = panel.getByLabel('Local report');
    for (const mutate of [d => d.version = 'v2', d => d.rows[0].role = '<img src=x>', d => d.rows[0].port_raw = 'extra',
      d => d.summary.changes = 0, d => d.files[0].current_rows++, d => d.summary.match_states.ip_only++,
      d => d.rows[0].snapshot_ts = true, d => d.raw_coverage.empty = 3, d => d.rows[1].matched_ports = [1],
      d => d.rows[1].value = '999.0.0.1', d => d.rows[3].method = ['dns'], d => d.rows[3].date = '2025-02-29',
      d => d.rows[3].row = d.rows[4].row, d => d.rows[3].role = 'invented', d => d.rows[3].side = 'previous']) {
      const report = JSON.parse(bytes);
      mutate(report);
      await picker.setInputFiles(file(Buffer.from(JSON.stringify(report))));
      await expect(panel.getByRole('alert')).toHaveText('Invalid research report.');
      await expect(panel.locator('tbody tr, img')).toHaveCount(0);
      await picker.setInputFiles(file(bytes));
      await expect(panel.locator('tbody tr')).toHaveCount(50);
    }
    await page.evaluate(() => {
      window.reads = 0;
      File.prototype.arrayBuffer = async () => { window.reads++; throw Error(); };
    });
    await picker.setInputFiles(file(Buffer.alloc(8 * 1024 * 1024 + 1)));
    await expect(panel.getByRole('alert')).toContainText('8 MiB');
    expect(await page.evaluate(() => window.reads)).toBe(0);
    await expect(panel.locator('tbody tr')).toHaveCount(0);
  });
});

test('replacement, collapse, auth invalidation and sign out retire late file reads', async ({page}, info) => {
  const bytes = synthetic(info);
  await withViewServer({}, async origin => {
    const panel = await open(page, origin);
    const picker = panel.getByLabel('Local report');
    const hold = async () => {
      await page.evaluate(() => {
        const original = File.prototype.arrayBuffer;
        window.releaseRead = null;
        File.prototype.arrayBuffer = function() {
          File.prototype.arrayBuffer = original;
          const reading = original.call(this);
          return new Promise(resolve => {window.releaseRead = async () => resolve(await reading);});
        };
      });
      await picker.setInputFiles(file(bytes));
      await expect.poll(() => page.evaluate(() => !!window.releaseRead)).toBe(true);
    };
    const release = () => page.evaluate(async () => {
      await window.releaseRead();
      await new Promise(resolve => requestAnimationFrame(resolve));
    });
    await hold();
    await picker.setInputFiles(file(produce(sample)));
    await expect(panel.locator('tbody tr')).toHaveCount(11);
    await release();
    await expect(panel.locator('tbody tr')).toHaveCount(11);
    await hold();
    await panel.locator(':scope > summary').click();
    await panel.locator(':scope > summary').click();
    await release();
    await expect(panel.locator('tbody tr')).toHaveCount(0);
    await hold();
    let resume;
    const gate = new Promise(r => { resume = r; });
    await page.route('**/auth/logout', async route => { await gate; await route.fulfill({status:403,json:{}}); });
    try {
      await page.click('#accountMenu > summary');
      await page.click('#logout');
      await release();
      await expect(panel.locator('tbody tr')).toHaveCount(0);
    } finally { resume(); }
    await expect.poll(() => page.evaluate(() => TraceAuth.accessInvalidated)).toBe(true);
    await expect(picker).toBeDisabled();
  });
});

test('failed optional component does not stop the analysis screen', async ({page}) => {
  await withViewServer({}, async origin => {
    await page.route('**/static/research_evidence.js', route => route.fulfill({contentType:'text/javascript',
      body:'window.TraceResearchEvidence = {create(){throw Error()}};'}));
    await loginView(page, origin);
    await page.click('#menuIpIntel');
    await page.fill('#ipIntelInput', '192.0.2.1');
    await expect(page.locator('#ipIntelInputStats')).toContainText('1');
    await expect(page.locator('#researchEvidence')).toBeHidden();
  });
});
