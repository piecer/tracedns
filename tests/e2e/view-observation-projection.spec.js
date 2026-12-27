const {test, expect} = require('@playwright/test');
const {execFileSync} = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const {withViewServer, loginView} = require('./view-helpers');

function producer() {
  return JSON.parse(execFileSync(process.env.PYTHON || '.venv/bin/python',
    ['tests/ui_observation_fixture.py'], {encoding: 'utf8'}));
}
async function open(page, origin) {
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  await loginView(page, origin);
  const shipped = await page.request.get(origin + '/dns_frontend.js');
  expect((await shipped.body()).equals(fs.readFileSync(path.resolve(__dirname, '../../dns_frontend.js')))).toBe(true);
  await page.click('#pauseRefreshBtn');
  return errors;
}

test('producer DNS transport warning reaches Status and clears after recovery', async ({page}) => {
  const bodies = producer();
  await withViewServer({delivery: 'disabled'}, async origin => {
    const errors = await open(page, origin);
    let body = bodies.success;
    await page.route('**/results?**', route => route.fulfill({json: body}));
    const row = page.locator('#resultsTable tbody tr');
    await page.evaluate(() => refreshResults());
    await expect(row).toContainText('retained.test');
    await expect(row.locator('.observation-cell')).not.toHaveClass(/warn/);
    body = bodies.error;
    await page.evaluate(() => refreshResults());
    await expect(row.locator('.observation-cell')).toContainText('Latest attempts failed · retained data');
    await expect(row.locator('.observation-cell')).toHaveClass(/warn/);
    await expect(row).toContainText('192.0.2.8');
    body = bodies.recovered;
    await page.evaluate(() => refreshResults());
    await expect(row.locator('.observation-cell')).not.toContainText('Latest attempts failed');
    await expect(row.locator('.observation-cell')).not.toHaveClass(/warn/);
    await expect(row).toContainText('192.0.2.8');
    expect(errors).toEqual([]);
  });
});
