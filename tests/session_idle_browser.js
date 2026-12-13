'use strict';
const fs = require('node:fs');
const {chromium, expect} = require('@playwright/test');
const [origin, clock] = process.argv.slice(2);

(async () => {
  const browser = await chromium.launch({headless:true});
  try {
    const page = await browser.newPage();
    page.setDefaultTimeout(5000);
    const activity = [], errors = [];
    page.on('pageerror', error => errors.push(error.message));
    page.on('request', request => {
      if (request.headers()['x-tracedns-activity']) activity.push(request.url());
    });
    await page.clock.install({time:new Date('2025-01-01T00:00:00Z')});
    await page.clock.pauseAt(new Date('2025-01-01T00:01:00Z'));
    await page.goto(origin + '/login.html');
    await page.fill('#username', 'reader');
    await page.fill('#password', 'test-reader-password');
    await page.click('#login-submit');
    await expect(page.locator('#current-user')).toContainText('reader');
    await expect(page.locator('#status-refresh-status')).toContainText(/Snapshot from|Preparing snapshot/);

    const lastSeen = () => page.evaluate(async () => (await TraceAuth.json('/auth/sessions')).sessions[0].last_seen);
    let now = Number(fs.readFileSync(clock));
    async function poll(seconds, expectedStatus) {
      now += seconds;
      fs.writeFileSync(clock + '.next', String(now));
      fs.renameSync(clock + '.next', clock);
      // Fire the shipped dashboard interval, not a fetch from the harness.
      const [result] = await Promise.all([
        page.waitForResponse(r => new URL(r.url()).pathname === '/results'),
        page.clock.fastForward(seconds * 1000)
      ]);
      expect(result.status()).toBe(expectedStatus);
    }
    async function interact(action) {
      const [response] = await Promise.all([page.waitForResponse(origin + '/auth/me'), action()]);
      expect(response.status()).toBe(200);
      expect(await lastSeen()).toBe(now);
    }
    const start = now;
    await poll(70, 200);
    await page.evaluate(() => {
      for (const type of ['pointerdown', 'keydown', 'wheel', 'click', 'touchstart']) {
        document.body.dispatchEvent(new Event(type, {bubbles:true}));
      }
    });
    expect(await lastSeen()).toBe(start);
    expect(activity).toEqual([]);
    await interact(() => page.keyboard.press('Tab'));
    await page.keyboard.press('Tab');
    await poll(65, 200); // Beyond the original two-minute idle deadline.
    expect(activity).toEqual([origin + '/auth/me']);
    await interact(() => page.click('#accountMenu > summary'));
    await poll(70, 200);
    expect(await lastSeen()).toBe(now - 70);
    await poll(50, 401);
    await page.waitForURL(origin + '/login.html');
    expect(activity).toEqual([origin + '/auth/me', origin + '/auth/me']);
    expect(errors).toEqual([]);
  } finally {
    await browser.close();
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
