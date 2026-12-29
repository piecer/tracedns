const {test, expect} = require('@playwright/test');
const {withViewServer, loginView} = require('./view-helpers');

test('Settings saves and reloads distinct ENS records and literal DHT labels', async ({page}) => {
  await withViewServer({rows:1, documentation:true}, async origin => {
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    page.on('console', msg => { if(msg.type() === 'error') errors.push(msg.text()); });
    const loaded = [];
    page.on('response', response => {
      if(response.url() === origin + '/ui_target_identity.js') loaded.push(response);
    });
    await loginView(page, origin);
    expect(loaded).toHaveLength(1);
    expect(loaded[0].status()).toBe(200);
    expect(loaded[0].headers()['content-type']).toMatch(/^(application|text)\/javascript(;|$)/);
    expect(await page.evaluate(() => domainConfigIdentity === TraceTargetIdentity.domainConfigIdentity)).toBe(true);
    const ens = {name:'example.eth', type:'ENS', ens_text_key:'Host', ens_decode:'none'};
    const dht = {name:'Label.', type:'DHT', dht_public_key:'ab'.repeat(32)};
    const domains = [
      {name:'target-000.test', type:'A'}, ens, {...ens, ens_text_key:'host'},
      {...ens, ens_node:'0x'+'a'.repeat(64), ens_resolver:'0x'+'b'.repeat(40)},
      dht, {...dht, dht_public_key:'cd'.repeat(32)}
    ];
    await page.evaluate(async domains => {
      const {revision} = await TraceAuth.json('/config');
      await TraceAuth.json('/config', {revision, domains});
    }, domains);
    const before = await page.evaluate(() => TraceAuth.json('/config'));
    expect(before.domains).toHaveLength(domains.length);
    const open = async () => {
      await page.reload();
      await page.click('#menuSettings');
      await expect(page.locator('#domainTable tbody tr')).toHaveCount(domains.length);
      return page.evaluate(() => collectDomainsFromUI().map(domainConfigIdentity));
    };
    const keys = await open();
    expect(new Set(keys).size).toBe(domains.length);
    expect(keys).toContain('example.eth|ENS|Host||');
    expect(keys).toContain('example.eth|ENS|host||');
    expect(keys).toContain('label.|DHT|' + dht.dht_public_key);
    await page.click('#save');
    await expect(page.locator('#domainSettingsStatus')).toHaveText('Settings saved');
    expect(await open()).toEqual(keys);
    const after = await page.evaluate(() => TraceAuth.json('/config'));
    expect(after.domains).toEqual(before.domains);
    expect(after.domain_metadata).toEqual(before.domain_metadata);
    expect(errors).toEqual([]);
  });
});
