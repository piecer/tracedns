const {test, expect} = require('@playwright/test');
const {withViewServer, loginView} = require('./view-helpers');

for(const delivery of ['acked', 'disabled', 'degraded']) {
  for(const viewport of [{width:1366,height:768}, {width:390,height:844}]) {
    test(`results first: ${delivery} at ${viewport.width}`, async ({page}, info) => {
      await withViewServer({delivery}, async origin => {
        await page.setViewportSize(viewport);
        const requests = [], errors = [];
        page.on('request', request => requests.push({path:new URL(request.url()).pathname, method:request.method()}));
        page.on('pageerror', error => errors.push(error.message));
        await loginView(page, origin);
        await expect(page.locator('#deliveryStatus')).not.toContainText('waiting');
        await expect(page.locator('#deliveryStatus')).toContainText('Backend delivery status:');
        await expect(page.locator('#deliveryHealth')).toBeHidden();
        await expect(page.locator('#deliveryOperations')).toBeHidden();
        await page.screenshot({path:info.outputPath('viewport.png')});
        const geometry = await page.evaluate(() => ({
          rows:[...document.querySelectorAll('#resultsTable tbody tr')].slice(0,3).map(el=>el.getBoundingClientRect().toJSON()),
          header:document.querySelector('#resultsTable thead').getBoundingClientRect().toJSON(),
          elements:document.querySelectorAll('*').length,
          common:document.querySelector('#deliveryHealth').querySelectorAll('*').length,
          overflow:document.documentElement.scrollWidth > innerWidth
        }));
        await info.attach('geometry-and-requests', {body:JSON.stringify({geometry, requests}, null, 2), contentType:'application/json'});
        expect(geometry.header.bottom).toBeLessThanOrEqual(viewport.height);
        expect(geometry.rows[viewport.width > 600 ? 2 : 0].bottom).toBeLessThanOrEqual(viewport.height);
        expect(geometry.overflow).toBe(false);
        expect(geometry.common).toBeLessThanOrEqual(40);
        await expect(page.locator('#diagnosticsRead')).not.toBeVisible();
        await expect(page.locator('#deliveryDetails')).not.toBeVisible();
        expect(requests.filter(r=>r.path==='/delivery-diagnostics')).toHaveLength(0);
        expect(errors).toEqual([]);
      });
    });
  }
}

test('delivery disclosures are read-only, keyboard accessible and deep-linked', async ({page}) => {
  await withViewServer({delivery:'overflow', rows:250}, async origin => {
    await loginView(page, origin);
    const requests = [];
    page.on('request', r => requests.push({path:new URL(r.url()).pathname, method:r.method()}));
    await expect(page.locator('#deliveryWarnings')).toContainText('4 not admitted');
    await page.locator('#menuDelivery').focus();
    await page.keyboard.press('Enter');
    await expect(page.locator('#menuDelivery')).toHaveAttribute('aria-current','page');
    await expect(page.locator('#currentView')).toHaveText('Operations / Delivery');
    const disclosure = page.locator('#deliveryDisclosure > summary');
    await disclosure.focus();
    await page.keyboard.press('Enter');
    await expect(page.locator('#deliveryDetails')).toContainText('4 destination-items not admitted');
    await page.keyboard.press('Space');
    await expect(page.locator('#deliveryDetails')).not.toBeVisible();
    await expect(disclosure).toBeFocused();
    for(let i=0;i<20;i++) await disclosure.click();
    expect(requests.filter(r=>r.method==='POST' || r.path==='/delivery-diagnostics')).toHaveLength(0);
    await page.evaluate(() => { location.hash = '#deliveryDiagnostics'; });
    await expect(page.locator('#diagnosticsRead')).toBeVisible();
    await expect(page.locator('#diagnosticsHeading')).toBeFocused();
    expect(requests.filter(r=>r.path==='/delivery-diagnostics')).toHaveLength(0);
    await page.evaluate(() => { location.hash = '#deliveryHealth'; });
    await expect(page.locator('#deliveryDetails')).toBeVisible();
    await expect(page.locator('#deliveryHeading')).toBeFocused();
    expect(await page.locator('#resultsTable tbody tr').count()).toBeLessThanOrEqual(200);
    await expect(page.locator('main')).toHaveCount(1);
    await expect(page.getByRole('link', {name:'Skip to current view'})).toHaveCount(1);
  });
});

test('delivery is a separate workspace; issue highlight does not expose panels on other views', async ({page}, info) => {
  await withViewServer({delivery:'overflow'}, async origin => {
    await loginView(page,origin);
    await expect(page.locator('#deliveryAttention')).toBeVisible();
    await expect(page.locator('#menuDelivery')).toHaveAttribute('data-attention','true');
    const reads=[];
    page.on('request',r=>reads.push({path:new URL(r.url()).pathname,method:r.method()}));
    for(const [button,section] of [['menuStatus','status'],['menuIPs','ips'],['menuValidIPs','validips'],
      ['menuQuery','query'],['menuDomainVerify','domainverify'],['menuDomainAnalysis','domainanalysis'],
      ['menuIpIntel','ipintel'],['menuSettings','settings']]){
      await page.locator('#menuDelivery').click();
      await expect(page.locator('#deliveryHealth')).toBeVisible();
      await page.locator('#deliveryOperations > summary').click();
      await expect(page.locator('#diagnosticsRead')).toBeVisible();
      await page.locator('#'+button).click();
      await expect(page.locator('.section.active')).toHaveAttribute('id',section);
      await expect(page.locator('#deliveryHealth')).toBeHidden();
      await expect(page.locator('#deliveryOperations')).toBeHidden();
      await expect(page.locator('#deliveryOperations')).toHaveJSProperty('open',false);
      await expect(page.locator('#deliveryAttention')).toBeVisible();
    }
    expect(reads.filter(r=>r.path==='/delivery-diagnostics' || r.path==='/ai/jobs')).toHaveLength(0);
    await page.locator('#menuStatus').click();
    await page.screenshot({path:info.outputPath('status-delivery-attention.png')});
    await page.setViewportSize({width:390,height:844});
    await page.locator('#menuDelivery').click();
    await expect(page.locator('#deliveryHealth')).toBeVisible();
    expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
    await page.screenshot({path:info.outputPath('delivery-workspace-narrow.png')});
  });
});

test('healthy delivery stays quiet; failed health highlights the menu and recovery clears it', async ({page}) => {
  await withViewServer({delivery:'disabled'},async origin=>{
    await page.clock.install();
    let fail=false;
    await page.route('**/delivery-health*',route=>fail?route.fulfill({status:503,body:'unavailable'}):route.continue());
    await loginView(page,origin);
    await expect(page.locator('#deliveryStatus')).toContainText('Backend delivery status: disabled');
    await expect(page.locator('#deliveryAttention')).toBeHidden();
    await expect(page.locator('#menuDelivery')).toHaveAttribute('data-attention','false');
    fail=true;await page.clock.runFor(15001);
    await expect(page.locator('#deliveryAttention')).toBeVisible();
    await expect(page.locator('#menuDelivery')).toHaveAttribute('aria-label',/unavailable/);
    await expect(page.locator('#deliveryHealth')).toBeHidden();
    fail=false;await page.clock.runFor(15001);
    await expect(page.locator('#deliveryAttention')).toBeHidden();
    await expect(page.locator('#menuDelivery')).toHaveAttribute('aria-label','Delivery');
  });
});

test('delivery deep links survive reload and repeated links after workspace navigation', async ({page}) => {
  await withViewServer({delivery:'disabled'},async origin=>{
    await loginView(page,origin);
    let diagnosticReads=0;
    page.on('request',r=>{if(new URL(r.url()).pathname==='/delivery-diagnostics')diagnosticReads++;});
    for(const [hash,heading,link] of [['#deliveryHealth','deliveryHeading','deliveryResendHealthLink'],
      ['#deliveryDiagnostics','diagnosticsHeading','deliveryResendDiagnosticsLink']]){
      await page.goto(origin+'/dns_frontend.html'+hash);
      await page.waitForLoadState('load');
      await expect(page.locator('#delivery')).toBeVisible();
      await expect(page.locator('#'+heading)).toBeFocused();
      await page.locator('#menuStatus').click();
      await expect(page.locator('#delivery')).toBeHidden();
      // Use the real existing link and modal, without admitting any resend.
      await page.evaluate(()=>document.getElementById('deliveryResendDialog').showModal());
      await page.locator('#'+link).click();
      await expect(page.locator('#delivery')).toBeVisible();
      await expect(page.locator('#'+heading)).toBeFocused();
    }
    expect(diagnosticReads).toBe(0);
  });
});

for(const [hash,heading] of [['#delivery','deliveryViewHeading'],['#deliveryHealth','deliveryHeading'],
  ['#deliveryDiagnostics','diagnosticsHeading']]) for(const order of ['before load','after load']){
  test(`delivery initial ${hash} survives authentication ${order}`,async({page})=>{
    await withViewServer({delivery:'disabled'},async origin=>{
      await loginView(page,origin);
      await page.goto(origin+'/dns_frontend.html'+hash);
      let release,entered=false;
      const gate=new Promise(resolve=>{release=resolve;});
      const routePath=order==='before load'?'**/local_ai_frontend.css':'**/auth/me';
      await page.route(routePath,async route=>{entered=true;await gate;await route.continue();});
      try{
        await page.reload({waitUntil:order==='before load'?'commit':'load'});
        await expect.poll(()=>entered).toBe(true);
        if(order==='before load')
          await page.waitForFunction(()=>window.TraceAuth?.user?.role==='admin',null,{polling:50});
        release();await page.waitForLoadState('load');
        await expect(page.locator('#deliveryStatus')).toContainText('Backend delivery status:');
        await expect(page.locator('.section.active')).toHaveAttribute('id','delivery');
        await expect(page.locator('#'+heading)).toBeFocused();
      }finally{release();await page.unrouteAll({behavior:'wait'});}
    });
  });
}

for(const [button,section] of [['menuQuery','query'],['menuStatus','status']]){
  test(`delayed delivery authentication does not replace a later ${section} selection`,async({page})=>{
    await withViewServer({delivery:'disabled'},async origin=>{
      await loginView(page,origin);
      await page.goto(origin+'/dns_frontend.html#deliveryHealth');
      let release,entered=false;
      const gate=new Promise(resolve=>{release=resolve;});
      await page.route('**/auth/me',async route=>{entered=true;await gate;await route.continue();});
      try{
        await page.reload();await expect.poll(()=>entered).toBe(true);
        await page.locator('#'+button).click();
        release();
        await expect(page.locator('#deliveryStatus')).toContainText('Backend delivery status:');
        await expect(page.locator('.section.active')).toHaveAttribute('id',section);
        await expect(page.locator('#'+button)).toBeFocused();
        await expect(page.locator('#deliveryHealth')).toBeHidden();
      }finally{release();await page.unrouteAll({behavior:'wait'});}
    });
  });
}
