const {test, expect} = require('@playwright/test');

// Real shipped UI and authenticated disposable HTTP server. VT/DNS replies
// below are intercepted UI fixtures, NOT native backend/provider acceptance.
const ID = 'a'.repeat(32);
function facts(domain='progressive.test') {
  return {domain, requested_type:'AUTO', selected_type:'A', detected_types:['A'],
    domain_object:{name:domain,type:'A'}, can_add:true, include_vt:true,
    resolved_ips:['8.8.8.8'], managed_ips:['8.8.8.8'],
    by_server:[{server:'local fixture',type:'A',status:'ok',values:['8.8.8.8'],managed_ips:['8.8.8.8']}],
    decoder_candidates:[], ip_rows:[{ip:'8.8.8.8',role:'managed',vt:null}], notes:[],
    timings:{dns_ms:2,analysis_ms:1,total_ms:3},
    vt_plan:{version:1,status:'ready',reason:null,ips:['8.8.8.8'],candidates:[],budget:200,workers:8}};
}
function envelope(status='running', extra={}) {
  const done = status === 'completed';
  return {job_id:ID,status,reason:null,remaining_ms:done?0:20000,
    counts:{requested:1,eligible:1,budget:200,selected:1,attempted:1,completed:done?1:0,pending:done?0:1,failed:0,omitted:0,skipped:0,running:done?0:1},
    reports:done?{'8.8.8.8':{malicious:0,suspicious:0,asn:15169,country:'US'}}:{},errors:{},
    timings:{elapsed_ms:done?5:1,lookup_ms:2,cache_wait_ms:0,inflight_wait_ms:0,flush_ms:0},
    cancellation_requested:false,cancellation_complete:false,...extra};
}
async function login(page) {
  await page.route('**/*', route => new URL(route.request().url()).hostname === '127.0.0.1' ? route.fallback() : route.abort());
  await page.goto('/login.html');
  await expect(page.locator('#login-submit')).toBeEnabled();
  await page.fill('#username','admin'); await page.fill('#password','test-admin-password');
  await page.click('#login-submit'); await expect(page).not.toHaveURL(/login\.html/);
  await page.waitForLoadState('load');
  await expect.poll(()=>page.evaluate(()=>typeof configRevision !== 'undefined' && configRevision !== null)).toBe(true);
  await page.click('#menuDomainVerify');
}
async function intercept(page, data=facts()) {
  await page.route('**/domain-precheck',route=>route.fulfill({json:data}));
  await page.evaluate(()=>{
    const original=window.fetch;
    window.vtCalls=[]; window.vtPending=[];
    window.fetch=(url, options={})=>{
      if(!String(url).startsWith('/domain-precheck/vt-jobs')) return original(url,options);
      window.vtCalls.push({url,method:options.method||'GET',body:options.body,signal:options.signal});
      if(String(url).endsWith('/cancel')) return Promise.resolve(new Response('{}',{status:200}));
      return new Promise(resolve=>window.vtPending.push({url,options,resolve}));
    };
  });
}
async function complete(page, index, data) {
  await page.evaluate(({index,data})=>window.vtPending[index].resolve(new Response(JSON.stringify(data),{status:200,headers:{'Content-Type':'application/json'}})),{index,data});
}
async function validate(page, domain='progressive.test') {
  await page.fill('#verifyDomainName',domain); await page.click('#runDomainVerifyBtn');
  await expect(page.locator('#domainVerifyStatus')).toContainText('Validation complete');
}

test('prepare renders DNS and permits Add while VT acknowledgement and enrichment are pending',async({page})=>{
  await login(page); await intercept(page);
  const prepared=page.waitForRequest(r=>new URL(r.url()).pathname==='/domain-precheck');
  await validate(page);
  expect((await prepared).postDataJSON().vt_mode).toBe('prepare');
  await expect(page.locator('#domainVerifySummary')).toContainText('Registration: eligible');
  await expect(page.locator('#domainVerifyVTStatus')).toHaveAttribute('aria-live','polite');
  await expect(page.locator('#domainVerifyVTStatus')).toContainText('pending');
  await expect.poll(()=>page.evaluate(()=>window.vtPending.length)).toBe(1);
  expect(await page.evaluate(()=>JSON.parse(window.vtCalls[0].body))).toEqual({ips:['8.8.8.8'],budget:200,workers:8});
  await page.evaluate(()=>{window.originalVerify=window.DOMAIN_VERIFY_LAST;window.originalDomain=window.DOMAIN_VERIFY_LAST.domain_object;});
  let releaseSave;
  await page.route('**/config',async route=>{
    if(route.request().method()!=='POST') return route.fallback();
    const response=await route.fetch();
    await new Promise(resolve=>{releaseSave=resolve;});
    await route.fulfill({response});
  });
  await page.click('#addVerifiedDomainBtn');
  await expect.poll(()=>!!releaseSave).toBe(true);
  await complete(page,0,envelope('completed'));
  await expect(page.locator('#domainVerifyVTStatus')).toContainText('completed');
  expect(await page.evaluate(()=>window.DOMAIN_VERIFY_LAST===window.originalVerify && window.DOMAIN_VERIFY_LAST.domain_object===window.originalDomain)).toBe(true);
  releaseSave();
  await expect(page.locator('#domainVerifyStatus')).toContainText('Added domain');
  await page.locator('#verifyIps > summary').click();
  await expect(page.locator('#domainVerifyIpTable .vt-badge')).toHaveText('0/0');
  await expect(page.locator('#domainVerifyIpTable tbody')).toContainText('15169');
  await page.locator('#verifyRaw > summary').click();
  await expect(page.locator('#verifyRaw pre')).toContainText('progressive.test');
  const raw=JSON.parse(await page.locator('#verifyRaw pre').textContent());
  expect(raw.domain_object).toEqual(facts().domain_object);
  expect(raw.by_server).toEqual(facts().by_server);
  expect(await page.evaluate(()=>window.vtCalls.filter(c=>c.method==='POST').length)).toBe(1);
});

for(const exit of ['edit','clear','navigation','pagehide','auth']) test(`late create acknowledgement after ${exit} cancels once without stale publication`,async({page})=>{
  await login(page);await intercept(page);await validate(page);
  await expect.poll(()=>page.evaluate(()=>window.vtPending.length)).toBe(1);
  if(exit==='edit') await page.fill('#verifyDomainName','new.test');
  if(exit==='clear') await page.click('#clearDomainVerifyBtn');
  if(exit==='navigation') await page.click('#menuStatus');
  if(exit==='pagehide') await page.evaluate(()=>window.dispatchEvent(new Event('pagehide')));
  if(exit==='auth'){
    await page.route('**/config',route=>route.fulfill({status:403,json:{error:'forbidden'}}));
    await page.evaluate(()=>fetch('/config').catch(()=>{}));
  }
  expect(await page.evaluate(()=>window.vtCalls[0].signal?.aborted)).toBe(false);
  await complete(page,0,envelope());
  await expect.poll(()=>page.evaluate(()=>window.vtCalls.filter(c=>c.url.endsWith('/cancel')).length)).toBe(1);
  expect(await page.evaluate(()=>window.vtCalls.at(-1).url)).toBe(`/domain-precheck/vt-jobs/${ID}/cancel`);
  expect(await page.evaluate(()=>window.DOMAIN_VERIFY_LAST)).toBeNull();
  await expect(page.locator('#domainVerifyVTStatus')).toHaveText('');
});

test('late GET cannot overwrite newer DNS result and only one poll is outstanding',async({page})=>{
  await login(page);await intercept(page);await validate(page);
  await complete(page,0,envelope());
  await expect.poll(()=>page.evaluate(()=>window.vtPending.length)).toBe(2);
  await page.waitForTimeout(650);
  expect(await page.evaluate(()=>window.vtPending.length)).toBe(2);
  await page.route('**/domain-precheck',route=>route.fulfill({json:{...facts('new.test'),vt_plan:undefined}}));
  await validate(page,'new.test');
  await complete(page,1,envelope('completed'));
  await expect(page.locator('#domainVerifySummary')).toContainText('new.test');
  expect(await page.evaluate(()=>window.DOMAIN_VERIFY_LAST.ip_rows[0].vt)).toBeNull();
  expect(await page.evaluate(()=>window.vtCalls.filter(c=>c.url.endsWith('/cancel')).length)).toBe(1);
  expect(await page.evaluate(()=>window.vtCalls.filter(c=>c.method==='POST'&&!c.url.endsWith('/cancel')).length)).toBe(1);
});

test('full candidate cohorts enrich bounded pages without losing keyboard focus or raw evidence',async({page})=>{
  await login(page);
  const payload=facts();
  const ips=[...Array(8).fill('8.8.8.8'),'1.1.1.1','8.8.8.8'];
  payload.decoder_candidates=Array.from({length:10},(_,index)=>({name:`decoder-${index}`,decoder_type:'TXT',score:index,ip_count:10,sample_ips:ips.slice(0,8),vt_summary:null,anomaly_score:0}));
  payload.vt_plan.ips=['8.8.8.8','1.1.1.1'];
  payload.vt_plan.candidates=payload.decoder_candidates.map((_,index)=>({index,ips,ip_count:10}));
  await intercept(page,payload);await validate(page);
  await page.locator('#verifyCandidates > summary').click();
  await expect(page.locator('#domainVerifyDecoderTable tbody tr')).toHaveCount(8);
  await expect(page.locator('#domainVerifyDecoderTable tbody tr').first()).toContainText('pending');
  const next=page.locator('#verifyCandidates').getByRole('button',{name:'Next',exact:true});
  await next.focus();
  await complete(page,0,envelope('completed',{reports:{'8.8.8.8':{malicious:0,suspicious:0},'1.1.1.1':{malicious:4,suspicious:0}}}));
  await expect(page.locator('#domainVerifyDecoderTable .vt-badge').first()).toHaveText('4/0');
  await expect(next).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.locator('#domainVerifyDecoderTable tbody tr')).toHaveCount(2);
  await expect(page.locator('#domainVerifyDecoderTable .vt-badge').first()).toHaveText('4/0');
  expect(await page.locator('#domainverify *').count()).toBeLessThanOrEqual(500);
  await page.locator('#verifyRaw > summary').click();
  await expect(page.locator('#verifyRaw pre')).toContainText('decoder-0');
  const raw=JSON.parse(await page.locator('#verifyRaw pre').textContent());
  expect(raw.decoder_candidates).toHaveLength(10);
  expect(raw.decoder_candidates[0].sample_ips).toEqual(payload.decoder_candidates[0].sample_ips);
  expect(raw.domain_object).toEqual(payload.domain_object);expect(raw.by_server).toEqual(payload.by_server);
});

test('failed VT is unavailable rather than clean and DNS Add remains enabled',async({page})=>{
  await login(page);await intercept(page);await validate(page);
  await page.locator('#verifyIps > summary').click();
  await expect(page.locator('#domainVerifyIpTable tbody')).toContainText('pending');
  await complete(page,0,envelope('partial',{remaining_ms:0,counts:{...envelope().counts,pending:0,failed:1,running:0},errors:{timeout:1}}));
  await expect(page.locator('#domainVerifyVTStatus')).toContainText('partial');
  await expect(page.locator('#domainVerifyVTStatus')).toContainText('failed 1');
  await expect(page.locator('#domainVerifyIpTable tbody')).toContainText('unavailable');
  await expect(page.locator('#domainVerifyIpTable .vt-badge')).toHaveCount(0);
  await expect(page.locator('#domainVerifyStatus')).toContainText('Validation complete');
  await expect(page.locator('#addVerifiedDomainBtn')).toBeEnabled();
});

test('stalled poll body has a bounded lifetime and never repeats DNS or POST',async({page})=>{
  await login(page);await page.clock.install();await intercept(page);await validate(page);
  await complete(page,0,envelope('running',{remaining_ms:600}));
  await page.clock.runFor(500);
  await expect.poll(()=>page.evaluate(()=>window.vtPending.length)).toBe(2);
  await page.evaluate(()=>window.vtPending[1].resolve({ok:true,json:()=>new Promise(()=>{})}));
  await page.clock.runFor(2200);
  await expect(page.locator('#domainVerifyVTStatus')).toContainText('unavailable');
  await expect(page.locator('#domainVerifyStatus')).toContainText('Validation complete');
  await expect(page.locator('#addVerifiedDomainBtn')).toBeEnabled();
  expect(await page.evaluate(()=>window.vtCalls.filter(c=>c.url.endsWith('/cancel')).length)).toBe(1);
  await page.clock.runFor(30000);
  expect(await page.evaluate(()=>window.vtCalls.length)).toBe(3);
});
