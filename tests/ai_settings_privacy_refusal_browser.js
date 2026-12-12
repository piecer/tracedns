'use strict';
// Real authenticated Chromium + HTTP. No route interception or fabricated receipt.
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const {chromium,expect}=require('@playwright/test');
const [origin,observer,endpoint,phase,output]=process.argv.slice(2);
const KEY='SYNTHETIC-opaque!+/=:TOKEN',requests=[],responses=[],pending=[],errors=[],messages=[];
let readScopes=0;
(async()=>{
  const browser=await chromium.launch({headless:true});let context,deadline,failed=false,failure,observing=true,contextClosed=false,browserClosed=false;
  const remember=error=>{if(!failed){failed=true;failure=error;}};
  const collect=r=>{
    if(!observing||new URL(r.url()).pathname!=='/ai/settings')return;
    // The app's auth boundary rejects non-2xx without decoding it. Do not
    // create a Playwright body reader for that abandoned stream: verify the
    // actual emitted wire at the server observer, plus Chromium status/UI.
    if(r.request().method()==='POST'){
      responses.push({method:'POST',status:r.status()});return;
    }
    const body=(async()=>{
      const wire=await r.text();assert(!wire.includes(KEY));
      responses.push({method:r.request().method(),status:r.status(),json:JSON.parse(wire)});
    })();
    void body.catch(()=>{});pending.push(body);
  };
  const control=async(action)=>{
    const response=await fetch(observer+'/settings/'+action,{method:'POST'});
    assert.equal(response.status,200);const state=await response.json();
    assert.equal(state.action,action);assert.deepEqual(state.failures,[]);return state;
  };
  const loaded=async(action)=>{
    await control('begin');readScopes++;
    let bodyFailed=false;
    try{await action();}
    catch(error){bodyFailed=true;throw error;}
    finally{try{await control('end');}catch(error){if(!bodyFailed)throw error;}}
  };
  try{
    context=await browser.newContext();deadline=setTimeout(()=>void browser.close().catch(remember),80000);
    context.on('request',r=>requests.push({path:new URL(r.url()).pathname,method:r.method(),url:r.url()}));
    context.on('response',collect);
    const page=await context.newPage();page.on('pageerror',e=>errors.push(e.message));page.on('console',m=>messages.push(m.text()));
    await page.goto(origin+'/login.html');await page.evaluate(()=>TraceAuth.ready);
    await expect(page.locator('#login-submit')).toBeEnabled();
    await page.locator('#username').fill('fixture');await page.locator('#password').fill('fixture-only-password');
    await page.locator('#login-submit').click();await page.waitForURL('**/dns_frontend.html');await page.waitForLoadState('load');
    await loaded(async()=>{
      await page.goto(origin+'/dns_frontend.html#settings-ai');await expect(page.locator('#aiSettingsStatus')).toContainText('Loaded');
    });
    await page.locator('#aiProvider').selectOption('openai_compatible');await page.locator('#aiEnabled').check();
    await page.locator('#aiEndpointPolicy').selectOption('loopback');await page.locator('#aiTokenLimitField').selectOption('max_tokens');
    await page.locator('#aiBaseURL').fill(endpoint);await page.locator('#aiModel').fill('requested/alias');await page.locator('#aiApiKey').fill(KEY);
    await control('begin');
    let primary;
    try{
      await page.locator('#saveAISettings').click();
      await expect(page.locator('#aiSettingsStatus')).toContainText('Save outcome unknown');
      await expect(page.locator('#aiSettingsStatus')).not.toContainText('Saved local settings');
      await expect(page.locator('#aiApiKey')).toHaveValue('');
    }catch(error){primary=error;throw error;}
    finally{try{await control('end');}catch(error){if(!primary)throw error;}}
    await Promise.all(pending);
    const posted=responses.filter(r=>r.method==='POST');assert.equal(posted.length,1);
    assert.equal(posted[0].status,503);
    assert.equal(requests.filter(r=>r.path==='/ai/settings'&&r.method==='POST').length,1);
    assert.equal(requests.filter(r=>r.path==='/ai/jobs'&&r.method==='POST').length,0);
    assert(!requests.some(r=>r.url.startsWith(endpoint)));assert.deepEqual(errors,[]);
    const exposed=await page.evaluate(()=>JSON.stringify({text:document.body.innerText,local:Object.entries(localStorage),session:Object.entries(sessionStorage),url:location.href,
      attrs:[...document.querySelectorAll('*')].flatMap(n=>[...n.attributes].map(a=>a.value))}));
    assert(!exposed.includes(KEY));assert(messages.every(m=>!m.includes(KEY)));assert(requests.every(r=>!r.url.includes(KEY)));
    const state=await (await fetch(observer)).json();
    assert.equal(state.revision,1);assert.equal(state.compatible_calls,0);assert.equal(state.native_calls,0);assert.equal(state.jobs,0);
    assert.deepEqual(state.response,{status:503,code:'privacy_unavailable',receipt_absent:true,key_absent:true});
  }catch(error){remember(error);}
  finally{
    observing=false;
    try{if(context)context.removeListener('response',collect);}catch(error){remember(error);}
    try{for(const item of await Promise.allSettled(pending))if(item.status==='rejected')remember(item.reason);}catch(error){remember(error);}
    clearTimeout(deadline);
    try{if(context){await context.close();contextClosed=true;}}catch(error){remember(error);}
    try{await browser.close();browserClosed=true;}catch(error){remember(error);}
  }
  if(failed)throw failure;
  assert(contextClosed&&browserClosed);
  fs.writeFileSync(path.join(output,'refusal.json'),JSON.stringify({scope:'native-strict-refusal-controlled-clock-pause',phase,
    settings_gets:requests.filter(r=>r.path==='/ai/settings'&&r.method==='GET').length,read_scopes:readScopes,
    settings_posts:requests.filter(r=>r.path==='/ai/settings'&&r.method==='POST').length,
    page_errors:errors,context_closed:contextClosed,browser_closed:browserClosed},null,2));
})().catch(error=>{console.error(error);process.exitCode=1;});
