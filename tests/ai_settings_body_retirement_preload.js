'use strict';
// Deterministically hold one real response-body observation across retirement.
// UI requests, app responses, assertions and the original watchdog stay real.
const assert=require('node:assert/strict'), fs=require('node:fs'), path=require('node:path');
const {chromium}=require('@playwright/test');
assert.equal(path.resolve(process.argv[1]),path.join(__dirname,'ai_settings_application_browser.js'));
const output=process.env.AI_BODY_RETIREMENT_EVIDENCE;
const mode=process.env.AI_BODY_RETIREMENT_MODE;
assert(output && ['success','body-failure','primary-and-body','mixed-failure'].includes(mode));
const expectedBodies=mode==='mixed-failure'?2:1;
const events=[];
const state={mode,intercepted:0,body_started:0,initial_status_reads:0,settings_or_jobs:0,
  unhandled:0,target_closed_unhandled:false,context_closed:false,browser_closed:false};
function record(event){assert(events.length<32);events.push(event);}
function deferred(){let resolve;const promise=new Promise(r=>{resolve=r;});return {promise,resolve};}
const release=deferred(), started=deferred();
let released=false, closing=false, armed=false;
function releaseBody(reason){if(!released){released=true;record(reason);release.resolve();}}
process.on('unhandledRejection',error=>{
  // Keep the original failing exit, but allow the browser owner's cleanup to finish.
  state.unhandled++;
  if(typeof error?.message==='string' && error.message.includes('Target page, context or browser has been closed'))
    state.target_closed_unhandled=true;
  process.exitCode=1;
  console.error('UNHANDLED_RESPONSE_BODY');
});
process.once('exit',()=>fs.writeFileSync(output,JSON.stringify({...state,events},null,2)));
const launch=chromium.launch.bind(chromium);
chromium.launch=async(...args)=>{
  const browser=await launch(...args), newContext=browser.newContext.bind(browser), closeBrowser=browser.close.bind(browser);
  browser.close=async(...closeArgs)=>{
    try{return await closeBrowser(...closeArgs);}
    finally{state.browser_closed=true;record('browser-closed');}
  };
  browser.newContext=async(...contextArgs)=>{
    const context=await newContext(...contextArgs);
    const remove=context.removeListener.bind(context), close=context.close.bind(context), newPage=context.newPage.bind(context);
    context.on('request',request=>{
      if(/^\/ai\/(settings|jobs)(?:\/|$)/.test(new URL(request.url()).pathname))state.settings_or_jobs++;
    });
    function mark(response){
      if(new URL(response.url()).pathname!=='/ai/status')return;
      if(!armed){
        const text=response.text.bind(response);
        response.text=async()=>{const wire=await text();state.initial_status_reads++;return wire;};
        return;
      }
      if(state.intercepted>=expectedBodies)return;
      const index=++state.intercepted;
      const text=response.text.bind(response);
      response.text=async()=>{
        record('body-waiting');
        if(++state.body_started===expectedBodies)started.resolve();
        await release.promise;
        if(mode!=='success' && !(mode==='mixed-failure' && index===2)){
          record('controlled-body-failure');throw new Error('RESPONSE_BODY_CONTROL');
        }
        try{const wire=await text();record('native-body-read');return wire;}
        catch(error){record('native-body-failed');throw error;}
      };
    }
    context.on('response',mark);
    context.removeListener=(event,listener)=>{
      const result=remove(event,listener);
      if(event==='response' && listener!==mark && state.intercepted && !closing)
        releaseBody('observer-detached');
      return result;
    };
    context.close=async(...closeArgs)=>{
      closing=true;record('context-close-start');
      try{return await close(...closeArgs);}
      finally{state.context_closed=true;record('context-closed');releaseBody('closed-before-drain');}
    };
    context.newPage=async(...pageArgs)=>{
      const page=await newPage(...pageArgs), screenshot=page.screenshot.bind(page);
      page.screenshot=async(...screenArgs)=>{
        if(!armed){
          armed=true;record('late-observation-start');
          // An observer-only same-origin GET after the scenario's first drain.
          for(let index=0;index<expectedBodies;index++)
            await page.evaluate(async()=>{const response=await fetch('/ai/status');if(response.status!==200)throw Error('late status read');await response.text();});
          await started.promise;
        }
        const result=await screenshot(...screenArgs);
        if(mode==='primary-and-body'){record('primary-failure');throw new Error('PRIMARY_SCENARIO_CONTROL');}
        return result;
      };
      return page;
    };
    return context;
  };
  return browser;
};
