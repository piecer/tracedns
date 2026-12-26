const {test:nodeTest}=require('node:test');
const test=(name,fn)=>nodeTest(name,{timeout:1500},fn);
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const path=require('node:path');
const ID='a'.repeat(32);
const flush=async()=>{for(let i=0;i<30;i++) await Promise.resolve();};
function data(status='running', extra={}) {
  const done=status==='completed';
  return {job_id:ID,status,reason:null,remaining_ms:done?0:20000,
    counts:{requested:1,eligible:1,budget:200,selected:1,attempted:1,completed:done?1:0,pending:done?0:1,failed:0,omitted:0,skipped:0,running:done?0:1},
    reports:done?{'8.8.8.8':{malicious:0,suspicious:0}}:{},errors:{},
    timings:{elapsed_ms:1,lookup_ms:1,cache_wait_ms:0,inflight_wait_ms:0,flush_ms:0},
    cancellation_requested:false,cancellation_complete:false,...extra};
}
function result(extra={}) {
  return {domain_object:{name:'test.example',type:'A'},include_vt:true,ip_rows:[{ip:'8.8.8.8',vt:null}],
    decoder_candidates:[],vt_plan:{version:1,status:'ready',ips:['8.8.8.8'],candidates:[],budget:200,workers:8},...extra};
}
function harness(){
  let now=0, serial=0, live=true;
  const timers=new Map(), calls=[], pending=[], publications=[], node={textContent:''};
  const context={console, AbortController, DOMException, performance:{now:()=>now},
    setTimeout:(fn,ms)=>{timers.set(++serial,{fn,at:now+ms});return serial;},clearTimeout:id=>timers.delete(id),
    document:{getElementById:()=>node},window:{}};
  context.window=context;
  context.fetch=(url,options={})=>{
    calls.push({url,options});
    if(url.endsWith('/cancel')) return Promise.resolve({ok:true,json:async()=>({})});
    return new Promise(resolve=>pending.push({resolve:data=>resolve({ok:true,json:async()=>data})}));
  };
  context.TraceAuth={accessInvalidated:false,readJSON:async(url,options)=>{
    const response=await context.fetch(url,options);return response.json();
  }};
  vm.createContext(context);
  vm.runInContext(fs.readFileSync(path.join(__dirname,'../domain_verify_vt.js'),'utf8'),context);
  assert.equal(calls.length,0,'module load is definition-only');
  assert.equal(timers.size,0,'module load creates no timers');
  const api=context.TraceDomainVerifyVT;
  return {api,context,calls,pending,publications,node,timers,
    run:r=>api.run(r,{current:()=>live,onUpdate:value=>publications.push(value)}),
    stale:()=>{live=false;},
    advance:async ms=>{now+=ms;for(const [id,t] of [...timers])if(t.at<=now){timers.delete(id);t.fn();}await flush();}};
}

test('addresses outside the plan and empty cohorts are excluded, not pending',async()=>{
  const h=harness(),r=result({decoder_candidates:[{ip_count:1}]});
  r.ip_rows.push({ip:'192.0.2.9',role:'resolved',vt:null});
  r.vt_plan.candidates=[{index:0,ips:[],ip_count:0}];
  const done=h.run(r);await flush();
  assert.equal(r.ip_rows[0].vt_status,'pending');
  assert.equal(r.ip_rows[1].vt_status,'excluded');
  assert.equal(r.decoder_candidates[0].vt_status,'excluded');
  h.pending[0].resolve(data('completed'));await done;
  assert.equal(r.ip_rows[1].vt_status,'excluded');
  assert.equal(r.decoder_candidates[0].vt_status,'excluded');
  assert.equal(r.decoder_candidates[0].anomaly_score,null);
});

test('completed create patches original result and genuine zero VT in place',async()=>{
  const h=harness(), r=result(), rows=r.ip_rows, domain=r.domain_object;
  const done=h.run(r); await flush();
  assert.match(h.node.textContent,/pending/);
  assert.deepEqual(JSON.parse(h.calls[0].options.body),{ips:['8.8.8.8'],budget:200,workers:8});
  h.pending[0].resolve(data('completed')); await done;
  assert.equal(h.publications[0],r);assert.equal(r.ip_rows,rows);assert.equal(r.domain_object,domain);
  assert.equal(r.ip_rows[0].vt.malicious,0);assert.match(h.node.textContent,/completed/);
});

test('retirement keeps create acknowledgement alive and cancels late ID exactly once',async()=>{
  const h=harness(),r=result(), done=h.run(r); await flush();
  const signal=h.calls[0].options.signal;
  const updates=h.publications.length;
  h.api.retire(); h.api.retire();
  assert.equal(signal.aborted,false);
  h.pending[0].resolve(data());await done;await flush();
  assert.equal(h.calls.filter(c=>c.url.endsWith('/cancel')).length,1);
  assert.equal(h.calls.at(-1).url,`/domain-precheck/vt-jobs/${ID}/cancel`);
  assert.equal(h.publications.length,updates); assert.equal(h.node.textContent,'');
});

for(const mode of ['body', 'body-cancel-reject', 'body-cancel-hang', 'fetch-reject', 'fetch-hang']){
  test(`cancel disposes its transport within deadline without retry: ${mode}`,async()=>{
    const h=harness(), fetch=h.context.fetch;
    let signal, lateResponse;
    h.context.fetch=(url,options)=>{
      if(!url.endsWith('/cancel')) return fetch(url,options);
      h.calls.push({url,options});signal=options.signal;
      if(mode==='fetch-reject') return Promise.reject(new Error('transport rejected'));
      if(mode==='fetch-hang') return new Promise(resolve=>{lateResponse=resolve;});
      return Promise.resolve({ok:true,body:{cancel:()=>mode==='body-cancel-reject'
        ? Promise.reject(new Error('cannot cancel body'))
        : mode==='body-cancel-hang' ? new Promise(()=>{}) : Promise.resolve()}});
    };
    const r=result(), done=h.run(r);await flush();
    const createSignal=h.calls[0].options.signal;
    h.api.retire();h.api.retire();
    assert.equal(createSignal.aborted,false,'retirement must not abort the create ACK');
    h.pending[0].resolve(data());await done;await flush();
    const updates=h.publications.length;
    assert.ok(signal,'late create ID must receive its one best-effort cancellation');
    if(mode==='fetch-hang'){
      await h.advance(4999);assert.equal(signal.aborted,false);
      await h.advance(1);
    } else await h.advance(5000);
    assert.equal(signal.aborted,true,'settling cleanup must also dispose its actual fetch signal');
    assert.equal(h.timers.size,0,'cleanup must not retain a deadline or await hanging disposal');
    lateResponse?.({ok:true});await flush();
    await h.advance(30000);h.api.retire();
    assert.equal(h.calls.length,2,'one create, one cancel, no POST retry or stale GET');
    assert.equal(h.publications.length,updates);
    assert.equal(r.vt.status,'pending');assert.equal(h.node.textContent,'');
  });
}

test('single sequential poll uses bounded readJSON and cannot publish after retirement',async()=>{
  const h=harness(),r=result();let reads=0;
  const read=h.context.TraceAuth.readJSON;
  h.context.TraceAuth.readJSON=(url,options)=>{if(options.method==='GET'){reads++;assert.ok(options.timeoutMs<=5000);}return read(url,options);};
  const done=h.run(r);await flush();h.pending[0].resolve(data());await flush();
  await h.advance(499);assert.equal(reads,0);
  await h.advance(1);assert.equal(reads,1);
  await h.advance(1000);assert.equal(reads,1,'no concurrent polls');
  const updates=h.publications.length;
  h.api.retire();h.pending[1].resolve(data('completed'));await done;await flush();
  assert.equal(h.publications.length,updates);
  assert.equal(r.ip_rows[0].vt,null);assert.equal(h.calls.filter(c=>c.url.endsWith('/cancel')).length,1);
});

test('server remaining time bounds stalled poll body without erasing DNS facts',async()=>{
  const h=harness(),r=result();const done=h.run(r);await flush();
  h.pending[0].resolve(data('running',{remaining_ms:600}));await flush();
  await h.advance(500);assert.equal(h.calls.length,2);
  await h.advance(2100);await done;
  assert.match(h.node.textContent,/unavailable|partial/);
  assert.equal(r.domain_object.name,'test.example');assert.equal(r.ip_rows[0].vt,null);
  assert.equal(h.calls.filter(c=>c.url.endsWith('/cancel')).length,1);
  await h.advance(30000);assert.equal(h.calls.length,3);
});

test('create acknowledgement timeout is bounded without retry; late ID is cancelled',async()=>{
  const h=harness();const done=h.run(result());await flush();
  await h.advance(5000);await done;
  assert.match(h.node.textContent,/unavailable/);assert.equal(h.calls.length,1);
  h.pending[0].resolve(data());await flush();
  assert.equal(h.calls.filter(c=>c.url.endsWith('/cancel')).length,1);
});

test('malformed IDs never become GET or cancel paths and missing plans never create',async()=>{
  for(const id of ['../admin','A'.repeat(32),'a'.repeat(31),'a'.repeat(33),[ID]]){
    const h=harness();const done=h.run(result());await flush();
    h.pending[0].resolve(data('running',{job_id:id}));await flush();
    assert.equal(h.calls.length,1);assert.match(h.node.textContent,/unavailable/);await done;
  }
  const h=harness();await h.run(result({vt_plan:undefined}));assert.equal(h.calls.length,0);
});

module.exports={harness,result,data,flush,ID};

test('disabled modes admit no VT request',async()=>{
  for(const fields of [{include_vt:false},{selected_type:'DHT'},{selected_type:'RPC'}]){
    const h=harness();const done=h.run(result(fields));await flush();assert.equal(h.calls.length,0);await done;assert.match(h.node.textContent,/disabled/);
  }
});
test('invalid plans admit no VT request',async()=>{
  for(const changes of [{version:2},{budget:-1},{workers:33},{ips:['08.8.8.8']},{ips:Array(5001).fill('8.8.8.8')},{candidates:[{index:0,ips:null,ip_count:1}]}]){
    const h=harness(),r=result();Object.assign(r.vt_plan,changes);
    const done=h.run(r);await flush();assert.equal(h.calls.length,0);await done;assert.match(h.node.textContent,/unavailable/);
    assert.equal(r.domain_object.name,'test.example');
  }
});

test('a decoder absent from the full plan remains unknown, never clean',async()=>{
  const h=harness(),r=result({decoder_candidates:[{name:'unmapped',anomaly_score:0,vt_summary:{malicious_total:0}}]});
  const done=h.run(r);await flush();h.pending[0].resolve(data('completed'));await done;
  assert.equal(r.decoder_candidates[0].vt_summary,null);
  assert.equal(r.decoder_candidates[0].anomaly_score,null);
  assert.equal(r.decoder_candidates[0].vt_status,'unavailable');
});

test('pending and wholly failed candidates never publish a clean zero summary',async()=>{
  const h=harness(),r=result({decoder_candidates:[{name:'test',ip_count:1,sample_ips:['1.1.1.1'],anomaly_score:0,vt_summary:null}]});
  r.vt_plan.candidates=[{index:0,ips:['8.8.8.8'],ip_count:1}];
  const done=h.run(r);await flush();
  assert.equal(r.decoder_candidates[0].vt_status,'pending');
  assert.equal(r.decoder_candidates[0].anomaly_score,null);
  h.pending[0].resolve(data('partial',{counts:{...data().counts,completed:0,pending:0,failed:1,running:0},remaining_ms:0}));await done;
  assert.equal(r.decoder_candidates[0].vt_status,'unavailable');
  assert.equal(r.decoder_candidates[0].vt_summary,null);
  assert.match(h.node.textContent,/failed 1/);
});

test('partial coverage keeps genuine reports but never labels missing data clean',async()=>{
  const h=harness(),r=result({decoder_candidates:[{name:'test',ip_count:3,sample_ips:['9.9.9.9']}]});
  r.vt_plan.candidates=[{index:0,ips:['8.8.8.8','1.1.1.1','8.8.8.8'],ip_count:3}];
  const done=h.run(r);await flush();
  h.pending[0].resolve(data('partial',{reports:{'8.8.8.8':{malicious:0,suspicious:0}},remaining_ms:0}));await done;
  const candidate=r.decoder_candidates[0];
  assert.equal(candidate.vt_status,'partial');assert.equal(candidate.vt_summary.malicious_total,0);
  assert.equal(candidate.vt_summary.completed,2);assert.equal(candidate.vt_summary.total,3);
});

if(process.env.TRACEDNS_VT_PARITY) nodeTest('candidate full-plan duplicate-cohort scores match actual Python _calc_anomaly', {timeout:10000}, async()=>{
  const fixtures=JSON.parse(fs.readFileSync(process.env.TRACEDNS_VT_PARITY,'utf8'));
  for(const fixture of fixtures){
    const h=harness(),r=result({decoder_candidates:[{name:'other'}, {name:'full-plan',ip_count:fixture.ips.length,sample_ips:['9.9.9.9']}]});
    r.vt_plan.ips=Object.keys(fixture.reports);
    r.vt_plan.candidates=[{index:1,ips:fixture.ips,ip_count:fixture.ips.length}];
    const candidates=r.decoder_candidates,candidate=candidates[1], sample=candidate.sample_ips;
    const done=h.run(r);await flush();
    h.pending[0].resolve(data('completed',{reports:fixture.reports}));await done;
    assert.equal(r.decoder_candidates,candidates);assert.equal(candidate.sample_ips,sample);
    assert.equal(candidate.anomaly_score,fixture.score,JSON.stringify(fixture));
    for(const [key,value] of Object.entries(fixture.signals)) assert.deepEqual(JSON.parse(JSON.stringify(candidate.vt_summary[key])),value,`${key}: ${fixture.ips.length}`);
  }
});
