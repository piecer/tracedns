'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const vm=require('node:vm');
const asset=path.resolve(__dirname,'../static/relationship_graph.js');

test('classic graph script defines only a factory without a DOM, renderer or network',()=>{
  assert.ok(fs.existsSync(asset),'missing graph module');
  const context=vm.createContext({window:{}});
  vm.runInContext(fs.readFileSync(asset,'utf8'),context);
  assert.deepEqual(Object.keys(context.window),['TraceRelationshipGraph']);
  assert.equal(typeof context.window.TraceRelationshipGraph.create,'function');
});

function fixture(cache){
  const instances=[];
  const root={textContent:'',appendChild(node){ this.textContent+=node.textContent; }}, details={textContent:''};
  const state={cache,instances,root,details};
  const document={getElementById:id=>({ipRelGraph:root,ipRelGraphDetails:details})[id],
    createElement:()=>({style:{}})};
  state.library=options=>{
    const handlers={};
    const cy={options, destroyed:0, resized:0, fits:[], handlers,
      on(name,type,fn){ assert.equal(name,'tap'); handlers[type]=fn; },
      resize(){ this.resized++; }, fit(...args){ this.fits.push(args); },
      destroy(){ this.destroyed++; },
      tap(type,data){ handlers[type]({target:{data:()=>data}}); }
    };
    instances.push(cy);
    return cy;
  };
  const graph=require(asset).create({document,getCache:()=>state.cache,getCytoscape:()=>state.library,
    onInstance:(instance,signature)=>{ state.cy=instance; state.signature=signature; }});
  assert.equal(instances.length,0);
  return Object.assign(state,graph);
}
const a='192.0.2.1', b='192.0.2.2', c='192.0.2.3';
function snapshot(label='US'){
  return {min_score:40,clusters:[{ips:[a,b]}],ip_features:{[a]:{country:label,asn:123,malicious:2}},
    pairs:[{a,b:c,score:99}], graph:{nodes:[{id:b},{id:a,label:'first',degree:6},{id:c}],
      edges:[{source:a,target:b,score:10,same_cluster:true,evidence:[{label}]},
             {source:b,target:c,score:100,same_cluster:false}],total_pair_count:7}};
}

test('server node order, strengths, evidence and visual encodings take precedence over pairs',()=>{
  const f=fixture(snapshot('<label>')), before=JSON.stringify(f.cache);
  f.render();
  const {elements,layout,container}=f.cy.options;
  assert.equal(container,f.root); assert.equal(layout.name,'cose');
  const [second,first,third,weak,strong]=elements.map(e=>e.data);
  assert.deepEqual([second.id,first.id,third.id],[b,a,c]);
  assert.equal(first.label,'first'); assert.equal(first.degree,6);
  assert.ok(Math.abs(first.node_size-31.2)<1e-9);
  assert.equal(first.color,'hsl(0, 70%, 25%)'); assert.equal(third.color,'#5e7891');
  assert.deepEqual([weak.source,weak.target,weak.score,weak.edge_style,weak.edge_opacity],[a,b,10,'dashed',0.86]);
  assert.deepEqual([strong.edge_style,strong.edge_color,strong.same_cluster],['solid','#9bb0c4',0]);
  assert.match(f.details.textContent,/3\/400 nodes, 2\/7 edges/);
  f.cy.tap('node',first);
  const node=JSON.parse(f.details.textContent);
  assert.deepEqual([node.type,node.ip,node.country,node.asn,node.malicious,node.degree],['ip',a,'<label>',123,2,6]);
  f.cy.tap('edge',weak);
  assert.deepEqual(JSON.parse(f.details.textContent),{type:'pair',a,b,score:10,same_cluster:true,evidence:[{label:'<label>'}]});
  assert.equal(JSON.stringify(f.cache),before);
});

test('legacy selection sorts by score and endpoints, drops self links, keeps the original list',()=>{
  const pairs=[{a:c,b:a,score:30},{a,b:c,score:30},{a:b,b:a,score:31},null,{a,b:a,score:100}];
  const f=fixture({pairs,clusters:[{ips:[a,b]}]}), saved=JSON.stringify(pairs);
  f.render();
  const data=f.cy.options.elements.map(e=>e.data);
  assert.deepEqual(data.slice(3).map(e=>[e.source,e.target,e.same_cluster]),[[b,a,1],[a,c,0],[c,a,0]]);
  assert.deepEqual(data.slice(0,3).map(n=>[n.id,n.degree]),[[b,1],[a,3],[c,2]]);
  assert.equal(JSON.stringify(pairs),saved);
});

function network(n,m,server){
  const ids=Array.from({length:n},(_,i)=>`192.0.${Math.floor(i/250)}.${i%250+1}`);
  const pairs=[];
  for(let i=0;i<n && pairs.length<m;i++){
    for(let j=i+1;j<n && pairs.length<m;j++) pairs.push({a:ids[i],b:ids[j],score:100-pairs.length/100});
  }
  assert.equal(pairs.length,m);
  return server ? {graph:{nodes:ids.map(id=>({id})),edges:pairs.map(({a,b,score})=>({source:a,target:b,score})),total_pair_count:m}} : {pairs};
}
for(const server of [false,true]){
  test(`${server?'server':'legacy'} layout thresholds and render caps are inclusive`,()=>{
    for(const [n,m,vertices,edges,layout] of [[180,300,180,300,'cose'],[181,300,181,300,'grid'],
      [180,301,180,301,'grid'],[400,600,400,600,'grid'],[401,602,400,600,'grid']]){
      const f=fixture(network(n,m,server));f.render();
      const data=f.cy.options.elements.map(e=>e.data);
      const ids=new Set(data.filter(e=>!e.source).map(e=>e.id));
      assert.equal(ids.size,vertices); assert.equal(data.length,vertices+edges);
      assert.ok(data.slice(vertices).every(e=>ids.has(e.source) && ids.has(e.target)));
      assert.equal(f.cy.options.layout.name,layout);
      if(m>edges) assert.match(f.details.textContent,/400\/400 nodes, 600\/602 edges/);
    }
  });
}

test('an explicit zero threshold applies to server and legacy edges without changing the absent default',()=>{
  for(const server of [true,false]){
    const cache=server ? snapshot() : {pairs:[{a,b,score:10}]};
    delete cache.min_score;
    const f=fixture(cache);
    const firstEdge=()=>f.cy.options.elements.find(e=>e.data.source).data;
    f.render();
    assert.match(f.details.textContent,/MinScore: 40/);
    assert.equal(firstEdge().edge_style,'dashed');
    f.cache={...cache,min_score:0};
    f.render();
    assert.match(f.details.textContent,/MinScore: 0/);
    assert.equal(firstEdge().edge_style,'solid');
  }
});

test('same result reuses the canvas, but identical topology from a new result replaces ownership',()=>{
  const f=fixture(snapshot()); f.render();
  const first=f.cy;
  f.render();
  assert.equal(f.instances.length,1); assert.equal(first.resized,1); assert.deepEqual(first.fits,[[undefined,30]]);
  f.cache=snapshot('KR'); f.render();
  const second=f.cy;
  assert.notEqual(second,first); assert.equal(first.destroyed,1);
  second.tap('node',second.options.elements[1].data);
  const text=f.details.textContent;
  assert.equal(JSON.parse(text).country,'KR');
  first.tap('edge',first.options.elements[3].data); assert.equal(f.details.textContent,text);
  f.clear(); f.clear();
  assert.equal(second.destroyed,1); assert.equal(f.cy,null); assert.equal(f.signature,'');
  second.tap('node',second.options.elements[1].data);
  assert.equal(f.details.textContent,''); assert.equal(f.root.textContent,'');
});

test('no data, no edges and missing Cytoscape are distinct, and a late library recovers',()=>{
  const f=fixture(null);f.render(); assert.match(f.root.textContent,/Run Relationships first/);
  f.cache={pairs:[{a,b,score:30}],graph:{nodes:[],edges:[]}};
  f.render(); assert.match(f.details.textContent,/No graphable pairs/);assert.equal(f.instances.length,0);
  const library=f.library;
  f.library=undefined; f.cache=snapshot(); f.render(); assert.match(f.root.textContent,/Cytoscape not available/);
  f.library=library; f.render();assert.equal(f.instances.length,1);
  f.library=null; f.render();assert.equal(f.instances[0].destroyed,1);assert.equal(f.details.textContent,'');
});
