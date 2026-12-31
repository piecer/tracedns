'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const asset = path.resolve(__dirname, '../static/relationship_map.js');

test('the map script only defines a factory; it does not start reads on load', () => {
  assert.ok(fs.existsSync(asset), 'missing relationship map module');
  const context = vm.createContext({window:{}});
  vm.runInContext(fs.readFileSync(asset, 'utf8'), context);
  assert.deepEqual(Object.keys(context.window), ['TraceRelationshipMap']);
  assert.equal(typeof context.window.TraceRelationshipMap.create, 'function');
});

function node(tag){
  return {
    tag, children:[], style:{}, attrs:{}, listeners:{},
    set innerHTML(text){ this.children=[]; this.html=text; },
    set textContent(text){ this.children=[]; this.text=text; },
    get textContent(){ return (this.text || '') + this.children.map(child=>child.textContent).join(''); },
    appendChild(child){ this.children.push(child); },
    setAttribute(name,value){ this.attrs[name]=String(value); },
    addEventListener(name,fn){ this.listeners[name]=fn; },
    getBoundingClientRect(){ return {width:720,height:540}; }
  };
}
const world = {features:[
  {geometry:{type:'Polygon', coordinates:[[[0,0],[90,0],[90,45],[0,0]]]}},
  {geometry:{type:'MultiPolygon', coordinates:[[[[0,0],[-90,-45],[0,0]]]]}}
]};
const countries = {US:[45,-90], KR:[0,0]};
const response = value => ({ok:true,json:async()=>value});
function fixture(readAsset){
  const el = {ipRelMap:node('div'), ipRelMapSummary:node('ul'), ipRelMapView:{hidden:false}};
  const document = {getElementById:id=>el[id], createElement:node, createElementNS:(_,tag)=>node(tag)};
  const selections=[];
  const cache = {
    country_summary:[{country:'kr',ip_count:1},{country:'US',ip_count:4,malicious_ips:1}],
    ip_features:{'192.0.2.1':{country:'us'}, '192.0.2.2':{country:'KR'}}
  };
  const map = require(asset).create({document, getCache:()=>cache, readAsset,
    isKeyboardActivation:event=>event.key===' ', onCountry:ips=>selections.push(ips)});
  return {map, cache, el, selections, svg:()=>el.ipRelMap.children[0]};
}

test('two renders share reads, draw the actual projection, and retire detached controls', async () => {
  const reads=[];
  const {map,cache,el,selections,svg}=fixture(async url=>{
    reads.push(url); return response(url==='/country_centroids.json'?countries:world);
  });
  const before=JSON.stringify(cache);
  assert.deepEqual(reads,[]);
  await Promise.all([map.render(),map.render()]);
  assert.deepEqual(reads,['/country_centroids.json','/world_countries_110m.geojson']);
  const original=svg();
  assert.equal(original.attrs.viewBox,'0 0 720 540');
  assert.deepEqual(original.children.find(n=>n.tag==='g').children.map(n=>n.attrs.d),[
    'M360.00 270.00 L540.00 270.00 L540.00 135.00 L360.00 270.00 Z',
    'M360.00 270.00 L180.00 405.00 L360.00 270.00 Z'
  ]);
  const [kr,us]=original.children.filter(n=>n.tag==='circle');
  assert.deepEqual([kr.attrs.r,us.attrs.r,us.attrs.cx,us.attrs.cy],['22','32','180','135']);
  assert.deepEqual([kr.attrs.fill,us.attrs.fill],['rgb(60,180,80)','rgb(100,150,80)']);
  assert.deepEqual(el.ipRelMapSummary.children.map(n=>n.text),['US: 4 IPs, 1 malicious (25%)','KR: 1 IPs, 0 malicious (0%)']);
  await map.render(); assert.equal(svg(),original);
  await us.listeners.click();
  kr.listeners.keydown({key:'Escape'});
  let prevented=false;
  kr.listeners.keydown({key:' ', preventDefault(){prevented=true;}});
  assert.equal(prevented,true);
  assert.deepEqual(selections,[['192.0.2.1'],['192.0.2.2']]);
  assert.equal(JSON.stringify(cache),before);
  map.invalidate(); await map.render(); assert.notEqual(svg(),original);
  await us.listeners.click();
  const previous=svg().children.find(n=>n.tag==='circle');
  map.clear(); assert.equal(svg(),undefined); assert.equal(el.ipRelMapSummary.children.length,0);
  await map.render(); await previous.listeners.click();
  assert.equal(reads.length,2); assert.equal(selections.length,2);
});

test('a same-result resize retires only the replaced SVG controls', async () => {
  const {map,el,svg,selections}=fixture(url=>response(url==='/country_centroids.json'?countries:world));
  await map.render();
  const old=svg().children.find(n=>n.tag==='circle');
  el.ipRelMap.getBoundingClientRect=()=>({width:960,height:600});
  await map.render();
  assert.equal(svg().attrs.viewBox,'0 0 960 600');
  await old.listeners.click();
  assert.deepEqual(selections,[]);
  await svg().children.find(n=>n.tag==='circle').listeners.click();
  assert.deepEqual(selections,[['192.0.2.2']]);
});

test('a cleared request never renders and a failed map asset can be retried', async () => {
  let release;
  const gate=new Promise(resolve=>{ release=resolve; });
  let centroids=0, shapes=0;
  const {map,el,svg}=fixture(url=>{
    if(url==='/country_centroids.json'){ centroids++; return gate; }
    if(++shapes===1) throw new Error('local fixture failure');
    return response(world);
  });
  const pending=map.render();
  map.clear(); release(response(countries)); await pending;
  assert.equal(svg(),undefined); assert.equal(shapes,0);
  await map.render(); assert.match(el.ipRelMap.textContent,/geojson not available/);
  await map.render(); assert.equal(svg().tag,'svg');
  assert.deepEqual([centroids,shapes],[1,2]);
});
