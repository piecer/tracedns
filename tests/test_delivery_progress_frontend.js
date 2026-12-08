// Execute the shipped bounded stream parser and renderer on exact Python bytes.
const fs = require('node:fs');
const assert = require('node:assert/strict');
const health = require('../delivery_health.js');
class Element {
  constructor(){ this.textContent = ''; this.children = []; }
  appendChild(child){ this.children.push(child); }
  replaceChildren(fragment){ this.children = fragment.children; }
}
const elements = Object.fromEntries(['deliveryHealth','deliveryStatus','deliveryDetails','deliveryChecked'].map(id => [id,new Element()]));
const context = {TextDecoder, AbortController, Response, setTimeout, clearTimeout, performance,
  document:{getElementById:id => elements[id], createDocumentFragment:() => new Element(),
    createElement:() => new Element(), addEventListener:() => {}},
  window:{TraceAuth:{},addEventListener:() => {}}};
const healthTest = {...health, ...health.install(context)};
(async () => {
  const input = JSON.parse(fs.readFileSync(0,'utf8'));
  for(const item of input){
    let parsed;
    try { parsed = await healthTest.readHealth(new Response(item.wire),new AbortController().signal); }
    catch(error){ if(item.accept) throw error; continue; }
    assert(item.accept, 'accepted malformed wire');
    healthTest.render(parsed);
    const text = elements.deliveryStatus.textContent + '\n' + elements.deliveryDetails.children.map(e=>e.textContent).join('\n');
    for(const expected of item.contains || []) assert(text.includes(expected), `missing ${expected}: ${text}`);
    assert(!text.includes('PRIVATE-CANARY'));
    assert(elements.deliveryDetails.children.length <= 19);
  }
  console.log(JSON.stringify({cases:input.length}));
})().catch(e=>{console.error(e); process.exitCode=1;});
