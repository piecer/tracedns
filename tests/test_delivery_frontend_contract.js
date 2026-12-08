// Canonical contract gate imports the shipped factory, not a copied parser.
const fs = require('node:fs');
const assert = require('node:assert/strict');
const health = require('../delivery_health.js');
class Element {
  constructor() { this.textContent = ''; this.children = []; }
  appendChild(child) { this.children.push(child); }
  replaceChildren(fragment) { this.children = fragment.children; }
}
const elements = Object.fromEntries(['deliveryHealth','deliveryStatus','deliveryDetails','deliveryChecked'].map(id => [id, new Element()]));
const context = {TextDecoder, AbortController, Response, setTimeout, clearTimeout, performance,
  document:{getElementById:id => elements[id], createDocumentFragment:() => new Element(),
    createElement:() => new Element(), addEventListener:() => {}},
  window:{TraceAuth:{}, addEventListener:() => {}}};
const healthTest = {...health, ...health.install(context)};
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
(async () => {
  for(const data of input.valid) {
    const h = await healthTest.readHealth(new Response(JSON.stringify(data)), new AbortController().signal);
    healthTest.render(h);
    assert(elements.deliveryDetails.children.length <= 13);
    assert(!elements.deliveryDetails.children.some(el => el.textContent.includes('PRIVATE-CANARY')));
  }
  for(const data of input.invalid) {
    await assert.rejects(healthTest.readHealth(new Response(JSON.stringify(data)), new AbortController().signal));
  }
  // Signed-64 maximum is legal on the wire but cannot be shown rounded in JS.
  const text = JSON.stringify(input.valid[0]).replace('"missed_total":0', '"missed_total":9223372036854775807');
  const h = await healthTest.readHealth(new Response(text), new AbortController().signal);
  healthTest.render(h);
  const rendered = elements.deliveryDetails.children.map(el => el.textContent).join('\n');
  assert(rendered.includes('precision unavailable'));
  assert(rendered.includes('lower bound'));
  assert(!rendered.includes('9223372036854776000'));
  console.log(JSON.stringify({valid:input.valid.length, invalid:input.invalid.length, precision:true}));
})().catch(e => { console.error(e); process.exitCode = 1; });
