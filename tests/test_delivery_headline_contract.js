// Exercise the actual shipped renderer with an isolated document per sequence.
const fs = require('node:fs');
const assert = require('node:assert/strict');
const health = require('../delivery_health.js');
class Element {
  constructor() { this.textContent = ''; this.children = []; }
  appendChild(child) { this.children.push(child); }
  replaceChildren(fragment) { this.children = fragment.children; }
}
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const elements = Object.fromEntries(['deliveryHealth', 'deliveryStatus', 'deliveryWarnings', 'deliveryDetails', 'deliveryChecked'].map(id => [id, new Element()]));
const context = {TextDecoder, AbortController, Response, setTimeout, clearTimeout, performance,
  document: {getElementById: id => elements[id], createDocumentFragment: () => new Element(),
    createElement: () => new Element(), addEventListener: () => {}},
  window: {TraceAuth: {}, addEventListener: () => {}}};
const healthTest = {...health, ...health.install(context)};
for (const health of input.sequence) healthTest.render(healthTest.validate(health));
const headline = elements.deliveryStatus.textContent + ' ' + elements.deliveryWarnings.textContent;
for (const expected of input.contains) assert(headline.includes(expected), JSON.stringify({headline, expected}));
for (const unexpected of input.excludes || []) assert(!headline.includes(unexpected), JSON.stringify({headline, unexpected}));
assert(headline.length <= 600, 'live-region summary must remain bounded');
console.log(JSON.stringify({headline}));
