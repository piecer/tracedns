"""Execute shipped frontend helpers in Node; no DHT/external network traffic."""
import json
import pathlib
import re
import subprocess


ROOT = pathlib.Path(__file__).resolve().parents[1]


def run_js(names, assertions, *, snapshot=None):
    source = (ROOT / "dns_frontend.js").read_text() if names else ''
    functions = []
    for name in names:
        match = re.search(r"^(?:async )?function " + name + r"\([^\n]*\)\{[\s\S]*?^\}", source, re.M)
        assert match, f"Missing shipped helper: {name}"
        functions.append(match.group())
    script = "const assert = require('node:assert/strict');\n" + "\n".join(functions) + "\n" + assertions
    payload = None
    if snapshot is not None:
        from http_api.read_source import build_read_views
        current = {'label': {snapshot['type']: snapshot}}
        payload = json.dumps(build_read_views((current, {}, []))['results']['results_agg']['label'])
    result = subprocess.run(["node", "-e", script], input=payload, cwd=ROOT, text=True, capture_output=True, timeout=20)
    assert result.returncode == 0, result.stdout + result.stderr


def test_dht_identity_and_inputs_preserve_label_and_exact_key():
    run_js(["parseJsonObjectInput", "parseDhtInputs"], r"""
const {domainConfigIdentity} = require('./ui_target_identity.js');
const key = 'AB'.repeat(32);
const target = {name:'Research label.', type:'DHT', dht_public_key:key};
assert.equal(domainConfigIdentity(target), 'research label.|DHT|' + key.toLowerCase());
assert.notEqual(domainConfigIdentity(target), domainConfigIdentity({...target, dht_public_key:'cd'.repeat(32)}));
assert.equal(domainConfigIdentity({name:'EXAMPLE.test.', type:'A'}), 'example.test');
assert.deepEqual(parseDhtInputs(key, ''), {ok:true, value:{dht_public_key:key}});
assert.deepEqual(parseDhtInputs(key, '{}'), {ok:true, value:{dht_public_key:key, dht_options:{}}});
for (const invalid of ['', 'aa'.repeat(31), 'aa'.repeat(33), 'G'.repeat(64), '0x'+key, ' '+key, key+'\n']) {
  assert.equal(parseDhtInputs(invalid, '').ok, false, JSON.stringify(invalid));
}
for (const invalid of ['[]', 'null', '42', '{bad}', '{"secret":"x"}', '{"__proto__":{}}']) {
  assert.equal(parseDhtInputs(key, invalid).ok, false, invalid);
}
const options = {duration:3,max_queries:12,timeout:1,rate:4,concurrency:2,max_nodes:20};
assert.deepEqual(parseDhtInputs(key, JSON.stringify(options)).value.dht_options, options);
""")


def test_dht_aggregation_preserves_decimal_strings_and_only_decoded_managed_ips():
    snapshot = {'type': 'DHT', 'values': ['signed-packet-not-an-IP'], 'decoded_ips': ['192.0.2.9'],
                'dht_public_key': 'ab' * 32, 'ts': 100,
                'dht_record': {'seq': '9223372036854775807', 'target': 'cd' * 20, 'signature_valid': True}}
    run_js(["managedIpsForResult"], r"""
const agg = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
assert.deepEqual(agg.dht_public_keys, ['ab'.repeat(32)]);
assert.deepEqual(agg.dht_targets, ['cd'.repeat(20)]);
assert.deepEqual(agg.dht_sequences, ['9223372036854775807']);
assert.deepEqual(managedIpsForResult(agg), ['192.0.2.9']);
assert.deepEqual(managedIpsForResult({type:'A',values:['192.0.2.1'],decoded_ips:[]}), ['192.0.2.1']);
assert.deepEqual(managedIpsForResult({type:'TXT',values:['txt'],decoded_ips:['192.0.2.2']}), ['192.0.2.2']);
""", snapshot=snapshot)


def test_dht_attempt_text_keeps_last_confirmed_and_reports_unknown_coverage():
    run_js(["formatLocalDateTime", "formatUnixTsLocal", "formatDhtSequence", "dhtEvidenceText"], r"""
const seq = '9223372036854775807';
const key = 'ab'.repeat(32), target = 'cd'.repeat(20), hash = 'ef'.repeat(32);
const info = {dht_public_keys:[key], dht_targets:[target], dht_sequences:[seq], decoded_ips:['192.0.2.9'],
  dht_record:{seq,target,value_sha256:hash,signature_valid:true,source_node:['8.8.8.8',6881]}};
for (const status of ['initial','updated','unchanged','no_verified_record','stale_only','same_seq_conflict','signed_dns_invalid','cancelled']) {
  const text = dhtEvidenceText(info, {status,observed_at:1700000000,seq:'0',coverage:{complete:false,queries:2}});
  assert(text.includes('Latest lookup attempt: '+status));
  assert(text.includes('Last-confirmed sequence: '+seq));
  assert(text.includes('Observed sequence: 0'));
  assert(text.includes(key) && text.includes(target) && text.includes(hash));
  assert(text.includes('Coverage: {"complete":false,"queries":2}'));
  assert(text.includes('not proof of absence or deletion'));
  assert(text.includes('not proof of actual C2 activity'));
  assert(text.includes('Storage node (unsigned observation, not signer/C2): ["8.8.8.8",6881]'));
}
const empty = dhtEvidenceText({}, {status:'no_verified_record'}, 'label [DHT:'+key+']');
assert(empty.includes(key));
assert(empty.includes('No last-confirmed record available'));
assert(empty.includes('Coverage: unknown'));
assert.equal(formatDhtSequence(9223372036854775807), 'unknown (expected decimal string)');
assert.equal(formatDhtSequence('0'), '0');
""")


def test_dht_storage_name_removal_is_key_specific():
    run_js(["canManageDomainAnalysis", "removeDomainsFromConfig"], r"""
const {domainConfigIdentity, domainStorageName} = require('./ui_target_identity.js');
let domainAnalysisManageMode = true, domainAnalysisManageEpoch = 1, domainAnalysisRemovalPending = false;
(async()=>{
  const first = {name:'Label.',type:'DHT',dht_public_key:'AB'.repeat(32)};
  const second = {...first,dht_public_key:'CD'.repeat(32)};
  const storage = 'Label. [DHT:'+'ab'.repeat(32)+']';
  global.domainAnalysisRevision = 4;
  global.removableAnalysisTargets = ()=>new Set([storage]);
  assert.equal(domainStorageName(first), storage);
  assert.equal(domainStorageName({name:'dns.test',type:'A'}), 'dns.test');
  let posted;
  global.window = {confirm:()=>true,TraceAuth:{user:{role:'operator'}}};
  global.viewFeedbackOwner = ()=>null;
  global.feedbackCurrent = ()=>true;
  global.feedbackFailure = ()=>{};
  global.clearDomainAnalysisDetail = ()=>{};
  global.fetch = async (_, options)=>({ok:true,json:async()=>{
    if(options?.method !== 'POST') return {domains:[first,second,'legacy.test'],revision:4};
    posted = JSON.parse(options.body); return {status:'ok',revision:posted.revision+1,config:{domains:[second,'legacy.test']}};
  }});
  global.setDomainRemoveStatus = ()=>{};
  global.getDomainAnalysisSelectionSet = ()=>new Set();
  global.refreshDomainAnalysis = global.refreshResults = global.refreshIPs = global.refreshValidIPs = async()=>{};
  global.loadCfg = ()=>{throw new Error('must not rebase settings draft');};
  assert.equal(await removeDomainsFromConfig([storage]), true);
  assert.deepEqual(posted, {domains:[second,'legacy.test'],revision:4});
})().catch(error=>{console.error(error);process.exitCode=1;});
""")
