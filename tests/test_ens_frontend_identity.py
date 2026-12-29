from test_dht_frontend import run_js


def test_domain_config_identity_preserves_ens_text_key_case():
    run_js([], r"""
const {domainConfigIdentity} = require('./ui_target_identity.js');
assert.notStrictEqual(
  domainConfigIdentity({name: 'example.eth', type: 'ENS', ens_text_key: 'Host'}),
  domainConfigIdentity({name: 'example.eth.', type: 'ENS', ens_text_key: 'host'}),
);
""")


def test_domain_removal_selects_only_exact_ens_and_sns_storage_names():
    run_js(['canManageDomainAnalysis', 'removeDomainsFromConfig'], r"""
const {domainConfigIdentity, domainStorageName} = require('./ui_target_identity.js');
const name = 'Same.test', dns = {name, type:'A'};
const ens = {name, type:'ENS', ens_text_key:'Host'};
const lower = {...ens, ens_text_key:'host'};
const node = '0x'+'Ab'.repeat(32), resolver = '0x'+'Cd'.repeat(20);
const pinned = {...ens, name:name+'.', ens_node:node, ens_resolver:resolver};
const sns = {...ens, type:'SNS'};
const domains = [dns, ens, lower, pinned, sns];
const domainAnalysisRevision = 7;
const removableAnalysisTargets = ()=>new Set([...domains.map(domainStorageName), 'missing.test']);
let domainAnalysisManageMode = true, domainAnalysisManageEpoch = 1, domainAnalysisRemovalPending = false;
const window = {confirm:()=>true, TraceAuth:{user:{role:'operator'}}};
const viewFeedbackOwner = ()=>null, feedbackCurrent = ()=>true, feedbackFailure = ()=>{};
const clearDomainAnalysisDetail = ()=>{}, refreshDomainAnalysis = async()=>{};
const setDomainRemoveStatus = ()=>{}, getDomainAnalysisSelectionSet = ()=>new Set();
const posts = [];
async function fetch(url, options){
  if(options.method !== 'POST') return {ok:true, json:async()=>({domains, revision:7})};
  const config = JSON.parse(options.body);
  posts.push(config);
  return {ok:true, json:async()=>({config, status:'ok', revision:8})};
}
(async()=>{
  assert.equal(await removeDomainsFromConfig([name]), true);
  assert.deepEqual(posts.pop(), {domains:[ens, lower, pinned, sns], revision:7});
  assert.equal(await removeDomainsFromConfig([
    `${name} [ENS:Host node:${node} resolver:${resolver}]`, `${name} [SNS:Host]`
  ]), true);
  assert.deepEqual(posts.pop(), {domains:[dns, ens, lower], revision:7});
  assert.equal(domainStorageName({name, type:'ENS'}), `${name} [ENS:ipv6]`);
  assert.equal(domainStorageName({name, type:'SNS'}), `${name} [SNS:TXT]`);
  const selected = `${name} [ENS:Host]`;
  assert.equal(await removeDomainsFromConfig([selected]), true);
  assert.deepEqual(posts.pop(), {domains:[dns, lower, pinned, sns], revision:7});
  assert.equal(await removeDomainsFromConfig([selected, 'missing.test']), false);
  domains.push({name:selected+'.', type:'A'});
  assert.equal(await removeDomainsFromConfig([selected]), false);
  assert.deepEqual(posts, []);
})().catch(error=>{console.error(error); process.exitCode=1;});
""")


def test_managed_ips_exclude_raw_ens_and_sns_text():
    run_js(['managedIpsForResult'], r"""
for(const type of ['ENS', 'SNS']){
  const record = {type, values:['0xdeadbeef', '192.0.2.2']};
  assert.deepEqual(managedIpsForResult(record), []);
  record.decoded_ips = ['192.0.2.1'];
  assert.deepEqual(managedIpsForResult(record), ['192.0.2.1']);
  assert.deepEqual(managedIpsForResult({...record, type:'MIXED', record_types:[type, 'A']}), ['192.0.2.1']);
}
""")
