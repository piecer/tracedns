const {test, expect} = require('@playwright/test');
const {spawn} = require('node:child_process');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const {loginView} = require('./view-helpers');

async function start(root) {
  const env = {...process.env}; delete env.PYTHONPATH;
  const child = spawn(process.env.PYTHON || path.resolve('.venv/bin/python'),
    ['tests/e2e/rpc_server.py', root], {env, stdio:['ignore','pipe','pipe']});
  let errors = '';
  child.stderr.on('data', chunk=>{ errors = (errors+chunk).slice(-12000); });
  const exited = new Promise(resolve=>child.once('exit', (code, signal)=>resolve({code, signal})));
  let timer;
  try {
    const ready = await new Promise((resolve, reject)=>{
      let text = '';
      timer = setTimeout(()=>reject(new Error('RPC fixture startup timeout: '+errors)),15000);
      child.on('error', reject);
      child.stdout.on('data', chunk=>{
        text += chunk;
        for(const line of text.split('\n')) {
          try { const data=JSON.parse(line); if(data.port) resolve(data); } catch {}
        }
      });
      child.once('exit', ()=>reject(new Error('RPC fixture exited: '+errors)));
    });
    clearTimeout(timer);
    const origin = `http://127.0.0.1:${ready.port}`;
    await expect.poll(async()=>{
      try { return (await fetch(origin+'/login.html')).status; } catch { return 0; }
    }, {timeout:10000}).toBe(200);
    return {origin, child, exited, errors:()=>errors};
  } catch(error) {
    clearTimeout(timer);
    child.kill('SIGKILL'); await exited; throw error;
  }
}

async function stop(server) {
  server.child.kill('SIGTERM');
  let timer;
  const result = await Promise.race([server.exited,
    new Promise(resolve=>{timer=setTimeout(()=>{server.child.kill('SIGKILL');resolve({timeout:true});},10000);})]);
  clearTimeout(timer);
  await server.exited;
  expect(result, server.errors()).toEqual({code:0, signal:null});
}

test('ENS IPv4 watch: manually register independent names, rotate and retain last good', async ({page}) => {
  test.setTimeout(90000);
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'tracedns-ens-watch-'));
  const source = 'alpha.eth', control = 'bravo.eth';
  const nodes = new Map([
    ['f03ed2dad887771c484b749e449a053ba4de52bd0f259fc50f8ffd5c6c5f5aaf', source],
    ['8f18719481059432716a8e4f4ec42b21e4575b5072c84e0e5bc542a47d4f1822', control],
  ]);
  const values = new Map([[source, '0xef788651'], [control, '0xee798750']]);
  const errors = [], reads = [];
  page.on('pageerror', error => errors.push(error.message));
  const word = n => n.toString(16).padStart(64, '0');
  const rpc = http.createServer(async (req, res) => {
    try {
      let raw = '';
      for await (const chunk of req) raw += chunk;
      const {id, method, params} = JSON.parse(raw);
      let result = {web3_clientVersion:'fixture', eth_chainId:'0x1', eth_blockNumber:'0x1234'}[method];
      if(method === 'eth_call') {
        const data = params[0].data, name = nodes.get(data.slice(10,74));
        if(!name) throw Error('unexpected ENS node');
        if(data.startsWith('0x0178b8bf')) result = '0x' + '00'.repeat(12) + '12'.repeat(20);
        else {
          if(!data.startsWith('0x59d1d43c') || !data.endsWith(Buffer.from('Test_IP').toString('hex').padEnd(64, '0'))) throw Error('unexpected key');
          reads.push(name);
          const value = Buffer.from(values.get(name));
          result = '0x' + word(32) + word(value.length) + value.toString('hex').padEnd(64, '0');
        }
      }
      if(!result) throw Error('unexpected RPC method');
      res.writeHead(200, {'Content-Type':'application/json'});
      res.end(JSON.stringify({jsonrpc:'2.0', id, result}));
    } catch (error) { errors.push(error.message); res.writeHead(400); res.end(); }
  });
  let server;
  await new Promise(resolve => rpc.listen(0, '127.0.0.1', resolve));
  try {
    await fs.writeFile(path.join(root,'config.json'), JSON.stringify({domains:[], servers:[], interval:3600,
      alerts:{}, ens_rpc_url:`http://127.0.0.1:${rpc.address().port}`}));
    server = await start(root);
    await page.route('**/*', route=>new URL(route.request().url()).origin === server.origin ? route.continue() : route.abort());
    await loginView(page, server.origin, undefined, undefined, false);
    await page.click('#menuDomainVerify');
    await expect(page.locator('#verifySnsDecode option[value="hex_xor32_ipv4"]')).toHaveCount(0);
    await expect(page.locator('#domainverify [data-ens-name]')).toHaveCount(0);
    await page.selectOption('#verifyDomainType', 'ENS');
    await page.selectOption('#verifyEnsDecode', 'hex_xor32_ipv4');
    await page.fill('#verifyEnsTextKey', 'Test_IP');
    for(const [name, ip] of [[source, '8.8.8.8'], [control, '9.9.9.9']]) {
      await page.fill('#verifyDomainName', name);
      await expect(page.locator('#verifyDomainName')).toHaveValue(name);
      await expect(page.locator('#verifyEnsTextKey')).toHaveValue('Test_IP');
      await expect(page.locator('#verifyEnsDecode')).toHaveValue('hex_xor32_ipv4');
      await expect(page.locator('#verifyIncludeVt')).not.toBeChecked();
      await expect(page.locator('#verifyAnalyzeDecoders')).not.toBeChecked();
      await expect(page.locator('#addVerifiedDomainBtn')).toBeDisabled();
      if(name === source) expect(reads).toEqual([]);
      await page.click('#runDomainVerifyBtn');
      await expect(page.locator('#domainVerifySummary')).toContainText('Candidate IPv4');
      await expect(page.locator('#domainVerifySummary')).toContainText(ip);
      await page.click('#addVerifiedDomainBtn');
      await expect(page.locator('#domainVerifyStatus')).toContainText('Added domain');
    }
    await page.click('#menuSettings');
    await page.click('#load');
    await expect(page.locator('#domainSettingsStatus')).toHaveText('Loaded saved configuration');
    const cards = page.locator('#domainTable tbody tr');
    await expect(cards).toHaveCount(2);
    for(const name of [source, control]) {
      const card = cards.filter({hasText:name});
      await expect(card.locator('.domain-name')).toHaveValue(name);
      await expect(card.locator('.ens-text-key')).toHaveValue('Test_IP');
      await expect(card.locator('.ens-decode')).toHaveValue('hex_xor32_ipv4');
    }
    const editor = cards.filter({hasText:source});
    await editor.locator('summary').click();
    const type = editor.locator('.domain-type'), decoder = editor.locator('.ens-decode');
    await type.selectOption('SNS');
    await expect(decoder.locator('option[value="hex_xor32_ipv4"][disabled][hidden]')).toHaveCount(1);
    await expect(decoder).toHaveValue('ROL3210_decode');
    await type.selectOption('ENS');
    await expect(decoder).toHaveValue('hex_xor32_ipv4');
    await decoder.selectOption('none');
    await type.selectOption('SNS');
    await decoder.selectOption('ROL3210_decode');
    await type.selectOption('ENS');
    await expect(decoder).toHaveValue('none');
    await decoder.selectOption('hex_xor32_ipv4');
    const save = page.waitForResponse(r=>r.url().endsWith('/config') && r.request().method() === 'POST');
    await page.click('#save');
    const response = await save;
    expect(response.status()).toBe(200);
    expect((await response.json()).config.domains).toEqual([source, control].map(name=>({
      name, type:'ENS', ens_text_key:'Test_IP', ens_decode:'hex_xor32_ipv4'
    })));
    await expect(page.locator('#domainSettingsStatus')).toContainText('Settings saved');
    const force = async () => {
      await page.click('#menuSettings');
      await page.click('#force');
      await expect(page.locator('#forceResolveStatus')).toContainText('Resolve request admitted');
      await page.click('#menuStatus');
    };
    const row = name => page.locator(`#resultsTable tbody tr[data-domain="${name} [ENS:Test_IP]"]`);
    await force();
    await expect(row(source)).toContainText('ENS IPv4 watch', {timeout:15000});
    await expect(row(source).locator('.managed-summary')).toHaveText('8.8.8.8');
    await expect(row(control)).toContainText('ENS IPv4 watch', {timeout:15000});
    await expect(row(control).locator('.managed-summary')).toHaveText('9.9.9.9');
    await expect(page.locator('#metricDecoded')).toHaveText('2');
    values.set(source, '0xef788650'); await force();
    await expect(row(source)).toContainText('8.8.8.9', {timeout:15000});
    await row(source).getByRole('button', {name:'Details'}).click();
    await page.click('#targetEvidence > summary');
    await expect(page.locator('#targetEvidence .wrap-cell')).toHaveText(['8.8.8.9', '0xef788650']);
    await expect(page.locator('#targetEvidence')).not.toContainText('TCP');
    await page.click('#targetHistory');
    await page.locator('#historyBox .history-event summary').first().click();
    await expect(page.locator('#historyBox')).toContainText('8.8.8.8 → 8.8.8.9');
    await expect(page.locator('#historyBox')).toContainText('0xef788651');
    values.set(source, 'bad'); await force();
    await expect(row(source)).toContainText('invalid_watch_record', {timeout:15000});
    await expect(row(source).locator('.managed-summary')).toHaveText('8.8.8.9');
    await expect(page.locator('#metricDecoded')).toHaveText('2');
    await expect(row(control)).not.toContainText('invalid_watch_record');
    expect(errors).toEqual([]);
  } finally {
    try { if(server) await stop(server); } finally {
      rpc.closeAllConnections(); await new Promise(resolve => rpc.close(resolve));
      await fs.rm(root, {recursive:true,force:true});
    }
  }
});

test('RPC browser registration reaches actual worker, C2 results, history, failure retention and restart', async ({browser}, testInfo)=>{
  test.setTimeout(90000);
  const root = await fs.mkdtemp(path.join(os.tmpdir(),'tracedns-rpc-browser-'));
  let server, context;
  try {
    server = await start(root);
    context = await browser.newContext();
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', error=>errors.push(error.message));
    await context.route('**/*', route=>new URL(route.request().url()).hostname === '127.0.0.1' ? route.continue() : route.abort());
    await page.goto(server.origin+'/login.html');
    await page.fill('#username','admin'); await page.fill('#password','test-admin-password');
    await page.click('#login-submit');
    await expect(page).not.toHaveURL(/login\.html/);
    await page.waitForLoadState('load');
    await page.click('#menuDomainVerify');
    await expect(page.locator('#verifyDomainType option[value="RPC"]')).toHaveCount(1);
    await page.selectOption('#verifyDomainType','RPC');
    await page.fill('#verifyDomainName','Polygon captured config.');
    await expect(page.locator('#verifyRpcProfile')).toBeVisible();
    await expect(page.locator('#verifyIncludeVt')).toBeDisabled();
    await expect(page.locator('#verifyAnalyzeDecoders')).toBeDisabled();
    await page.click('#runDomainVerifyBtn');
    await expect(page.locator('#domainVerifyStatus')).toContainText('RPC lookup: authenticated');
    await expect(page.locator('#domainVerifySummary')).toContainText('139.170.223.9:18082');
    await expect(page.locator('#domainVerifySummary')).toContainText('185.100.87.214:443');
    await page.click('#addVerifiedDomainBtn');
    await expect(page.locator('#domainVerifyStatus')).toContainText('Added domain');
    await page.reload(); await page.waitForLoadState('load');
    await page.click('#menuSettings');
    const card = page.locator('#domainTable tbody tr').filter({hasText:'Polygon captured config.'});
    await card.locator('summary').click();
    await expect(card.locator('.rpc-profile')).toHaveValue('polygon_aes_gcm_v1');
    await expect(card.locator('.domain-created time')).toHaveAttribute('datetime', /T/);
    await card.locator('.domain-name').fill('Polygon renamed config.');
    await page.click('#save');
    await expect(page.locator('#domainSettingsStatus')).toContainText('Settings saved');
    await page.click('#force');
    await page.click('#menuStatus');
    await expect(page.locator('#resultsTable')).toContainText('139.170.223.9', {timeout:15000});
    await page.locator('#resultsTable tbody tr').first().getByRole('button',{name:'Details',exact:true}).click();
    await page.locator('#targetEvidence > summary').click();
    await expect(page.locator('#targetEvidence .rpc-evidence')).toContainText('Last authenticated C2 endpoints');
    await expect(page.locator('#targetEvidence .rpc-evidence')).toContainText('139.170.223.9:18082');
    await expect(page.locator('#metricDecoded')).toHaveText('4');
    const evidence = page.locator('#targetEvidence .rpc-evidence details');
    await evidence.locator('summary').click();
    await expect(evidence.locator('pre')).toContainText('Auxiliary roles (not C2)');
    await expect(evidence.locator('pre')).toContainText('185.100.87.214:443');
    await page.screenshot({path:testInfo.outputPath('rpc-confirmed.png'),fullPage:true});
    await fs.writeFile(path.join(root,'miss'),'1');
    await page.click('#menuSettings'); await page.click('#force'); await page.click('#menuStatus');
    await expect(page.locator('#resultsTable')).toContainText('RPC: error', {timeout:15000});
    await page.locator('#resultsTable tbody tr').first().getByRole('button',{name:'Details',exact:true}).click();
    await page.locator('#targetEvidence > summary').click();
    await expect(page.locator('#targetEvidence .rpc-evidence')).toContainText('Latest RPC attempt: error');
    await expect(page.locator('#resultsTable')).toContainText('139.170.223.9');
    await expect(page.locator('#metricDecoded')).toHaveText('4');
    await stop(server); server = null;
    server = await start(root);
    await page.goto(server.origin+'/'); await page.waitForLoadState('load');
    await expect(page.locator('#resultsTable')).toContainText('RPC: error', {timeout:15000});
    await page.locator('#resultsTable tbody tr').first().getByRole('button',{name:'Details',exact:true}).click();
    await page.locator('#targetEvidence > summary').click();
    await expect(page.locator('#targetEvidence .rpc-evidence')).toContainText('Latest RPC attempt: error');
    await expect(page.locator('#resultsTable')).toContainText('139.170.223.9');
    await page.click('#menuIPs');
    await expect(page.locator('#ipsTable')).toContainText('139.170.223.9', {timeout:15000});
    await expect(page.locator('#ipsTable')).not.toContainText('185.100.87.214');
    const saved = JSON.parse(await fs.readFile(path.join(root,'config.json'),'utf8'));
    expect(saved.domains).toEqual([{name:'Polygon renamed config.',type:'RPC',rpc_profile:'polygon_aes_gcm_v1'}]);
    expect(errors).toEqual([]);
  } finally {
    if(context) await context.close();
    try {if(server) await stop(server);} finally {await fs.rm(root,{recursive:true,force:true});}
  }
});
