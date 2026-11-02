import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildApp, privateIPv4, runCommand } from './server.js';

function fixture(){const dir=mkdtempSync(join(tmpdir(),'kraken-phase1-'));const app=buildApp({dbPath:join(dir,'test.sqlite'),ollamaUrl:'http://127.0.0.1:1',logger:false});return {dir,app,cleanup:async()=>{await app.close();rmSync(dir,{recursive:true,force:true});}};}
test('health is truthful when Ollama/Nmap are not available',async()=>{const f=fixture();try{const r=await f.app.inject({method:'GET',url:'/api/health'});assert.equal(r.statusCode,200);const body=r.json();assert.ok(['available','unavailable'].includes(body.ollama.status));assert.ok(['available','unavailable'].includes(body.nmap.status));assert.equal(body.database.status,'ok');}finally{await f.cleanup();}});
test('tool registry lists only implemented tools',async()=>{const f=fixture();try{const r=await f.app.inject({method:'GET',url:'/api/tools'});assert.equal(r.statusCode,200);const ids=r.json().map((x:{id:string})=>x.id);assert.deepEqual(ids,['calculator','nmap-tcp','nmap-service','nmap-discovery','ss','systemctl','ufw','nftables','journalctl','lynis','clamav','auditd','tshark','rkhunter']);}finally{await f.cleanup();}});
test('unknown tools and unknown routes return structured 404',async()=>{const f=fixture();try{assert.equal((await f.app.inject({method:'POST',url:'/api/tools/shell/run',payload:{command:'id'}})).statusCode,404);const r=await f.app.inject({method:'GET',url:'/does-not-exist'});assert.equal(r.statusCode,404);assert.equal(r.json().code,'NOT_FOUND');}finally{await f.cleanup();}});
test('tool arguments reject unknown keys and shell command injection',async()=>{const f=fixture();try{const r=await f.app.inject({method:'POST',url:'/api/tools/calculator/run',payload:{arguments:{a:1,b:2,command:'id'}}});assert.equal(r.statusCode,400);assert.equal(r.json().code,'INVALID_ARGUMENTS');}finally{await f.cleanup();}});
test('calculator result is persisted and history survives app restart',async()=>{const dir=mkdtempSync(join(tmpdir(),'kraken-persist-'));const dbPath=join(dir,'history.sqlite');let app=buildApp({dbPath,ollamaUrl:'http://127.0.0.1:1',logger:false});try{const run=await app.inject({method:'POST',url:'/api/tools/calculator/run',payload:{arguments:{a:4,b:7}}});assert.equal(run.statusCode,200);assert.equal(run.json().status,'success');const id=run.json().executionId;await app.close();app=buildApp({dbPath,ollamaUrl:'http://127.0.0.1:1',logger:false});const history=await app.inject({method:'GET',url:'/api/history?limit=10&offset=0'});assert.equal(history.statusCode,200);assert.equal(history.json().items[0].id,id);assert.equal(history.json().items[0].result.evidence[0],'{"a":4,"b":7,"result":11}');}finally{await app.close();rmSync(dir,{recursive:true,force:true});}});
test('history pagination and identifiers are validated',async()=>{const f=fixture();try{assert.equal((await f.app.inject({method:'GET',url:'/api/history?limit=999'})).statusCode,400);assert.equal((await f.app.inject({method:'GET',url:'/api/history/0'})).statusCode,400);assert.equal((await f.app.inject({method:'GET',url:'/api/history/999'})).statusCode,404);}finally{await f.cleanup();}});
test('network policy allows only localhost/private IPv4 and discovery is pinned',()=>{assert.equal(privateIPv4('127.0.0.1'),true);assert.equal(privateIPv4('192.168.1.5'),true);assert.equal(privateIPv4('8.8.8.8'),false);assert.equal(privateIPv4('192.168.1.5;id'),false);assert.equal(privateIPv4('010.0.0.1'),false);});
test('scan approval and target restrictions enforced by API',async()=>{const f=fixture();try{const noApproval=await f.app.inject({method:'POST',url:'/api/tools/nmap-tcp/run',payload:{arguments:{target:'127.0.0.1'}}});assert.equal(noApproval.statusCode,400);const publicTarget=await f.app.inject({method:'POST',url:'/api/tools/nmap-tcp/run',payload:{arguments:{target:'8.8.8.8',approved:true}}});assert.equal(publicTarget.statusCode,403);const wrongSubnet=await f.app.inject({method:'POST',url:'/api/tools/nmap-discovery/run',payload:{arguments:{target:'192.168.1.0/24',approved:true}}});assert.equal(wrongSubnet.statusCode,403);}finally{await f.cleanup();}});
test('missing executable is classified unavailable, output is bounded',async()=>{const missing=await runCommand('kraken-test-executable-definitely-missing',[],1000,100);assert.equal(missing.unavailable,true);assert.equal(missing.ok,false);});
test('subprocess output limit and timeout are enforced',async()=>{const bounded=await runCommand(process.execPath,['-e','process.stdout.write("x".repeat(5000))'],5000,128);assert.ok(Buffer.byteLength(bounded.stdout)<=128);assert.equal(bounded.ok,false);const timeout=await runCommand(process.execPath,['-e','setTimeout(()=>{},2000)'],50,128);assert.equal(timeout.timedOut,true);assert.equal(timeout.ok,false);});

test('shared calculator evaluates expressions without JavaScript evaluation', async()=>{const {evaluateArithmeticExpression}=await import('@kraken/shared');assert.equal(evaluateArithmeticExpression('125 * 8 + 40'),1040);assert.throws(()=>evaluateArithmeticExpression('process.exit()'));assert.throws(()=>evaluateArithmeticExpression('1 / 0'));});
test('Nmap XML parser distinguishes open, closed, and filtered ports', async()=>{const {parseNmapXml}=await import('@kraken/shared');const xml='<nmaprun><host><address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port><port protocol="tcp" portid="80"><state state="closed"/></port><port protocol="tcp" portid="443"><state state="filtered"/></port></ports></host></nmaprun>';const parsed=parseNmapXml(xml);assert.deepEqual(parsed.ports.map(p=>[p.port,p.state]),[[22,'open'],[80,'closed'],[443,'filtered']]);assert.throws(()=>parseNmapXml('<nmaprun>broken'));});
test('API calculator supports deterministic arithmetic expressions and persists evidence',async()=>{const f=fixture();try{const r=await f.app.inject({method:'POST',url:'/api/tools/calculator/run',payload:{arguments:{expression:'125 * 8 + 40'}}});assert.equal(r.statusCode,200);assert.equal(r.json().status,'success');assert.equal(JSON.parse(r.json().evidence[0]).result,1040);}finally{await f.cleanup();}});
test('shared parseNmapXml parses discovered hosts with hostname, MAC, and vendor', async()=>{const {parseNmapXml}=await import('@kraken/shared');const xml='<nmaprun><host><status state="up"/><address addr="192.168.31.1" addrtype="ipv4"/><address addr="00:11:22:33:44:01" addrtype="mac" vendor="Xiaomi"/><hostnames><hostname name="router.miwifi.com" type="PTR"/></hostnames></host></nmaprun>';const parsed=parseNmapXml(xml);assert.equal(parsed.discoveredHosts.length,1);assert.equal(parsed.discoveredHosts[0]?.ipv4,'192.168.31.1');assert.equal(parsed.discoveredHosts[0]?.hostname,'router.miwifi.com');assert.equal(parsed.discoveredHosts[0]?.mac,'00:11:22:33:44:01');assert.equal(parsed.discoveredHosts[0]?.vendor,'Xiaomi');assert.equal(parsed.discoveredHosts[0]?.macSource,'nmap');});

test('GET /api/tools/:toolId returns specific tool metadata and live availability', async () => {
  const f = fixture();
  try {
    const r = await f.app.inject({ method: 'GET', url: '/api/tools/ss' });
    assert.equal(r.statusCode, 200);
    const body = r.json();
    assert.equal(body.id, 'ss');
    assert.equal(body.category, 'network');
    assert.equal(typeof body.available, 'boolean');
    assert.equal(typeof body.usable, 'boolean');
    assert.equal(typeof body.installed, 'boolean');
    assert.ok(body.permissions.length > 0);

    const missing = await f.app.inject({ method: 'GET', url: '/api/tools/nonexistent' });
    assert.equal(missing.statusCode, 404);
  } finally {
    await f.cleanup();
  }
});

test('Process executor validates allowlist and rejects unapproved binaries', async () => {
  const { executeCommand, validateArgument } = await import('./executor.js');
  const denied = await executeCommand('bash', ['-c', 'id']);
  assert.equal(denied.unavailable, true);
  assert.equal(denied.ok, false);

  assert.throws(() => validateArgument('test\0injection'));
  assert.throws(() => validateArgument('a'.repeat(600)));
  assert.equal(validateArgument('-sT'), '-sT');
});

test('Missing tool (UFW if absent) returns structured availability without throwing', async () => {
  const f = fixture();
  try {
    const r = await f.app.inject({ method: 'GET', url: '/api/tools/ufw' });
    assert.equal(r.statusCode, 200);
    const body = r.json();
    assert.equal(body.id, 'ufw');
    assert.equal(body.category, 'firewall');
  } finally {
    await f.cleanup();
  }
});

test('Sensitive tools enforce explicit approval and report structured readiness in Milestone 3.1', async () => {
  const f = fixture();
  try {
    // lynis requires approved: true
    const unapproved = await f.app.inject({ method: 'POST', url: '/api/tools/lynis/run', payload: { arguments: {} } });
    assert.equal(unapproved.statusCode, 400);

    const approved = await f.app.inject({
      method: 'POST',
      url: '/api/tools/lynis/run',
      payload: { arguments: { approved: true, auditMode: 'system' } }
    });
    // If installed & usable -> 200, if permission-limited -> 403, if uninstalled -> 503
    assert.ok([200, 403, 503].includes(approved.statusCode));
    const result = approved.json();
    assert.equal(result.toolId, 'lynis');
    assert.ok(result.summary.includes('readiness verified') || result.summary.includes('scheduled'));
    assert.ok(Array.isArray(result.evidence));
  } finally {
    await f.cleanup();
  }
});

test('Database migration v2 is idempotent and preserves existing records', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'kraken-mig-'));
  const dbPath = join(dir, 'migration-test.sqlite');
  let app = buildApp({ dbPath, ollamaUrl: 'http://127.0.0.1:1', logger: false });
  try {
    const r1 = await app.inject({ method: 'POST', url: '/api/tools/calculator/run', payload: { arguments: { a: 10, b: 20 } } });
    assert.equal(r1.statusCode, 200);
    await app.close();

    // Reopen same database — migration v2 must run idempotently
    app = buildApp({ dbPath, ollamaUrl: 'http://127.0.0.1:1', logger: false });
    const history = await app.inject({ method: 'GET', url: '/api/history' });
    assert.equal(history.statusCode, 200);
    assert.equal(history.json().items.length, 1);
    assert.equal(history.json().items[0].summary, 'Calculated result: 30.');
  } finally {
    await app.close();
    rmSync(dir, { recursive: true, force: true });
  }
});


