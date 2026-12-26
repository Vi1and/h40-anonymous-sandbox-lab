'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const {packageVersion,collectHostFacts,collect,assess,preflight}=require('./preflight.cjs');
const {verifyInputs,syntheticResult,fixtureResult,execute}=require('./run-once.cjs');
const {verdict}=require('./lab/verdict.cjs');
const version='158.0.8127.88-1';
function host() {return {platform:'linux',arch:'x64',uid:1000,euid:1000,nodeVersion:'v22.23.5',
  ubuntu2404:true,noNewPrivs:1,seccomp:0,effectiveCapabilitiesZero:true,loopbackOnly:true,nativeVM:true,
  memoryMiB:3900,cpus:2,binary:{regular:true,uid:0,gid:0,mode:0o755},
  helper:{regular:true,uid:0,gid:0,mode:0o4755},hostFactsRootOwned:true,
  host:{version:1,apparmorEnabled:true,stockChromeProfilePresent:true,stockChromeProfileLoaded:true,chromePackageVersion:version}};}
const tap='# tests 27\n# pass 27\n# fail 0\n# cancelled 0\n# skipped 0\n# todo 0\n';
const success=stdout=>({status:0,stdout,failed:false,timedOut:false});
function report() {return {routeArmed:true,cdpArmed:true,sandboxLaunchSucceeded:true,unlistedRequestDenied:true,
  frameLoaded:true,sameChildFrame:true,bodyPresent:true,originMatchesExpected:true,abortMatched:true,
  requestFailed:true,canaryObserved:true,canaryNotDelivered:true,eventsDrained:true,cleanupConfirmed:true,
  sourceLoads:1,frameLoads:1,uniquePosts:1,targetPostHits:0,unexpectedHits:0,uniqueCanaries:1,
  canaryHits:0,handlerErrors:0,abortAcks:1,canaryAbortAcks:1,abortLayer:'cdp',timedOut:false,
  verified:true,status:'local_abort_confirmed',stage:'done',errorCategory:'none',actualLinux:true,
  localOnly:true,sandboxRequested:true,launch:{attempted:true,succeeded:true,headless:true,
    timeoutMs:12000,browserCloseAcked:true,cleanupStatus:'confirmed',failure:null,
    context:{platform:'linux',uid:1000,euid:1000,noNewPrivs:1}}};}
function flow(overrides={}) {
  const calls=[];
  const io={claim:()=>true,verifyInputs:()=>true,verdict,preflight:()=>({ready:true}),
    command:(file,args,timeout)=>{calls.push({file,args,timeout});return success(args[0]==='--test'?tap:JSON.stringify(report()));},...overrides};
  return {calls,run:()=>execute(io)};
}
test('stock Chrome profile preflight does not run bare unshare or launch any browser',()=>{
  const r=preflight({collect:host,command:()=>{throw Error('must not run');}});
  assert.equal(r.ready,true);assert.equal(r.namespaceProbe.attempted,false);
});
for(const [name,change] of [
  ['wrong platform',s=>{s.platform='win32';}],['wrong architecture',s=>{s.arch='arm64';}],
  ['wrong distribution',s=>{s.ubuntu2404=false;}],['root',s=>{s.uid=s.euid=0;}],
  ['identity mismatch',s=>{s.euid=2000;}],['NoNewPrivs missing',s=>{s.noNewPrivs=null;}],
  ['NoNewPrivs disabled',s=>{s.noNewPrivs=0;}],['capability present',s=>{s.effectiveCapabilitiesZero=false;}],
  ['non-loopback network',s=>{s.loopbackOnly=false;}],['container or unknown VM',s=>{s.nativeVM=false;}],
  ['too little RAM',s=>{s.memoryMiB=1000;}],['one CPU',s=>{s.cpus=1;}],
  ['helper not root',s=>{s.helper.uid=65534;}],['helper mode changed',s=>{s.helper.mode=0o755;}],
  ['binary writable',s=>{s.binary.mode=0o777;}],['untrusted host facts',s=>{s.hostFactsRootOwned=false;}],
  ['AppArmor not observed',s=>{s.host.apparmorEnabled=false;}],['stock profile missing',s=>{s.host.stockChromeProfilePresent=false;}],
  ['profile not loaded',s=>{s.host.stockChromeProfileLoaded=false;}],['package version absent',s=>{s.host.chromePackageVersion=null;}],
  ['old Node',s=>{s.nodeVersion='v18.0.0';}]
])test(name+' blocks before browser',()=>{
  const s=host();change(s);const r=preflight({collect:()=>s});assert.equal(r.ready,false);
});
test('package metadata parser rejects duplicate or malformed versions',()=>{
  const good='google-chrome-stable\t'+version+'\tinstall ok installed\n';
  assert.equal(packageVersion(good),version);
  for(const raw of [good+good,good.replace(version,'user@example.test'),good.replace('installed','not-installed'),''])assert.equal(packageVersion(raw),null);
});
test('administrator host evidence contains only finite profile and version facts',()=>{
  const facts={'/etc/apparmor.d/chrome':'profile chrome /opt/google/chrome/chrome { userns, } PRIVATE',
    '/sys/kernel/security/apparmor/profiles':'chrome (unconfined)\nPRIVATE (enforce)\n',
    '/sys/module/apparmor/parameters/enabled':'Y\n'};
  const io={read:p=>facts[p]||'',file:()=>({regular:true,uid:0,gid:0,mode:0o644}),
    command:()=>success('google-chrome-stable\t'+version+'\tinstall ok installed\n')};
  const r=collectHostFacts(io);assert.deepEqual(r,host().host);assert.equal(JSON.stringify(r).includes('PRIVATE'),false);
  facts['/sys/kernel/security/apparmor/profiles']='/opt/google/chrome/chrome (unconfined)\n';
  assert.equal(collectHostFacts(io).stockChromeProfileLoaded,true);
  facts['/sys/kernel/security/apparmor/profiles']='';assert.equal(collectHostFacts(io).stockChromeProfileLoaded,false);
});
test('service collector accepts native Azure VM and only loopback without leaking raw text',()=>{
  const facts={'/proc/self/status':'NoNewPrivs:\t1\nSeccomp:\t0\nCapEff:\t0000000000000000\n',
    '/etc/os-release':'ID=ubuntu\nVERSION_ID="24.04"\nPRIVATE=hidden\n',
    '/proc/net/dev':'Inter-| Receive | Transmit\n face | bytes\n lo: 0 0 0 0\n',
    '/opt/h40-anon/host-facts.json':JSON.stringify(host().host)};
  const io={platform:'linux',arch:'x64',uid:1000,euid:1000,nodeVersion:'v22.23.5',totalmem:4*1024**3,cpus:2,
    read:p=>facts[p]||'',file:p=>p.endsWith('host-facts.json')?{regular:true,uid:0,gid:0,mode:0o644}:p.endsWith('chrome-sandbox')?host().helper:host().binary,
    command:(file,args)=>args[0]==='--container'?{status:1,stdout:'none\n',failed:false}:success('microsoft\n')};
  assert.equal(assess(collect(io)).ready,true);
  facts['/proc/net/dev']+=' ethPRIVATE: 0 0 0 0\n';const bad=assess(collect(io));
  assert.equal(bad.ready,false);assert.equal(JSON.stringify(bad).includes('PRIVATE'),false);
});
test('synthetic gate requires all27 tests with no missing, duplicate, skipped or failed summary',()=>{
  assert.equal(syntheticResult(success(tap)).passed,true);
  for(const text of [tap.replace('# pass 27','# pass 26'),tap.replace('# skipped 0','# skipped 1'),tap+'# tests 27\n',tap+'\0','x'.repeat(65537),'PRIVATE'])
    assert.equal(syntheticResult(success(text)).passed,false);
  assert.equal(syntheticResult({...success(tap),status:1}).passed,false);
});
test('fixture projection recalculates strict verdict and removes unrecognized private fields',()=>{
  const x=report();x.private='PRIVATE';x.launch.stderr='PRIVATE';
  const r=fixtureResult(JSON.stringify(x),verdict);assert.equal(r.contractPassed,true);
  assert.equal(JSON.stringify(r).includes('PRIVATE'),false);
  for(const change of [s=>{s.targetPostHits=1;},s=>{s.handlerErrors=1;},s=>{s.sandboxRequested=false;},
    s=>{s.launch.context.noNewPrivs=0;},s=>{s.launch.cleanupStatus='unknown';},s=>{s.cleanupConfirmed=false;},s=>{s.stage='browser_launch';}]) {
    const bad=report();change(bad);assert.equal(fixtureResult(JSON.stringify(bad),verdict).contractPassed,false);
  }
  for(const raw of ['PRIVATE','{}','[]','null',JSON.stringify(report())+'\0','x'.repeat(131073)])assert.equal(fixtureResult(raw,verdict),null);
});
test('duplicate attempt cannot verify inputs or spawn children',()=>{
  const f=flow({claim:()=>false,verifyInputs:()=>{throw Error('must not read');}});
  assert.equal(f.run().reason,'attempt_unavailable');assert.equal(f.calls.length,0);
});
test('unverified inputs stop before any command',()=>{
  const f=flow({verifyInputs:()=>false});assert.equal(f.run().reason,'input_verification_failed');assert.equal(f.calls.length,0);
});
test('synthetic failure stops before namespace and fixture',()=>{
  const f=flow({command:()=>success('PRIVATE'),preflight:()=>{throw Error('must not probe');}});
  const r=f.run();assert.equal(r.reason,'synthetic_failed');assert.equal(JSON.stringify(r).includes('PRIVATE'),false);
});
test('blocked preflight does not spawn fixture',()=>{
  const f=flow({preflight:()=>({ready:false})});assert.equal(f.run().reason,'preflight_blocked');assert.equal(f.calls.length,1);
});
test('successful one-shot flow uses only fixed children and finite timeouts',()=>{
  const f=flow();const r=f.run();assert.equal(r.verified,true);assert.equal(r.cleanupStatus,'confirmed');
  assert.equal(f.calls.length,2);assert.equal(f.calls[0].timeout,30000);
  assert.deepEqual(f.calls[1],{file:process.execPath,args:['lab/fixture.cjs','--local-only'],timeout:45000});
});
test('fixture timeout, spawn failure, malformed output and exit0-unverified are not acceptance',()=>{
  for(const [child,reason] of [[{status:null,stdout:'PRIVATE',failed:true,timedOut:true},'fixture_timeout'],
    [{status:null,stdout:'PRIVATE',failed:true,timedOut:false},'fixture_process_failed'],
    [success('PRIVATE'),'fixture_output_rejected'],[success(JSON.stringify({...report(),targetPostHits:1})),'fixture_unverified']]) {
    let calls=0;const f=flow({command:()=>++calls===1?success(tap):child});const r=f.run();
    assert.equal(r.reason,reason);assert.equal(r.verified,false);assert.equal(calls,2);
    assert.equal(JSON.stringify(r).includes('PRIVATE'),false);
  }
});
test('unexpected post-claim exceptions retain marker and result eligibility without leaking errors',()=>{
  for(const overrides of [{verifyInputs:()=>{throw Error('PRIVATE');}},
    {preflight:()=>{throw Error('PRIVATE');}},
    {command:()=>{throw Error('PRIVATE');}}]) {
    const r=flow(overrides).run();assert.equal(r.attemptClaimed,true);assert.equal(r.verified,false);
    assert.equal(r.reason,'runner_failed');assert.equal(r.cleanupStatus,'unknown');
    assert.equal(JSON.stringify(r).includes('PRIVATE'),false);
  }
});
test('input hashes reject edited manifest or source, and dependency version mismatch',t=>{
  const base=fs.mkdtempSync(path.join(os.tmpdir(),'h40-transfer-test-'));
  t.after(()=>{
    assert.equal(path.dirname(base),path.resolve(os.tmpdir()));assert.ok(path.basename(base).startsWith('h40-transfer-test-'));
    fs.rmSync(base,{recursive:true,force:true});
  });
  fs.mkdirSync(path.join(base,'lab'));const manifest=fs.readFileSync(path.join(__dirname,'lab-manifest.json'));
  const m=JSON.parse(manifest);
  for(const f of m.files)fs.copyFileSync(path.join(__dirname,'lab',f.path),path.join(base,'lab',f.path));
  fs.writeFileSync(path.join(base,'lab-manifest.json'),manifest);
  fs.writeFileSync(path.join(base,'package.json'),JSON.stringify({name:'h40-native-vm-anon',version:'1.0.0',private:true,dependencies:{playwright:'1.62.1'}}));
  fs.copyFileSync(path.join(__dirname,'package-lock.json'),path.join(base,'package-lock.json'));
  fs.mkdirSync(path.join(base,'node_modules/playwright'),{recursive:true});
  fs.mkdirSync(path.join(base,'node_modules/playwright-core'),{recursive:true});
  const installed=path.join(base,'node_modules/playwright/package.json');
  const installedCore=path.join(base,'node_modules/playwright-core/package.json');
  fs.writeFileSync(installedCore,JSON.stringify({version:'1.62.1'}));
  fs.writeFileSync(installed,JSON.stringify({version:'1.62.1'}));assert.equal(verifyInputs(base),true);
  fs.writeFileSync(installed,JSON.stringify({version:'1.62.0'}));assert.equal(verifyInputs(base),false);
  fs.writeFileSync(installed,JSON.stringify({version:'1.62.1'}));
  fs.writeFileSync(installedCore,JSON.stringify({version:'1.62.0'}));assert.equal(verifyInputs(base),false);
  fs.writeFileSync(installedCore,JSON.stringify({version:'1.62.1'}));
  fs.appendFileSync(path.join(base,'package-lock.json'),'\n');assert.equal(verifyInputs(base),false);
  fs.copyFileSync(path.join(__dirname,'package-lock.json'),path.join(base,'package-lock.json'));
  fs.appendFileSync(path.join(base,'lab/fixture.cjs'),'\n// changed\n');assert.equal(verifyInputs(base),false);
  fs.copyFileSync(path.join(__dirname,'lab/fixture.cjs'),path.join(base,'lab/fixture.cjs'));
  fs.writeFileSync(path.join(base,'lab-manifest.json'),JSON.stringify(m,null,4));assert.equal(verifyInputs(base),false);
});
