'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const {file,fileMetadata,assess}=require('./preflight.cjs');
const {execute}=require('./run-once.cjs');
const chrome='/opt/google/chrome/chrome',helper='/opt/google/chrome/chrome-sandbox';
function stat(type='regular_file',mode=0o100755,uid=0,gid=0) {
  return {uid,gid,mode,isFile:()=>type==='regular_file',isSymbolicLink:()=>type==='symlink',isDirectory:()=>type==='directory'};
}
function observed(type='regular_file',mode=0o100755,uid=0,gid=0) {
  return file(chrome,()=>stat(type,mode,uid,gid));
}
function host() {
  return {platform:'linux',arch:'x64',uid:999,euid:999,nodeVersion:'v22.23.5',ubuntu2404:true,
    noNewPrivs:1,seccomp:0,effectiveCapabilitiesZero:true,loopbackOnly:true,nativeVM:true,memoryMiB:3900,cpus:2,
    binary:observed(),helper:observed('regular_file',0o104755),hostFactsRootOwned:true,
    host:{version:1,apparmorEnabled:true,stockChromeProfilePresent:true,stockChromeProfileLoaded:true,chromePackageVersion:'158.0.8127.88-1'}};
}

test('one lstat supplies observed regular file, numeric owners and exact octal permissions',()=>{
  const calls=[];
  const facts=file(chrome,p=>{calls.push(p);return stat();});
  assert.deepEqual(calls,[chrome]);
  assert.deepEqual(fileMetadata(facts,'chrome'),{role:'chrome',observed:true,readStatus:'ok',type:'regular_file',
    uid:0,gid:0,modeOctal:'0755',expected:{type:'regular_file',uid:0,gid:0,modeOctal:'0755'},matchesExpected:true,failureReasons:[]});
  const h=fileMetadata(file(helper,()=>stat('regular_file',0o104755)),'helper');
  assert.equal(h.modeOctal,'4755');assert.equal(h.matchesExpected,true);
});

test('0777 reports a mode mismatch for each role without claiming an access denial',()=>{
  for(const role of ['chrome','helper']) {
    const r=fileMetadata(observed('regular_file',0o100777),role);
    assert.equal(r.observed,true);assert.equal(r.readStatus,'ok');assert.equal(r.modeOctal,'0777');
    assert.deepEqual(r.failureReasons,['mode_mismatch']);assert.equal(r.matchesExpected,false);
  }
  assert.deepEqual(fileMetadata(observed('regular_file',0o100755),'helper').failureReasons,['mode_mismatch']);
  assert.deepEqual(fileMetadata(observed('regular_file',0o104755),'chrome').failureReasons,['mode_mismatch']);
});

test('UID and GID mismatches are independent and retain only numeric IDs',()=>{
  const uid=fileMetadata(observed('regular_file',0o100755,1001,0),'chrome');
  assert.deepEqual(uid.failureReasons,['uid_mismatch']);assert.equal(uid.uid,1001);
  const gid=fileMetadata(observed('regular_file',0o100755,0,1001),'chrome');
  assert.deepEqual(gid.failureReasons,['gid_mismatch']);assert.equal(gid.gid,1001);
  assert.deepEqual(fileMetadata(observed('regular_file',0o100755,1001,1002),'chrome').failureReasons,['uid_mismatch','gid_mismatch']);
});

for(const type of ['symlink','directory','other'])test(type+' is observed through lstat without following a target',()=>{
  let calls=0;
  const facts=file(chrome,()=>{calls++;return stat(type,0o120777);});
  const r=fileMetadata(facts,'chrome');
  assert.equal(calls,1);assert.equal(r.type,type);assert.equal(r.observed,true);
  assert.ok(r.failureReasons.includes('not_regular_file'));assert.equal(r.matchesExpected,false);
  assert.equal(Object.hasOwn(r,'target'),false);assert.equal(Object.hasOwn(r,'path'),false);
});

for(const [code,status] of [['ENOENT','not_found'],['ENOTDIR','not_directory'],['EACCES','access_denied'],
  ['EPERM','access_denied'],['EIO','unknown_error']])test(code+' emits only a finite read status and unknown metadata',()=>{
  const e=Object.assign(Error('PRIVATE message/path'),{code,path:'PRIVATE',syscall:'PRIVATE'});
  const r=fileMetadata(file(chrome,()=>{throw e;}),'chrome');
  assert.equal(r.observed,false);assert.equal(r.readStatus,status);assert.equal(r.type,'unknown');
  assert.equal(r.uid,null);assert.equal(r.gid,null);assert.equal(r.modeOctal,null);
  assert.deepEqual(r.failureReasons,['metadata_unavailable']);assert.equal(JSON.stringify(r).includes('PRIVATE'),false);
});

test('error code accessors, inherited codes and proxies are not inspected or serialized',()=>{
  let reads=0;
  const accessor={get code(){reads++;throw Error('PRIVATE');}};
  const inherited=Object.create({code:'ENOENT'});
  const proxied=new Proxy({code:'ENOENT'},{get(){reads++;throw Error('PRIVATE');},getOwnPropertyDescriptor(){reads++;throw Error('PRIVATE');}});
  for(const e of [accessor,inherited,proxied]) {
    const r=fileMetadata(file(chrome,()=>{throw e;}),'chrome');
    assert.equal(r.readStatus,'unknown_error');assert.equal(JSON.stringify(r).includes('PRIVATE'),false);
  }
  assert.equal(reads,0);
});

test('malformed full stat modes do not become observed permission facts after bitwise coercion',()=>{
  for(const mode of [NaN,Infinity,-1,1.5,'493',2**32]) {
    const r=fileMetadata(observed('regular_file',mode),'chrome');
    assert.equal(r.modeOctal,null);assert.ok(r.failureReasons.includes('mode_unavailable'));
  }
});

test('malformed permission modes and owners stay unknown without coercion',()=>{
  for(const value of [NaN,Infinity,-1,1.5,'0',{},Symbol('PRIVATE'),2**32-1])for(const field of ['uid','gid']) {
    const r=fileMetadata({...observed(),[field]:value},'chrome');
    assert.equal(r[field],null);assert.ok(r.failureReasons.includes(field+'_unavailable'));
    assert.equal(JSON.stringify(r).includes('PRIVATE'),false);
  }
  for(const mode of [NaN,Infinity,-1,1.5,'493',{},Symbol('PRIVATE'),0o10000]) {
    const r=fileMetadata({...observed(),mode},'chrome');
    assert.equal(r.modeOctal,null);assert.ok(r.failureReasons.includes('mode_unavailable'));
  }
  assert.equal(fileMetadata(observed('regular_file',0o100755,0xfffffffe,0xfffffffe),'chrome').uid,0xfffffffe);
});

test('legacy snapshots have Unknown diagnostics while the old readiness check remains true',()=>{
  const s=host();s.binary={regular:true,uid:0,gid:0,mode:0o755};s.helper={regular:true,uid:0,gid:0,mode:0o4755};
  const r=assess(s);assert.equal(r.ready,true);assert.equal(r.checks.chromeRootOwned,true);assert.equal(r.checks.helperRootOwned,true);
  for(const x of Object.values(r.facts.fileMetadata)) {
    assert.equal(x.observed,null);assert.equal(x.type,'unknown');assert.equal(x.uid,null);assert.equal(x.modeOctal,null);
    assert.deepEqual(x.failureReasons,['metadata_unavailable']);
  }
});

test('metadata projection rejects inherited fields, arrays, proxies and getters without invoking them',()=>{
  let reads=0;
  const inherited=Object.create(observed());
  const proxied=new Proxy(observed(),{get(){reads++;throw Error('PRIVATE');},getOwnPropertyDescriptor(){reads++;throw Error('PRIVATE');}});
  for(const snapshot of [inherited,proxied,[],null,undefined,'PRIVATE']) {
    const r=fileMetadata(snapshot,'chrome');assert.equal(r.observed,null);assert.equal(r.matchesExpected,false);
    assert.equal(JSON.stringify(r).includes('PRIVATE'),false);
  }
  const getter={...observed()};Object.defineProperty(getter,'uid',{get(){reads++;throw Error('PRIVATE');}});
  assert.ok(fileMetadata(getter,'chrome').failureReasons.includes('uid_unavailable'));
  const revoked=Proxy.revocable(observed(),{});revoked.revoke();
  assert.equal(fileMetadata(revoked.proxy,'chrome').observed,null);
  assert.equal(reads,0);
});

test('unknown or inconsistent facts cannot become matching metadata',()=>{
  for(const change of [{readStatus:'PRIVATE'},{type:'PRIVATE'},{regular:false},{modeObserved:false}]) {
    const r=fileMetadata({...observed(),...change},'chrome');
    assert.equal(r.matchesExpected,false);assert.equal(JSON.stringify(r).includes('PRIVATE'),false);
  }
  const r=fileMetadata({...observed(),observed:false,readStatus:'not_found'},'chrome');
  assert.equal(r.uid,null);assert.equal(r.modeOctal,null);
  assert.throws(()=>fileMetadata(observed(),'PRIVATE'),/invalid_file_role/);
});

test('preflight report publishes only the two fixed roles and drops unrelated data',()=>{
  const s=host();s.binary.mode=0o777;s.binary.path='PRIVATE';s.binary.ownerName='PRIVATE';s.binary.target='PRIVATE';
  const r=assess(s);assert.equal(r.ready,false);assert.equal(r.checks.chromeRootOwned,false);
  assert.deepEqual(Object.keys(r.facts.fileMetadata),['chrome','helper']);
  assert.deepEqual(r.facts.fileMetadata.chrome.failureReasons,['mode_mismatch']);
  assert.equal(JSON.stringify(r).includes('PRIVATE'),false);
});

test('blocked real-shaped preflight is retained by the runner before any fixture launch',()=>{
  const s=host();s.binary.mode=s.helper.mode=0o777;let children=0;
  const out=execute({claim:()=>true,verifyInputs:()=>true,preflight:()=>assess(s),command:()=>{
    children++;return {status:0,stdout:'# tests 27\n# pass 27\n# fail 0\n# cancelled 0\n# skipped 0\n# todo 0\n',failed:false,timedOut:false};
  }});
  assert.equal(children,1);assert.equal(out.reason,'preflight_blocked');assert.equal(out.attemptClaimed,true);
  assert.equal(out.fixture,null);assert.equal(out.cleanupStatus,'not_started');
  assert.equal(out.preflight.facts.fileMetadata.chrome.modeOctal,'0777');
  assert.equal(out.preflight.facts.fileMetadata.helper.expected.modeOctal,'4755');
});
