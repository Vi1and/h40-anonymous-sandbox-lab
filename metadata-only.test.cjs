'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const crypto=require('node:crypto');
const entry=require('./metadata-once.cjs');
const {assess,file}=require('./preflight.cjs');
function fileFacts(mode) {return {regular:true,uid:0,gid:0,mode,observed:true,
  readStatus:'ok',type:'regular_file',modeObserved:true};}
function host() {return {platform:'linux',arch:'x64',uid:1000,euid:1000,nodeVersion:'v22.23.5',
  ubuntu2404:true,noNewPrivs:1,seccomp:0,effectiveCapabilitiesZero:true,loopbackOnly:true,nativeVM:true,
  memoryMiB:3900,cpus:2,binary:fileFacts(0o755),helper:fileFacts(0o4755),hostFactsRootOwned:true,
  host:{version:1,apparmorEnabled:true,stockChromeProfilePresent:true,stockChromeProfileLoaded:true,
    chromePackageVersion:'158.0.8127.88-1'}};}
function run(result) {
  let collects=0;
  const report=entry.execute({claim:()=>true,verifyInputs:()=>true,collect:()=>{collects++;return result;}});
  assert.equal(collects,1);return report;
}
function noBrowser(r) {
  assert.equal(r.mode,'metadata_only');assert.equal(r.verified,false);assert.equal(r.barrierVerified,false);
  assert.equal(r.browserLaunchPermitted,false);assert.equal(r.browserAttempted,false);assert.equal(r.fixture,null);
}
test('a ready preflight collects metadata once and never permits a browser',()=>{
  const r=run(assess(host()));assert.equal(r.collectionComplete,true);assert.equal(r.metadataComplete,true);
  assert.equal(r.preflight.ready,true);assert.equal(r.attemptClaimed,true);noBrowser(r);
});
for(const [name,change] of [
  ['Chrome mode0777',s=>{s.binary.mode=0o777;}],
  ['helper mode0777',s=>{s.helper.mode=0o777;}],
  ['nonroot file owner',s=>{s.binary.uid=1000;}],
  ['nonroot file group',s=>{s.helper.gid=1000;}],
  ['known directory type',s=>{s.helper.regular=false;s.helper.type='directory';}],
  ['unready unrelated host check',s=>{s.loopbackOnly=false;}]
])test(name+' is complete diagnostic evidence without barrier success',()=>{
  const s=host();change(s);const r=run(assess(s));assert.equal(r.preflight.ready,false);
  assert.equal(r.collectionComplete,true);assert.equal(r.metadataComplete,true);noBrowser(r);
});
test('observed permissions retain the four-digit octal0777 fact',()=>{
  const s=host();s.binary.mode=0o777;const r=run(assess(s));
  assert.equal(r.preflight.facts.fileMetadata.chrome.modeOctal,'0777');
  assert.equal(r.preflight.facts.fileMetadata.chrome.matchesExpected,false);
  assert.deepEqual(r.preflight.facts.fileMetadata.chrome.failureReasons,['mode_mismatch']);
});
for(const [code,status] of [['ENOENT','not_found'],['ENOTDIR','not_directory'],['EACCES','access_denied'],['EPERM','access_denied']])
test(code+' collects known missing/denied metadata without declaring completeness',()=>{
  const s=host();s.helper=file('fixed-fixture',()=>{throw Object.assign(Error('PRIVATE'),{code});});
  const r=run(assess(s));assert.equal(r.collectionComplete,true);assert.equal(r.metadataComplete,false);
  assert.equal(r.preflight.facts.fileMetadata.helper.readStatus,status);
  assert.equal(JSON.stringify(r).includes('PRIVATE'),false);noBrowser(r);
});
for(const [name,change] of [
  ['unknown type',s=>{s.binary.type='unknown';}],['missing UID',s=>{s.binary.uid=null;}],
  ['missing GID',s=>{s.helper.gid=null;}],['unobserved mode',s=>{s.helper.modeObserved=false;}]
])test(name+' leaves metadata incomplete',()=>{
  const s=host();change(s);const r=run(assess(s));assert.equal(r.collectionComplete,true);
  assert.equal(r.metadataComplete,false);noBrowser(r);
});
test('a denied exclusive claim performs no input check or collection',()=>{
  const r=entry.execute({claim:()=>false,verifyInputs:()=>{throw Error('must not verify');},collect:()=>{throw Error('must not collect');}});
  assert.equal(r.reason,'attempt_unavailable');assert.equal(r.attemptClaimed,false);assert.equal(r.collectionComplete,false);noBrowser(r);
});
test('input mismatch preserves a spent claim and never calls the collector',()=>{
  const r=entry.execute({claim:()=>true,verifyInputs:()=>false,collect:()=>{throw Error('must not collect');}});
  assert.equal(r.reason,'input_verification_failed');assert.equal(r.attemptClaimed,true);
  assert.equal(r.inputsVerified,false);assert.equal(r.collectionComplete,false);noBrowser(r);
});
test('postclaim exceptions preserve result eligibility without leaking errors',()=>{
  for(const overrides of [{verifyInputs:()=>{throw Error('PRIVATE');}},{collect:()=>{throw Error('PRIVATE');}}]) {
    const r=entry.execute({claim:()=>true,verifyInputs:()=>true,collect:()=>assess(host()),...overrides});
    assert.equal(r.reason,'collection_failed');assert.equal(r.attemptClaimed,true);assert.equal(r.collectionComplete,false);
    assert.equal(JSON.stringify(r).includes('PRIVATE'),false);noBrowser(r);
  }
});
test('malformed collector output is rejected with all browser flags fixedfalse',()=>{
  for(const result of [null,{},[],{ready:true,verified:true},{...assess(host()),checks:{}}]) {
    const r=run(result);assert.equal(r.collectionComplete,false);assert.equal(r.reason,'collector_output_rejected');noBrowser(r);
  }
});
test('finite projection discards private properties and does not invoke getters',()=>{
  const x=assess(host());x.private='PRIVATE';x.verified=true;x.browserAttempted=true;x.fixture='PRIVATE';
  x.facts.private='PRIVATE';x.facts.fileMetadata.helper.path='PRIVATE';
  let reads=0;Object.defineProperty(x,'secret',{get(){reads++;throw Error('PRIVATE');}});
  Object.defineProperty(x.facts.fileMetadata.chrome,'unknown',{get(){reads++;throw Error('PRIVATE');}});
  const reasons=[];Object.defineProperty(reasons,0,{get(){reads++;throw Error('PRIVATE');}});
  x.facts.fileMetadata.chrome.failureReasons=reasons;
  const r=run(x);assert.equal(r.collectionComplete,true);assert.equal(reads,0);
  assert.equal(JSON.stringify(r).includes('PRIVATE'),false);noBrowser(r);
});
test('malformed octal, ID or version values never enter public metadata',()=>{
  const x=assess(host());x.facts.nodeVersion='PRIVATE';x.facts.chromePackageVersion='user@example.test';
  x.facts.fileMetadata.chrome.modeOctal='PRIVATE';x.facts.fileMetadata.helper.uid=-1;
  const r=run(x);assert.equal(r.metadataComplete,false);
  assert.equal(r.preflight.facts.nodeVersion,null);assert.equal(r.preflight.facts.chromePackageVersion,null);
  assert.equal(r.preflight.facts.fileMetadata.chrome.modeOctal,null);assert.equal(r.preflight.facts.fileMetadata.helper.uid,null);
  assert.equal(JSON.stringify(r).includes('PRIVATE'),false);noBrowser(r);
});
test('the metadata input pin covers exactly the unchanged preflight source',t=>{
  const base=fs.mkdtempSync(path.join(os.tmpdir(),'h40-metadata-test-'));
  t.after(()=>{assert.equal(path.dirname(base),path.resolve(os.tmpdir()));assert.ok(path.basename(base).startsWith('h40-metadata-test-'));
    fs.rmSync(base,{recursive:true,force:true});});
  const input=fs.readFileSync(path.join(__dirname,'metadata-inputs.json'));
  assert.equal(crypto.createHash('sha256').update(input).digest('hex'),entry.INPUTS_SHA);
  const m=JSON.parse(input);assert.equal(m.files.length,1);assert.equal(m.files[0].path,'preflight.cjs');
  fs.copyFileSync(path.join(__dirname,'preflight.cjs'),path.join(base,'preflight.cjs'));
  fs.writeFileSync(path.join(base,'metadata-inputs.json'),input);assert.equal(entry.verifyInputs(base),true);
  fs.appendFileSync(path.join(base,'preflight.cjs'),'\n// changed\n');assert.equal(entry.verifyInputs(base),false);
  fs.copyFileSync(path.join(__dirname,'preflight.cjs'),path.join(base,'preflight.cjs'));
  fs.writeFileSync(path.join(base,'metadata-inputs.json'),JSON.stringify(m,null,4));assert.equal(entry.verifyInputs(base),false);
});
test('entrypoint has only fixed builtins and the verified lazy preflight import',()=>{
  const src=fs.readFileSync(path.join(__dirname,'metadata-once.cjs'),'utf8');
  const imports=[...src.matchAll(/require\(['"]([^'"]+)['"]\)/g)].map(m=>m[1]);
  assert.deepEqual(imports,['node:fs','node:path','node:crypto','./preflight.cjs']);
  assert.ok(src.indexOf("require('./preflight.cjs')")>src.indexOf('out.inputsVerified=true'));
  assert.equal(src.includes('run-once.cjs'),false);assert.equal(src.includes('child_process'),false);
});
