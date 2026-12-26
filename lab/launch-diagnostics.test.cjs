'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const {classifyLaunchError:classify,collectLaunchContext:context}=require('./launch-diagnostics.cjs');
const error=message=>new Error(message);

test('distinguishes known launch indicators without claiming OS root cause',()=>{
  for(const [text,category] of [
    ['No usable sandbox!','no_usable_sandbox'],
    ['The SUID sandbox helper binary was found, but is not configured correctly.','sandbox_helper_configuration'],
    ['sandbox helper must be owned by root','sandbox_helper_not_root'],
    ['chrome-sandbox is not owned by root','sandbox_helper_not_root'],
    ['sandbox helper: Permission denied','sandbox_helper_permissions'],
    ['Failed to move to new namespace: Operation not permitted','namespace_creation_failed'],
    ["Executable doesn't exist at /fictional/private/path",'executable_missing'],
    ['spawn /fictional/chromium ENOENT','executable_missing'],
    ['error while loading shared libraries: fictional.so','dependency_missing'],
    ['Host system is missing dependencies to run browsers','dependency_missing'],
    ['browserType.launch: Timeout 12000ms exceeded.','launch_timeout'],
    ['Operation not permitted','operation_not_permitted'],
    ['Permission denied','permission_denied'],
    ['unclassified fictional failure','unknown']]) {
    const r=classify(error(text));
    assert.equal(r.category,category,text); assert.equal(r.causeEstablished,false);
    assert.equal(r.exitCode,null); assert.equal(r.exitEvidence,'not_observed');
  }
});
test('retains multiple indicators and errno ambiguity',()=>{
  const r=classify(error('No usable sandbox! Failed to move to new namespace: Operation not permitted; Permission denied'));
  assert.equal(r.category,'multiple_indicators');
  assert.deepEqual(r.indicators,['no_usable_sandbox','namespace_creation_failed']);
  assert.equal(r.errno,null);
});
test('records timeout name and known own errno only',()=>{
  const e=error('fictional');e.name='TimeoutError';e.code='ETIMEDOUT';
  assert.equal(classify(e).category,'launch_timeout');assert.equal(classify(e).errno,'ETIMEDOUT');
  e.code='PRIVATE_MARKER';assert.equal(classify(e).errno,null);
});
test('parses only an exact Playwright process-exit log line',()=>{
  const r=classify(error('Failed\n  - [pid=123] <process did exit: exitCode=1, signal=null>\nprivate marker'));
  assert.equal(r.exitCode,1);assert.equal(r.signal,null);assert.equal(r.exitEvidence,'playwright_log');
  const s=classify(error('  - [pid=12] <process did exit: exitCode=null, signal=SIGSYS>'));
  assert.equal(s.signal,'SIGSYS');assert.equal(s.exitCode,null);
  for(const text of ['https://outside.invalid/?exitCode=7','exitCode=1, signal=SIGTERM',
    '<process did exit: exitCode=999, signal=null>','<process did exit: exitCode=1, signal=SECRET>']) {
    assert.equal(classify(error(text)).exitEvidence,'not_observed');
  }
});
test('preserves provenance and suppresses conflicting exit evidence',()=>{
  const e=error('<process did exit: exitCode=1, signal=null>');e.exitCode=1;
  assert.equal(classify(e).exitEvidence,'combined');
  e.exitCode=2;const r=classify(e);
  assert.equal(r.exitCode,null);assert.equal(r.signal,null);assert.equal(r.exitEvidence,'ambiguous');
  e.message='';assert.equal(classify(e).exitEvidence,'error_property');
});
test('safe projection rejects getters, proxies, inherited and oversized text',()=>{
  let called=0;
  const hostile={get message(){called++;return 'No usable sandbox!';}};
  assert.equal(classify(hostile).inputStatus,'rejected');
  const proxy=new Proxy(error('No usable sandbox!'),{getOwnPropertyDescriptor(){called++;throw Error('trap');}});
  assert.equal(classify(proxy).inputStatus,'rejected');
  const revoked=Proxy.revocable({},{});revoked.revoke();
  assert.equal(classify(revoked.proxy).inputStatus,'rejected');
  assert.equal(classify(Object.create({message:'No usable sandbox!'})).inputStatus,'unavailable');
  assert.equal(classify(error('x'.repeat(131073))).inputStatus,'oversized');
  for(const value of [null,undefined,[],true,42,'No usable sandbox!']) assert.equal(classify(value).category,'unknown');
  assert.equal(called,0);
});
test('never serializes raw messages, commands, URLs or custom properties',()=>{
  const e=error('No usable sandbox! SECRET_SENTINEL https://outside.invalid/private --user-data-dir=/private');
  e.stderr='SECRET_SENTINEL';e.stdout='SECRET_SENTINEL';e.command='SECRET_SENTINEL';e.code='SECRET_SENTINEL';
  const json=JSON.stringify(classify(e));
  assert.doesNotMatch(json,/SECRET_SENTINEL|https:|user-data-dir|private|stderr|stdout|command/);
  assert.deepEqual(Object.keys(classify(e)),['inputStatus','category','indicators','errno','exitCode','signal','exitEvidence','causeEstablished']);
});

function fake(overrides={}) {
  const files={
    '/proc/self/status':'Name:\tfixture\nNoNewPrivs:\t1\nSeccomp:\t2\n',
    '/proc/self/attr/current':'kernel\0\n',
    '/proc/sys/kernel/unprivileged_userns_clone':'1\n',
    '/proc/sys/user/max_user_namespaces':'71955\n',
    '/proc/sys/kernel/apparmor_restrict_unprivileged_userns':'0\n',...overrides
  };
  const reads=[];
  return {reads,platform:'linux',getuid:()=>1000,geteuid:()=>1000,
    readFileSync:(p)=>{reads.push(p);if(!(p in files))throw Error('not found');return files[p];},
    statSync:()=>({uid:0,gid:0,mode:0o104755})};
}
test('captures exact safe process values without active probes',()=>{
  const io=fake(),r=context(io);
  assert.equal(r.platform,'linux');assert.equal(r.uid,1000);assert.equal(r.euid,1000);
  assert.equal(r.noNewPrivs,1);assert.equal(r.seccomp,2);assert.equal(r.securityProfile,'kernel');
  assert.equal(r.maxUserNamespaces,71955);assert.equal(r.unprivilegedUsernsClone,1);
  assert.deepEqual(r.sandboxHelper,{observed:true,uid:0,gid:0,mode:'4755',setuidBitPresent:true});
  assert.equal(io.reads.length,5);
  assert.ok(io.reads.every(p=>p.startsWith('/proc/')));
});
test('context uses fixed bounded fields, rejects missing, duplicate and malformed proc values',()=>{
  const io=fake({'/proc/self/status':'NoNewPrivs: 1\nNoNewPrivs: 0\nSeccomp: 999\n',
    '/proc/sys/user/max_user_namespaces':'9007199254740992',
    '/proc/sys/kernel/unprivileged_userns_clone':'2',
    '/proc/sys/kernel/apparmor_restrict_unprivileged_userns':'-1',
    '/proc/self/attr/current':'SECRET_SENTINEL'});
  io.getuid=()=>-1;io.geteuid=()=>{throw Error('SECRET_SENTINEL');};
  io.statSync=()=>({uid:'SECRET_SENTINEL',gid:1000,mode:0o100755});
  const r=context(io);
  assert.equal(r.noNewPrivs,null);assert.equal(r.seccomp,null);assert.equal(r.uid,null);assert.equal(r.euid,null);
  assert.equal(r.maxUserNamespaces,null);assert.equal(r.unprivilegedUsernsClone,null);
  assert.equal(r.apparmorUsernsRestriction,null);assert.equal(r.securityProfile,'other');
  assert.equal(r.sandboxHelper.uid,null);assert.equal(r.sandboxHelper.setuidBitPresent,false);
  assert.doesNotMatch(JSON.stringify(r),/SECRET_SENTINEL/);
});
test('context rejects hostile options and stat data without invoking traps or getters',()=>{
  let called=0;
  const io=fake();
  io.statSync=()=>new Proxy({}, {getOwnPropertyDescriptor(){called++;throw Error('trap');}});
  assert.equal(context(io).sandboxHelper.observed,false);
  const p=new Proxy({}, {getOwnPropertyDescriptor(){called++;throw Error('trap');}});
  assert.equal(context(p).platform,'other');
  const getter={platform:'linux',get readFileSync(){called++;throw Error('getter');}};
  assert.equal(context(getter).noNewPrivs,null);assert.equal(called,0);
});
test('non-Linux context never reads proc or stat, missing values remain unknown',()=>{
  let calls=0;
  const r=context({platform:'win32',readFileSync:()=>{calls++;},statSync:()=>{calls++;}});
  assert.equal(r.platform,'windows');assert.equal(r.noNewPrivs,null);assert.equal(calls,0);
  const x=context({platform:'linux'});
  assert.equal(x.securityProfile,'not_observed');assert.equal(x.sandboxHelper.observed,false);
});
test('context normalizes profile classes and rejects oversized content or nonregular helpers',()=>{
  assert.equal(context(fake({'/proc/self/attr/current':'unconfined'})).securityProfile,'unconfined');
  assert.equal(context(fake({'/proc/self/attr/current':'private-profile (enforce)'})).securityProfile,'enforced_profile');
  assert.equal(context(fake({'/proc/self/status':'x'.repeat(65537)})).seccomp,null);
  const io=fake();io.statSync=()=>({uid:0,gid:0,mode:0o120777});
  assert.equal(context(io).sandboxHelper.observed,false);
});
