'use strict';
// Metadata-only entry point. There is deliberately no browser/fixture branch.
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const ROOT=__dirname,STATE='/var/lib/h40-anon';
const ATTEMPT='h40-github-metadata-20261226-r2';
const INPUTS_SHA='a99331d2a8c268e14f0997aff175ce781209556a2a6b7e7424d7b75b89f5927b';
const CHECKS=['linux','x64','ubuntu2404','nonRootIdentity','nodeSupported','noNewPrivs',
  'capabilitiesZero','loopbackOnly','nativeVM','resourceFloor','chromeRootOwned',
  'helperRootOwned','hostFactsRootOwned','stockChromeProfile','chromePackage'];
const READ_STATUS=['ok','not_found','not_directory','access_denied','unknown_error','unknown'];
const TYPES=['regular_file','symlink','directory','other','unknown'];
const REASONS=['metadata_unavailable','read_status_unavailable','type_unavailable','not_regular_file',
  'type_inconsistent','uid_mismatch','gid_mismatch','uid_unavailable','gid_unavailable','mode_mismatch','mode_unavailable'];
const own=(s,key)=>{
  if(!s||typeof s!=='object'||Array.isArray(s))return undefined;
  try {const d=Object.getOwnPropertyDescriptor(s,key);return d&&Object.hasOwn(d,'value')?d.value:undefined;}
  catch {return undefined;}
};
const bounded=(v,max)=>Number.isSafeInteger(v)&&v>=0&&v<=max?v:null;
const hash=b=>crypto.createHash('sha256').update(b).digest('hex');
function verifyInputs(root=ROOT) {
  const read=(name,max)=>{
    const p=path.join(root,name),s=fs.lstatSync(p);
    if(!s.isFile()||s.size>max)throw Error('input');
    return fs.readFileSync(p);
  };
  try {
    const raw=read('metadata-inputs.json',16384);
    if(hash(raw)!==INPUTS_SHA)return false;
    const m=JSON.parse(raw.toString('utf8'));
    if(!Array.isArray(m.files)||m.files.length!==1||m.files[0].path!=='preflight.cjs')return false;
    const b=read('preflight.cjs',65536),f=m.files[0];
    return b.length===f.bytes&&hash(b)===f.sha256;
  } catch {return false;}
}
function projectFile(s,role) {
  const expected={type:'regular_file',uid:0,gid:0,modeOctal:role==='chrome'?'0755':'4755'};
  const observed=own(s,'observed'),readStatus=own(s,'readStatus'),type=own(s,'type'),mode=own(s,'modeOctal');
  const reasons=own(s,'failureReasons');
  const safeReasons=[];
  if(Array.isArray(reasons))for(let i=0;i<REASONS.length;i++) {
    try {const d=Object.getOwnPropertyDescriptor(reasons,String(i));
      if(d&&Object.hasOwn(d,'value')&&REASONS.includes(d.value)&&!safeReasons.includes(d.value))safeReasons.push(d.value);
    } catch {}
  }
  const out={role,observed:typeof observed==='boolean'?observed:null,
    readStatus:READ_STATUS.includes(readStatus)?readStatus:'unknown',type:TYPES.includes(type)?type:'unknown',
    uid:bounded(own(s,'uid'),0xfffffffe),gid:bounded(own(s,'gid'),0xfffffffe),
    modeOctal:typeof mode==='string'&&/^[0-7]{4}$/.test(mode)?mode:null,expected,
    matchesExpected:own(s,'matchesExpected')===true,failureReasons:safeReasons};
  out.matchesExpected=out.matchesExpected&&out.observed===true&&out.readStatus==='ok'&&out.type===expected.type&&
    out.uid===expected.uid&&out.gid===expected.gid&&out.modeOctal===expected.modeOctal;
  return out;
}
function fileComplete(s) {
  return s.observed===true&&s.readStatus==='ok'&&s.type!=='unknown'&&s.uid!==null&&s.gid!==null&&s.modeOctal!==null;
}
function projectPreflight(s) {
  const checks=own(s,'checks'),facts=own(s,'facts'),files=own(facts,'fileMetadata');
  if(typeof own(s,'ready')!=='boolean'||!checks||!facts||!files||
    !own(files,'chrome')||!own(files,'helper')||CHECKS.some(k=>typeof own(checks,k)!=='boolean'))return null;
  const projectedChecks={};for(const k of CHECKS)projectedChecks[k]=own(checks,k);
  const chrome=projectFile(own(files,'chrome'),'chrome'),helper=projectFile(own(files,'helper'),'helper');
  const node=own(facts,'nodeVersion'),pkg=own(facts,'chromePackageVersion');
  return {checks:projectedChecks,ready:own(s,'ready')===true&&Object.values(projectedChecks).every(Boolean),
    namespaceProbe:{attempted:false,status:'not_applicable_chrome_profile'},
    facts:{platform:own(facts,'platform')==='linux'?'linux':'other',arch:own(facts,'arch')==='x64'?'x64':'other',
      uid:bounded(own(facts,'uid'),0xfffffffe),euid:bounded(own(facts,'euid'),0xfffffffe),
      nodeVersion:typeof node==='string'&&/^v\d{1,3}\.\d{1,5}\.\d{1,5}$/.test(node)?node:null,
      ubuntu2404:own(facts,'ubuntu2404')===true,noNewPrivs:bounded(own(facts,'noNewPrivs'),1),
      seccomp:bounded(own(facts,'seccomp'),2),memoryMiB:bounded(own(facts,'memoryMiB'),0xffffffff),
      cpus:bounded(own(facts,'cpus'),65536),
      chromePackageVersion:typeof pkg==='string'&&/^[0-9][A-Za-z0-9.+:~\-]{0,95}$/.test(pkg)?pkg:null,
      fileMetadata:{chrome,helper}}};
}
function claim() {
  try {
    const uid=process.getuid(),s=fs.lstatSync(STATE);
    if(uid<=0||!s.isDirectory()||s.uid!==uid||(s.mode&0o777)!==0o700)return false;
    fs.writeFileSync(path.join(STATE,'metadata-attempt-spent'),JSON.stringify({attempt:ATTEMPT,mode:'metadata_only'}),{flag:'wx',mode:0o600});
    return true;
  } catch {return false;}
}
function execute(io={}) {
  const out={attempt:ATTEMPT,mode:'metadata_only',verified:false,barrierVerified:false,browserLaunchPermitted:false,
    browserAttempted:false,fixture:null,attemptClaimed:false,inputsVerified:false,
    collectionComplete:false,metadataComplete:false,reason:'attempt_unavailable',preflight:null};
  if(!(io.claim||claim)())return out;
  out.attemptClaimed=true;
  try {
    if(!(io.verifyInputs||verifyInputs)()){out.reason='input_verification_failed';return out;}
    out.inputsVerified=true;
    // The verified collector is imported only here. It contains fixed metadata
    // reads/commands; this entry never imports the old runner, fixture or browser.
    const result=(io.collect||require('./preflight.cjs').preflight)();
    out.preflight=projectPreflight(result);
    if(!out.preflight){out.reason='collector_output_rejected';return out;}
    out.collectionComplete=true;
    const m=out.preflight.facts.fileMetadata;
    out.metadataComplete=fileComplete(m.chrome)&&fileComplete(m.helper);
    out.reason=out.metadataComplete?'metadata_collected':'metadata_incomplete';
    return out;
  } catch {out.reason='collection_failed';return out;}
}
function main() {
  if(process.platform!=='linux'||process.argv.length!==2||process.cwd()!==ROOT){process.exitCode=2;return;}
  process.umask(0o077);
  const out=execute();
  if(out.attemptClaimed) {
    try {fs.writeFileSync(path.join(STATE,'result.json'),JSON.stringify(out,null,2)+'\n',{flag:'wx',mode:0o600});}
    catch {out.collectionComplete=false;out.reason='result_write_failed';}
  }
  console.log(JSON.stringify(out));process.exitCode=out.collectionComplete?0:1;
}
if(require.main===module)main();
module.exports={ATTEMPT,INPUTS_SHA,verifyInputs,projectFile,fileComplete,projectPreflight,execute};
