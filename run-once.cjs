'use strict';
// One immutable anonymous attempt in the dedicated native-VM service. All child
// stdout/stderr stays private; only fixed, typed projections become artifacts.
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const {safeCommand,preflight}=require('./preflight.cjs');
const ROOT=__dirname,STATE='/var/lib/h40-anon';
const ATTEMPT='h40-github-actions-anon-20261226-r1';
const MANIFEST_SHA='b2465e655aaf080478ac7c3c915014cdd68b2b0aa6e29a06bd9d818c52bbb022';
const LOCK_SHA='0ccda1af5079ef2ce756be18a4a5778954bd248de9e7abe1572e1229b7d578dc';
const LAB_FILES=['fixture.cjs','fixture.test.cjs','launch-diagnostics.cjs','launch-diagnostics.test.cjs',
  'request-evidence.cjs','request-evidence.test.cjs','verdict.cjs','verdict.test.cjs'];
const TEST_FILES=['launch-diagnostics.test.cjs','request-evidence.test.cjs','verdict.test.cjs','fixture.test.cjs'];
const hash=b=>crypto.createHash('sha256').update(b).digest('hex');
function verifyInputs(root=ROOT) {
  const regularRead=(name,max)=>{
    const p=path.join(root,name),s=fs.lstatSync(p);
    if(!s.isFile()||s.size>max)throw Error('input');
    return fs.readFileSync(p);
  };
  try {
    if(!fs.lstatSync(path.join(root,'lab')).isDirectory())return false;
    const raw=regularRead('lab-manifest.json',16384);
    if(hash(raw)!==MANIFEST_SHA)return false;
    const m=JSON.parse(raw.toString('utf8'));
    if(m.files.length!==8||new Set(m.files.map(x=>x.path)).size!==8||
      !m.files.every(x=>LAB_FILES.includes(x.path)))return false;
    for(const f of m.files){const b=regularRead('lab/'+f.path,131072);if(b.length!==f.bytes||hash(b)!==f.sha256)return false;}
    const pkg=JSON.parse(regularRead('package.json',16384).toString('utf8'));
    const rawLock=regularRead('package-lock.json',131072);
    if(hash(rawLock)!==LOCK_SHA)return false;
    const lock=JSON.parse(rawLock.toString('utf8'));
    const installed=JSON.parse(regularRead('node_modules/playwright/package.json',32768).toString('utf8'));
    const installedCore=JSON.parse(regularRead('node_modules/playwright-core/package.json',32768).toString('utf8'));
    return pkg.name==='h40-native-vm-anon'&&pkg.version==='1.0.0'&&pkg.private===true&&
      Object.keys(pkg.dependencies||{}).length===1&&pkg.dependencies.playwright==='1.62.1'&&
      lock.lockfileVersion===3&&lock.packages?.['']?.dependencies?.playwright==='1.62.1'&&
      lock.packages?.['node_modules/playwright']?.version==='1.62.1'&&
      lock.packages?.['node_modules/playwright-core']?.version==='1.62.1'&&
      installed.version==='1.62.1'&&installedCore.version==='1.62.1';
  } catch {return false;}
}
function syntheticResult(r) {
  const counts={};
  if(typeof r.stdout==='string'&&r.stdout.length<=65536&&!r.stdout.includes('\0'))for(const key of ['tests','pass','fail','cancelled','skipped','todo']) {
    const matches=[...r.stdout.matchAll(new RegExp('^# '+key+' (\\d+)\\s*$','gm'))];
    counts[key]=matches.length===1?Number(matches[0][1]):null;
  }
  return {passed:!r.failed&&!r.timedOut&&r.status===0&&counts.tests===27&&counts.pass===27&&
    ['fail','cancelled','skipped','todo'].every(x=>counts[x]===0),
    tests:counts.tests===27?27:null,pass:counts.pass===27?27:null};
}
function fixtureResult(raw,decide) {
  if(typeof raw!=='string'||raw.length>131072||raw.includes('\0'))return null;
  try {
    const x=JSON.parse(raw),v=decide(x);
    if(!x||typeof x!=='object'||Array.isArray(x)||typeof x.launch!=='object'||!x.launch)return null;
    const l=x.launch,c=l.context;
    const categories=['none','unknown','no_usable_sandbox','sandbox_helper_configuration','sandbox_helper_not_root',
      'sandbox_helper_permissions','namespace_creation_failed','executable_missing','dependency_missing',
      'launch_timeout','operation_not_permitted','permission_denied','multiple_indicators'];
    const launch={attempted:l.attempted===true,succeeded:l.succeeded===true,headless:l.headless===true,
      browserCloseAcked:l.browserCloseAcked===true,
      cleanupStatus:l.cleanupStatus==='confirmed'&&v.cleanupConfirmed===true?'confirmed':'unknown',
      timeoutMs:Number.isInteger(l.timeoutMs)&&l.timeoutMs>0&&l.timeoutMs<=12000?l.timeoutMs:null,
      contextCompatible:!!c&&c.platform==='linux'&&Number.isInteger(c.uid)&&c.uid>0&&c.uid===c.euid&&c.noNewPrivs===1,
      failureCategory:categories.includes(l.failure?.category)?l.failure.category:l.failure===null?'none':'unknown'};
    const stage=['servers','browser_launch','guards','documents','abort','canary','done'].includes(x.stage)?x.stage:'unknown';
    const errorCategory=['none','deadline','launch_failed','stage_failed','unexpected'].includes(x.errorCategory)?x.errorCategory:'unknown';
    const contract=x.actualLinux===true&&x.localOnly===true&&x.sandboxRequested===true&&
      x.verified===true&&x.status==='local_abort_confirmed'&&stage==='done'&&errorCategory==='none'&&
      launch.attempted&&launch.succeeded&&launch.headless&&launch.browserCloseAcked&&
      launch.cleanupStatus==='confirmed'&&launch.contextCompatible&&launch.timeoutMs!==null&&launch.failureCategory==='none';
    return {...v,stage,errorCategory,launch,contractPassed:contract&&v.verified===true};
  } catch {return null;}
}
function claim() {
  try {
    const s=fs.lstatSync(STATE);
    if(!s.isDirectory()||s.uid!==process.getuid()||(s.mode&0o777)!==0o700)return false;
    fs.writeFileSync(path.join(STATE,'attempt-spent'),JSON.stringify({attempt:ATTEMPT,started:new Date().toISOString()}),{flag:'wx',mode:0o600});
    return true;
  } catch {return false;}
}
function execute(io={}) {
  const out={attempt:ATTEMPT,status:'unverified',verified:false,reason:'attempt_unavailable',
    attemptClaimed:false,inputsVerified:false,synthetic:null,preflight:null,fixture:null,cleanupStatus:'not_started'};
  if(!(io.claim||claim)())return out;
  out.attemptClaimed=true;
  try {
  if(!(io.verifyInputs||verifyInputs)()){out.reason='input_verification_failed';return out;}
  out.inputsVerified=true;
  const command=io.command||safeCommand;
  out.synthetic=syntheticResult(command(process.execPath,['--test','--test-reporter=tap',...TEST_FILES.map(f=>'lab/'+f)],30000));
  if(!out.synthetic.passed){out.reason='synthetic_failed';return out;}
  out.preflight=(io.preflight||preflight)();
  if(out.preflight.ready!==true){out.reason='preflight_blocked';return out;}
  const r=command(process.execPath,['lab/fixture.cjs','--local-only'],45000);
  out.cleanupStatus='unknown';
  if(r.failed||r.timedOut||r.status!==0){out.reason=r.timedOut?'fixture_timeout':'fixture_process_failed';return out;}
  out.fixture=fixtureResult(r.stdout,io.verdict||require('./lab/verdict.cjs').verdict);
  if(!out.fixture){out.reason='fixture_output_rejected';return out;}
  out.cleanupStatus=out.fixture.launch.cleanupStatus;
  if(!out.fixture.contractPassed){out.reason='fixture_unverified';return out;}
  out.verified=true;out.status='verified';out.reason='local_abort_confirmed';return out;
  } catch {out.reason='runner_failed';out.cleanupStatus='unknown';return out;}
}
function main() {
  if(process.platform!=='linux'||process.argv.length!==2||process.cwd()!==ROOT){process.exitCode=2;return;}
  process.umask(0o077);
  let out;
  try{out=execute();}catch{out={attempt:ATTEMPT,status:'unverified',verified:false,reason:'runner_failed',cleanupStatus:'unknown'};}
  if(out.attemptClaimed) {
    try {fs.writeFileSync(path.join(STATE,'result.json'),JSON.stringify(out,null,2)+'\n',{flag:'wx',mode:0o600});}
    catch {out={attempt:ATTEMPT,status:'unverified',verified:false,reason:'result_write_failed',cleanupStatus:'unknown'};}
  }
  console.log(JSON.stringify(out));process.exitCode=out.verified?0:1;
}
if(require.main===module)main();
module.exports={MANIFEST_SHA,LOCK_SHA,ATTEMPT,verifyInputs,syntheticResult,fixtureResult,execute};
