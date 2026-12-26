'use strict';
// Read-only stock Ubuntu/Chrome evidence. No bare unshare probe: AppArmor attaches
// different profiles to unshare and the packaged Chrome executable.
const fs=require('node:fs');
const os=require('node:os');
const {spawnSync}=require('node:child_process');
const {types}=require('node:util');
const VERSION=/^[0-9][A-Za-z0-9.+:~\-]{0,95}$/;
const ENV=Object.freeze({PATH:'/usr/bin:/bin',HOME:'/var/lib/h40-anon',LANG:'C',LC_ALL:'C'});
function safeCommand(file,args,timeout=2500) {
  try {
    const r=spawnSync(file,args,{encoding:'utf8',env:ENV,timeout,killSignal:'SIGKILL',maxBuffer:65536,stdio:['ignore','pipe','pipe']});
    return {status:r.status,stdout:typeof r.stdout==='string'?r.stdout:'',timedOut:r.error?.code==='ETIMEDOUT',failed:!!r.error};
  } catch {return {status:null,stdout:'',timedOut:false,failed:true};}
}
function read(p) {try{return fs.readFileSync(p,'utf8').slice(0,65536);}catch{return '';}}
function own(s,key) {
  if(!s||typeof s!=='object'||types.isProxy(s)||Array.isArray(s))return undefined;
  try {const d=Object.getOwnPropertyDescriptor(s,key);return d&&Object.hasOwn(d,'value')?d.value:undefined;}
  catch {return undefined;}
}
function file(p,lstat=fs.lstatSync) {
  try {
    const s=lstat(p),regular=s.isFile();
    return {regular,uid:s.uid,gid:s.gid,mode:s.mode&0o7777,
      observed:true,readStatus:'ok',
      type:regular?'regular_file':s.isSymbolicLink()?'symlink':s.isDirectory()?'directory':'other',
      modeObserved:Number.isSafeInteger(s.mode)&&s.mode>=0&&s.mode<=0xffffffff};
  } catch(e) {
    const code=own(e,'code');
    return {regular:false,uid:null,gid:null,mode:null,observed:false,type:'unknown',modeObserved:false,
      readStatus:code==='ENOENT'?'not_found':code==='ENOTDIR'?'not_directory':
        code==='EACCES'||code==='EPERM'?'access_denied':'unknown_error'};
  }
}
function fileMetadata(s,role) {
  if(role!=='chrome'&&role!=='helper')throw Error('invalid_file_role');
  const expected={type:'regular_file',uid:0,gid:0,modeOctal:role==='chrome'?'0755':'4755'};
  const observed=own(s,'observed');
  const out={role,observed:typeof observed==='boolean'?observed:null,readStatus:'unknown',type:'unknown',
    uid:null,gid:null,modeOctal:null,expected,matchesExpected:false,failureReasons:[]};
  if(observed!==true) {
    const status=own(s,'readStatus');
    if(observed===false&&['not_found','not_directory','access_denied','unknown_error'].includes(status))out.readStatus=status;
    out.failureReasons.push('metadata_unavailable');return out;
  }
  const status=own(s,'readStatus'),type=own(s,'type'),regular=own(s,'regular');
  if(status==='ok')out.readStatus='ok';else out.failureReasons.push('read_status_unavailable');
  if(['regular_file','symlink','directory','other'].includes(type))out.type=type;
  if(out.type==='unknown')out.failureReasons.push('type_unavailable');
  else if(out.type!=='regular_file')out.failureReasons.push('not_regular_file');
  if(typeof regular!=='boolean'||regular!==(out.type==='regular_file'))out.failureReasons.push('type_inconsistent');
  for(const key of ['uid','gid']) {
    const v=own(s,key);
    if(Number.isSafeInteger(v)&&v>=0&&v<=0xfffffffe) {
      out[key]=v;if(v!==0)out.failureReasons.push(key+'_mismatch');
    } else out.failureReasons.push(key+'_unavailable');
  }
  const mode=own(s,'mode');
  if(own(s,'modeObserved')===true&&Number.isInteger(mode)&&mode>=0&&mode<=0o7777) {
    out.modeOctal=mode.toString(8).padStart(4,'0');
    if(out.modeOctal!==expected.modeOctal)out.failureReasons.push('mode_mismatch');
  } else out.failureReasons.push('mode_unavailable');
  out.matchesExpected=out.failureReasons.length===0;return out;
}
function rootFile(s,mode) {return s?.regular===true&&s.uid===0&&s.gid===0&&s.mode===mode;}
function packageVersion(raw) {
  const m=typeof raw==='string'&&raw.match(/^google-chrome-stable\t([^\t\n]+)\tinstall ok installed\n?$/);
  return m&&VERSION.test(m[1])?m[1]:null;
}
function collectHostFacts(io={}) {
  const get=io.read||read,stat=io.file||file,command=io.command||safeCommand;
  const profile=get('/etc/apparmor.d/chrome'),loaded=get('/sys/kernel/security/apparmor/profiles');
  const pkg=command('/usr/bin/dpkg-query',['-W','-f=${Package}\t${Version}\t${Status}\n','google-chrome-stable']);
  return {version:1,apparmorEnabled:get('/sys/module/apparmor/parameters/enabled').trim()==='Y',
    stockChromeProfilePresent:rootFile(stat('/etc/apparmor.d/chrome'),0o644)&&
      profile.includes('/opt/google/chrome/chrome')&&/\buserns\s*,/.test(profile),
    stockChromeProfileLoaded:/^(?:chrome|\/opt\/google\/chrome\/chrome) \((?:enforce|unconfined)\)\s*$/m.test(loaded),
    chromePackageVersion:!pkg.failed&&pkg.status===0?packageVersion(pkg.stdout):null};
}
function numeric(status,name,max) {
  const m=[...status.matchAll(new RegExp('^'+name+':\\s*(\\d+)\\s*$','gm'))];
  return m.length===1&&Number.isSafeInteger(Number(m[0][1]))&&Number(m[0][1])<=max?Number(m[0][1]):null;
}
function collect(io={}) {
  const get=io.read||read,stat=io.file||file,command=io.command||safeCommand;
  const status=get('/proc/self/status'),release=get('/etc/os-release');
  const interfaces=get('/proc/net/dev').split('\n').slice(2).filter(x=>x.includes(':')).map(x=>x.split(':')[0].trim());
  const container=command('/usr/bin/systemd-detect-virt',['--container']);
  const vm=command('/usr/bin/systemd-detect-virt',['--vm']);
  const caps=[...status.matchAll(/^CapEff:\s*([0-9a-fA-F]+)\s*$/gm)];
  let host=null;
  try {const raw=get('/opt/h40-anon/host-facts.json');if(raw.length<=4096)host=JSON.parse(raw);}catch{}
  return {platform:io.platform??process.platform,arch:io.arch??process.arch,
    uid:io.uid??(typeof process.getuid==='function'?process.getuid():null),
    euid:io.euid??(typeof process.geteuid==='function'?process.geteuid():null),nodeVersion:io.nodeVersion??process.version,
    ubuntu2404:/^ID=(?:ubuntu|"ubuntu")\s*$/m.test(release)&&/^VERSION_ID=(?:24\.04|"24\.04")\s*$/m.test(release),
    noNewPrivs:numeric(status,'NoNewPrivs',1),seccomp:numeric(status,'Seccomp',2),
    effectiveCapabilitiesZero:caps.length===1&&/^0+$/.test(caps[0][1]),loopbackOnly:interfaces.length===1&&interfaces[0]==='lo',
    nativeVM:!container.failed&&container.status===1&&container.stdout.trim()==='none'&&
      !vm.failed&&vm.status===0&&['kvm','microsoft','amazon','qemu'].includes(vm.stdout.trim()),
    memoryMiB:Math.floor((io.totalmem??os.totalmem())/1024/1024),cpus:io.cpus??os.availableParallelism(),
    binary:stat('/opt/google/chrome/chrome'),helper:stat('/opt/google/chrome/chrome-sandbox'),
    hostFactsRootOwned:rootFile(stat('/opt/h40-anon/host-facts.json'),0o644),host};
}
function assess(s) {
  const uid=Number.isSafeInteger(s.uid)&&s.uid>0&&s.uid===s.euid;
  const version=typeof s.nodeVersion==='string'&&/^v\d+\.\d+\.\d+$/.test(s.nodeVersion)?s.nodeVersion:null;
  const h=s.host;
  const checks={linux:s.platform==='linux',x64:s.arch==='x64',ubuntu2404:s.ubuntu2404===true,
    nonRootIdentity:uid,nodeSupported:version!==null&&Number(version.split('.')[0].slice(1))>=20,
    noNewPrivs:s.noNewPrivs===1,capabilitiesZero:s.effectiveCapabilitiesZero===true,
    loopbackOnly:s.loopbackOnly===true,nativeVM:s.nativeVM===true,
    resourceFloor:Number.isSafeInteger(s.memoryMiB)&&s.memoryMiB>=1536&&Number.isSafeInteger(s.cpus)&&s.cpus>=2,
    chromeRootOwned:rootFile(s.binary,0o755),helperRootOwned:rootFile(s.helper,0o4755),
    hostFactsRootOwned:s.hostFactsRootOwned===true,
    stockChromeProfile:!!h&&h.version===1&&h.apparmorEnabled===true&&h.stockChromeProfilePresent===true&&h.stockChromeProfileLoaded===true,
    chromePackage:!!h&&typeof h.chromePackageVersion==='string'&&VERSION.test(h.chromePackageVersion)};
  return {checks,ready:Object.values(checks).every(Boolean),namespaceProbe:{attempted:false,status:'not_applicable_chrome_profile'},
    facts:{platform:s.platform==='linux'?'linux':'other',arch:s.arch==='x64'?'x64':'other',uid:uid?s.uid:null,euid:uid?s.euid:null,
      nodeVersion:version,ubuntu2404:s.ubuntu2404===true,noNewPrivs:[0,1].includes(s.noNewPrivs)?s.noNewPrivs:null,
      seccomp:[0,1,2].includes(s.seccomp)?s.seccomp:null,memoryMiB:Number.isSafeInteger(s.memoryMiB)&&s.memoryMiB>=0?s.memoryMiB:null,
      cpus:Number.isSafeInteger(s.cpus)&&s.cpus>=0?s.cpus:null,chromePackageVersion:checks.chromePackage?h.chromePackageVersion:null,
      fileMetadata:{chrome:fileMetadata(s.binary,'chrome'),helper:fileMetadata(s.helper,'helper')}}};
}
function preflight(io={}) {return assess((io.collect||collect)());}
module.exports={ENV,safeCommand,packageVersion,collectHostFacts,collect,assess,preflight,file,fileMetadata};
