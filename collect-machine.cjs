'use strict';
// Future VM metadata ONLY. No child_process, browser, network, ENV or installation ports.
const fs=require('node:fs');
const {identity,readStableFile,readBoundedText,readPseudo}=require('./bounded-hash.cjs');
const ONE_MIB=1024*1024,MAX_ENTRIES=256,MAX_HANDLER_ENTRIES=1024,
  MAX_DIRECTORY_RECORDS=6*MAX_ENTRIES,MAX_PUBLIC_BYTES=512*1024;
const FIXED={
  chrome_defaults:['/etc/default/google-chrome'],
  apt_main:['/etc/apt/apt.conf'],dpkg_main:['/etc/dpkg/dpkg.cfg'],
  trigger_registry:['/var/lib/dpkg/triggers/File','/var/lib/dpkg/triggers/Unincorp','/var/lib/dpkg/triggers/Lock'],
  package_admin:['/var/lib/dpkg/statoverride','/var/lib/dpkg/diversions'],
  chrome_old_scripts:['preinst','postinst','prerm','postrm','config','triggers'].map(s=>'/var/lib/dpkg/info/google-chrome-stable.'+s),
  stock_protection:['/etc/apparmor.d/chrome','/sys/module/apparmor/parameters/enabled',
    '/proc/sys/kernel/apparmor_restrict_unprivileged_userns','/proc/sys/kernel/unprivileged_userns_clone',
    '/proc/sys/user/max_user_namespaces'],
  system_targets:['/usr/bin/xdg-icon-resource','/usr/bin/xdg-desktop-menu','/usr/bin/xdg-mime',
    '/usr/bin/update-alternatives','/usr/bin/update-mime-database','/usr/bin/update-desktop-database',
    '/usr/bin/desktop-file-install','/usr/sbin/apparmor_parser','/usr/sbin/ldconfig','/usr/bin/run-parts',
    '/usr/lib/needrestart/apt-pinvoke','/usr/sbin/needrestart','/etc/cron.daily/google-chrome'],
  browser_payload:['/opt/google/chrome/chrome','/opt/google/chrome/chrome-sandbox']
};
const DIRECTORIES=[
  {role:'apt_parts',path:'/etc/apt/apt.conf.d',match:()=>true},
  {role:'dpkg_parts',path:'/etc/dpkg/dpkg.cfg.d',match:()=>true},
  {role:'trigger_entries',path:'/var/lib/dpkg/triggers',match:n=>!['File','Unincorp','Lock'].includes(n)},
  {role:'registered_trigger_handlers',path:'/var/lib/dpkg/info',match:n=>n.endsWith('.triggers')},
  {role:'pending_dpkg_updates',path:'/var/lib/dpkg/updates',match:()=>true},
  {role:'vendor_cron',path:'/opt/google/chrome/cron',match:()=>true}
];
function finiteStat(s) {
  const number=(n,max)=>Number.isSafeInteger(n)&&n>=0&&n<=max?n:null;
  return {type:s.isFile()?'regular_file':s.isSymbolicLink()?'symlink':s.isDirectory()?'directory':'other',
    uid:number(s.uid,0xffffffff),gid:number(s.gid,0xffffffff),
    modeOctal:number(s.mode,0xffffffff)===null?null:(s.mode&0o7777).toString(8).padStart(4,'0'),
    sizeBytes:number(s.size,Number.MAX_SAFE_INTEGER)};
}
function observe(path,role,ordinal,io) {
  const coordinationLock=role==='trigger_registry'&&ordinal===3&&path==='/var/lib/dpkg/triggers/Lock';
  const lockFields=coordinationLock?{contentReadAttempted:false,contentState:'not_read',lockState:'unknown'}:{};
  let metadata,before;
  try {const s=(io.stat||fs.lstatSync)(path);metadata=finiteStat(s);before=identity(s);}
  catch(e) {return {role,ordinal,status:e?.code==='ENOENT'?'absent':'unavailable',type:'unknown',uid:null,gid:null,modeOctal:null,sizeBytes:null,sha256:null,...lockFields};}
  if(metadata.type!=='regular_file')return {role,ordinal,status:'nonregular_not_followed',...metadata,sha256:null,...lockFields};
  if(coordinationLock&&(!before||Object.values(metadata).some(v=>v===null)))
    return {role,ordinal,status:'metadata_unavailable',...metadata,sha256:null,...lockFields};
  const bound=role==='browser_payload'?512*ONE_MIB:role==='system_targets'?32*ONE_MIB:8*ONE_MIB;
  const pseudo=role==='stock_protection'&&ordinal>1;
  // Coordination metadata does not require opening the lock or imply a lock-free state.
  const result=coordinationLock?null:pseudo?readPseudo(path,io):readStableFile(path,bound,io);
  let same=false;
  try {const after=identity((io.stat||fs.lstatSync)(path));same=before!==null&&after!==null&&Object.keys(before).every(k=>before[k]===after[k]);}catch{}
  if(!same)return {role,ordinal,status:'changed',...metadata,sha256:null,...lockFields};
  if(coordinationLock)return {role,ordinal,status:'coordination_metadata_observed',...metadata,sha256:null,...lockFields};
  if(pseudo)return {role,ordinal,status:result.status==='read'?'snapshot_read':result.status,...metadata,
    sha256:null,snapshotSha256:result.status==='read'?result.sha256:null};
  return {role,ordinal,status:result.status,...metadata,sha256:result.sha256};
}
function scan(directory,io,limit) {
  let names;
  try {
    const s=(io.stat||fs.lstatSync)(directory.path);
    if(!s.isDirectory())return {status:'not_directory',names:[],skippedCount:0};
    names=(io.list||fs.readdirSync)(directory.path);
    if(!Array.isArray(names)||names.length>16384||names.some(n=>typeof n!=='string'||!/^[A-Za-z0-9][A-Za-z0-9_.:+-]{0,255}$/.test(n)))
      return {status:'listing_unavailable',names:[],skippedCount:0};
    const selected=names.filter(directory.match).sort();
    if(new Set(selected).size!==selected.length)return {status:'listing_unavailable',names:[],skippedCount:0};
    return {status:selected.length>limit?'truncated':'listed',names:selected.slice(0,limit),
      skippedCount:Math.min(16384,Math.max(0,selected.length-limit))};
  } catch(e) {return {status:e?.code==='ENOENT'?'absent':'listing_unavailable',names:[],skippedCount:0};}
}
function packageState(io) {
  const r=readBoundedText('/var/lib/dpkg/status',32*ONE_MIB,io);
  const unknown={status:'unknown',chromePackageState:'unknown',chromeVersion:null,chromeArchitecture:null,
    pendingPackageCount:null,awaitedPackageCount:null};
  if(r.status!=='read')return unknown;
  const text=r.text;
  if(text.includes('\0'))return unknown;
  const blocks=text.split(/\r?\n\r?\n/),chrome=blocks.filter(b=>/^Package: google-chrome-stable\r?$/m.test(b));
  if(chrome.length>1)return unknown;
  let state='absent',version=null,architecture=null;
  if(chrome.length===1) {
    const one=(key)=>{const a=[...chrome[0].matchAll(new RegExp('^'+key+': ([^\\r\\n]*)\\r?$','gm'))];return a.length===1?a[0][1]:null;};
    const raw=one('Status');state=raw==='install ok installed'?'installed':raw==='install ok unpacked'?'unpacked':'other';
    const v=one('Version'),arch=one('Architecture');
    if(typeof v!=='string'||!/^\d[A-Za-z0-9.+:~-]{0,95}$/.test(v)||!['amd64','arm64','i386','all'].includes(arch))return unknown;
    version=v;architecture=arch;
  }
  return {status:'observed',chromePackageState:state,chromeVersion:version,chromeArchitecture:architecture,
    pendingPackageCount:Math.min(100000,blocks.filter(b=>/^Triggers-Pending: [^\r\n]+/m.test(b)).length),
    awaitedPackageCount:Math.min(100000,blocks.filter(b=>/^Triggers-Awaited: [^\r\n]+/m.test(b)).length)};
}
function processProtection(io) {
  const r=readPseudo('/proc/self/status',io);
  const out={noNewPrivs:null,seccomp:null,capEffZero:null};
  if(r.status!=='read')return out;
  const get=key=>{const a=[...r.text.matchAll(new RegExp('^'+key+':\\s*([0-9a-fA-F]+)\\s*$','gm'))];return a.length===1?a[0][1]:null;};
  const n=get('NoNewPrivs'),s=get('Seccomp'),c=get('CapEff');
  return {noNewPrivs:/^[01]$/.test(n??'')?Number(n):null,seccomp:/^[012]$/.test(s??'')?Number(s):null,
    capEffZero:typeof c==='string'&&/^[0-9a-fA-F]{1,16}$/.test(c)?/^0+$/.test(c):null};
}
function collect(io={}) {
  const files=[],directories=[];
  for(const [role,paths] of Object.entries(FIXED))paths.forEach((p,i)=>files.push(observe(p,role,i+1,io)));
  let remainingDirectoryRecords=MAX_DIRECTORY_RECORDS;
  for(const directory of DIRECTORIES) {
    const roleLimit=directory.role==='registered_trigger_handlers'?MAX_HANDLER_ENTRIES:MAX_ENTRIES;
    const listing=scan(directory,io,Math.min(roleLimit,remainingDirectoryRecords));
    remainingDirectoryRecords-=listing.names.length;
    directories.push({role:directory.role,status:listing.status,count:listing.names.length,skippedCount:listing.skippedCount});
    listing.names.forEach((name,i)=>files.push(observe(directory.path+'/'+name,directory.role,i+1,io)));
  }
  const state=packageState(io),protection=processProtection(io);
  const complete=files.every(f=>f.role==='trigger_registry'&&f.ordinal===3
    ?f.status==='coordination_metadata_observed'
    :['hashed','snapshot_read','absent','nonregular_not_followed'].includes(f.status))
    &&directories.every(d=>['listed','absent'].includes(d.status))&&state.status==='observed'
    &&Object.values(protection).every(v=>v!==null);
  return {schemaVersion:1,mode:'new_vm_metadata_only',collectionComplete:complete,
    installationAllowed:false,installationPerformed:false,browserLaunchPermitted:false,browserAttempted:false,
    commerceReady:false,quoteVerified:false,semanticHookAudit:'not_performed',
    runtimeIdentityVerified:false,freshVmVerified:false,files,directories,packageState:state,processProtection:protection,
    unknowns:['new_vm_identity','transitive_hook_semantics','system_target_dependencies','package_authentication_on_new_vm',
      'dpkg_coordination_lock_state',
      'same_version_reinstall_plan','sandbox_runtime','microsoft_commerce_auth','fresh_80_quote']};
}
if(require.main===module) {
  if(process.argv.length!==3||process.argv[2]!=='--collect-metadata-only')process.exitCode=2;
  else if(process.platform!=='linux') {
    console.log(JSON.stringify({mode:'new_vm_metadata_only',status:'linux_required',installationAllowed:false,browserAttempted:false}));process.exitCode=1;
  } else {
    try {const r=collect(),json=JSON.stringify(r);
      if(Buffer.byteLength(json)+1>MAX_PUBLIC_BYTES)throw Error('output_bound');
      console.log(json);process.exitCode=r.collectionComplete?0:1;}
    catch {console.log(JSON.stringify({mode:'new_vm_metadata_only',status:'collection_unavailable',installationAllowed:false,browserAttempted:false}));process.exitCode=1;}
  }
}
module.exports={FIXED,DIRECTORIES,MAX_PUBLIC_BYTES,collect,packageState,processProtection};
