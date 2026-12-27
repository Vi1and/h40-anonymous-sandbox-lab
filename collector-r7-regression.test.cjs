'use strict';
// Independent R7 regressions. All filesystem observations use synthetic-io; no CLI/process/host reads.
const test=require('node:test'),assert=require('node:assert/strict');
const {collect,FIXED,DIRECTORIES,MAX_PUBLIC_BYTES}=require('./collect-machine.cjs');
const {syntheticIo}=require('./synthetic-io.cjs');
const LOCK='/var/lib/dpkg/triggers/Lock',HANDLERS='registered_trigger_handlers';
const PERMISSIONS=['installationAllowed','installationPerformed','browserLaunchPermitted','browserAttempted',
  'commerceReady','quoteVerified','runtimeIdentityVerified','freshVmVerified'];
function fixture(){
  const files={'/var/lib/dpkg/status':Buffer.from('Package: google-chrome-stable\nStatus: install ok installed\nArchitecture: amd64\nVersion: 158.0.8127.88-1\n\n'),
    '/proc/self/status':{bytes:Buffer.from('NoNewPrivs:\t1\nSeccomp:\t0\nCapEff:\t0000000000000000\n'),statSize:0}};
  for(const [role,paths]of Object.entries(FIXED))for(const path of paths)
    files[path]=role==='stock_protection'&&path!=='/etc/apparmor.d/chrome'
      ?{bytes:Buffer.from('1\n'),statSize:4096}:Buffer.from('SYNTHETIC_PRIVATE_FIXED_BODY');
  files[LOCK]={bytes:Buffer.alloc(0),mode:0o100600,statSize:0};
  const io=syntheticIo(files,Object.fromEntries(DIRECTORIES.map(d=>[d.path,[]]))),open=io.open;
  io.lockOpenAttempts=0;io.lockReadAttempts=0;
  io.open=(path,flags)=>{if(path===LOCK){io.lockOpenAttempts++;throw Object.assign(Error('SYNTHETIC_PRIVATE_LOCK_ERROR'),{code:'EACCES'});}return open(path,flags);};
  // A metadata-only lock branch must not use a whole-file read fallback either.
  io.read=path=>{if(path===LOCK)io.lockReadAttempts++;throw Error('SYNTHETIC_PRIVATE_READ_FALLBACK');};
  return io;
}
function fill(io,role,count,bytes=Buffer.from('SYNTHETIC_PRIVATE_DYNAMIC_BODY')){
  const directory=DIRECTORIES.find(d=>d.role===role);assert.ok(directory,'known synthetic role');
  const suffix=role===HANDLERS?'.triggers':'';
  const names=Array.from({length:count},(_,i)=>'SYNTHETIC_PRIVATE_'+String(i).padStart(5,'0')+suffix);
  io.directories[directory.path]=names;
  for(const name of names)io.files[directory.path+'/'+name]=bytes;
}
const directory=(report,role)=>report.directories.find(d=>d.role===role);
const records=(report,role)=>report.files.filter(f=>f.role===role);
function lockRecord(report){return report.files.find(f=>f.role==='trigger_registry'&&f.ordinal===3);}
function noPermissions(report){
  for(const name of PERMISSIONS)assert.equal(report[name],false,name);
  assert.equal(report.semanticHookAudit,'not_performed');
}
function noLockContentIo(io){
  assert.equal(io.lockOpenAttempts,0,'coordination Lock is never opened');
  assert.equal(io.lockReadAttempts,0,'coordination Lock is never read');
  assert.equal(io.opens.some(x=>x.path===LOCK),false);
}
function metadataOnlyLock(report,io){
  const lock=lockRecord(report);assert.ok(lock);
  assert.equal(lock.status,'coordination_metadata_observed');assert.equal(lock.type,'regular_file');
  assert.equal(lock.sha256,null);assert.equal(lock.contentReadAttempted,false);
  assert.equal(lock.contentState,'not_read');assert.equal(lock.lockState,'unknown');
  noLockContentIo(io);
}
function privacy(report){
  const text=JSON.stringify(report);
  for(const sentinel of ['PRIVATE','SYNTHETIC','/etc/','/var/','/opt/','/proc/','/home/','EACCES'])
    assert.equal(text.includes(sentinel),false,'no private body/name/path/error: '+sentinel);
  assert.ok(Buffer.byteLength(text)+1<=512*1024,'public report remains within prior output cap');
}

test('R7 reproduces505 handlers and inaccessible root0600 size0 Lock as complete metadata, never a permission grant',()=>{
  const io=fixture();fill(io,HANDLERS,505);const report=collect(io);
  assert.equal(report.collectionComplete,true);assert.equal(directory(report,HANDLERS).status,'listed');
  assert.equal(directory(report,HANDLERS).count,505);assert.equal(directory(report,HANDLERS).skippedCount,0);
  assert.equal(records(report,HANDLERS).length,505);
  for(const row of records(report,HANDLERS))assert.equal(row.status,'hashed');
  metadataOnlyLock(report,io);const lock=lockRecord(report);
  assert.equal(lock.uid,0);assert.equal(lock.gid,0);assert.equal(lock.modeOctal,'0600');assert.equal(lock.sizeBytes,0);
  noPermissions(report);privacy(report);
});

test('R7 handler-specific1024/1025 boundary is listed/truncated without expanding other roles',()=>{
  for(const count of [1024,1025]) {
    const io=fixture();fill(io,HANDLERS,count);const report=collect(io),d=directory(report,HANDLERS);
    assert.equal(report.collectionComplete,count===1024);assert.equal(d.status,count===1024?'listed':'truncated');
    assert.equal(d.count,1024);assert.equal(d.skippedCount,count-1024);assert.equal(records(report,HANDLERS).length,1024);
    metadataOnlyLock(report,io);noPermissions(report);privacy(report);
  }
});

test('R7 preserves256 cap for every other role with explicit257th omission',()=>{
  for(const role of ['apt_parts','dpkg_parts','trigger_entries','pending_dpkg_updates','vendor_cron']) {
    const io=fixture();fill(io,role,257);const report=collect(io),d=directory(report,role);
    assert.equal(report.collectionComplete,false);assert.equal(d.status,'truncated');assert.equal(d.count,256);assert.equal(d.skippedCount,1);
    assert.equal(records(report,role).length,256);noPermissions(report);noLockContentIo(io);privacy(report);
  }
});

test('R7 global directory budget remains1536:512 prior +1024 handlers fits exactly',()=>{
  const io=fixture();fill(io,'apt_parts',256);fill(io,'dpkg_parts',256);fill(io,HANDLERS,1024);
  const report=collect(io);assert.equal(report.collectionComplete,true);
  assert.equal(report.directories.reduce((n,d)=>n+d.count,0),1536);
  assert.equal(directory(report,HANDLERS).count,1024);
  assert.equal(report.files.length,Object.values(FIXED).reduce((n,p)=>n+p.length,0)+1536);
  noPermissions(report);metadataOnlyLock(report,io);privacy(report);
});

test('R7 one record beyond global1536 remains omitted/incomplete even below its own role cap',()=>{
  const io=fixture();fill(io,'apt_parts',256);fill(io,'dpkg_parts',256);fill(io,HANDLERS,1024);fill(io,'pending_dpkg_updates',1);
  const report=collect(io),d=directory(report,'pending_dpkg_updates');
  assert.equal(report.collectionComplete,false);assert.equal(report.directories.reduce((n,x)=>n+x.count,0),1536);
  assert.equal(d.count,0);assert.equal(d.skippedCount,1);assert.equal(d.status,'truncated');
  assert.equal(records(report,'pending_dpkg_updates').length,0);noPermissions(report);noLockContentIo(io);privacy(report);
});

test('R7 static-order global budget:768 prior +1024 handlers selects768 and reports256 omitted',()=>{
  const io=fixture();for(const role of ['apt_parts','dpkg_parts','trigger_entries'])fill(io,role,256);fill(io,HANDLERS,1024);
  const report=collect(io),d=directory(report,HANDLERS);
  assert.equal(report.collectionComplete,false);assert.equal(d.count,768);assert.equal(d.skippedCount,256);assert.equal(d.status,'truncated');
  assert.equal(report.directories.reduce((n,x)=>n+x.count,0),1536);noPermissions(report);noLockContentIo(io);privacy(report);
});

test('R7 real505 workload plus all other full roles is still bounded1536, final role only7 of256',()=>{
  const io=fixture();for(const d of DIRECTORIES)fill(io,d.role,d.role===HANDLERS?505:256);
  const report=collect(io),d=directory(report,'vendor_cron');
  assert.equal(report.collectionComplete,false);assert.equal(report.directories.reduce((n,x)=>n+x.count,0),1536);
  assert.equal(directory(report,HANDLERS).count,505);assert.equal(d.count,7);assert.equal(d.skippedCount,249);assert.equal(d.status,'truncated');
  noPermissions(report);noLockContentIo(io);privacy(report);
});

test('R7 role and global overflow count every omitted handler without hiding either truncation',()=>{
  const io=fixture();for(const role of ['apt_parts','dpkg_parts','trigger_entries'])fill(io,role,256);fill(io,HANDLERS,1500);
  const report=collect(io),d=directory(report,HANDLERS);
  assert.equal(report.collectionComplete,false);assert.equal(d.count,768);assert.equal(d.skippedCount,732);assert.equal(d.status,'truncated');
  assert.equal(report.directories.reduce((n,x)=>n+x.count,0),1536);noPermissions(report);noLockContentIo(io);privacy(report);
});

test('R7 omitted paths receive zero stat/open calls before or after directory budget exhaustion',()=>{
  const io=fixture();for(const role of ['apt_parts','dpkg_parts','trigger_entries'])fill(io,role,256);
  fill(io,HANDLERS,1500);fill(io,'pending_dpkg_updates',1);
  const handlers=DIRECTORIES.find(d=>d.role===HANDLERS),pending=DIRECTORIES.find(d=>d.role==='pending_dpkg_updates');
  const omitted=new Set([...io.directories[handlers.path].slice(768).map(n=>handlers.path+'/'+n),
    ...io.directories[pending.path].map(n=>pending.path+'/'+n)]);
  const stat=io.stat,open=io.open;let omittedStats=0,omittedOpens=0;
  io.stat=path=>{if(omitted.has(path)){omittedStats++;throw Error('SYNTHETIC_PRIVATE_OMITTED_STAT');}return stat(path);};
  io.open=(path,flags)=>{if(omitted.has(path)){omittedOpens++;throw Error('SYNTHETIC_PRIVATE_OMITTED_OPEN');}return open(path,flags);};
  const report=collect(io);
  assert.equal(report.collectionComplete,false);assert.equal(directory(report,HANDLERS).count,768);
  assert.equal(directory(report,HANDLERS).skippedCount,732);
  assert.equal(directory(report,'pending_dpkg_updates').count,0);
  assert.equal(directory(report,'pending_dpkg_updates').skippedCount,1);
  assert.equal(omittedStats,0);assert.equal(omittedOpens,0);
  noPermissions(report);noLockContentIo(io);privacy(report);
});

test('R7 nonempty Lock also stays metadata-only: no contents/readability/held-state claims',()=>{
  const io=fixture();io.files[LOCK]={bytes:Buffer.from('SYNTHETIC_PRIVATE_LOCK_CONTENT'),mode:0o100600};
  const report=collect(io);assert.equal(report.collectionComplete,true);metadataOnlyLock(report,io);noPermissions(report);privacy(report);
  assert.equal(lockRecord(report).sizeBytes,Buffer.byteLength('SYNTHETIC_PRIVATE_LOCK_CONTENT'));
});

test('R7 absent/symlink/unavailable/changing/malformed Lock stays incomplete without opening it',()=>{
  for(const kind of ['absent','symlink','unavailable','changed','directory','invalid_uid','invalid_gid','invalid_mode','invalid_size','invalid_time']) {
    const io=fixture(),stat=io.stat;let lockStats=0;
    if(kind==='absent')delete io.files[LOCK];
    if(kind==='symlink')io.files[LOCK].symlink=true;
    if(kind==='unavailable')io.stat=path=>{if(path===LOCK)throw Object.assign(Error('SYNTHETIC_PRIVATE'),{code:'EACCES'});return stat(path);};
    if(kind==='changed')io.stat=path=>path===LOCK?{...stat(path),ino:++lockStats===1?1:2}:stat(path);
    if(kind==='directory')io.stat=path=>path===LOCK?{...stat(path),isFile:()=>false,isDirectory:()=>true}:stat(path);
    if(kind==='invalid_uid')io.files[LOCK].metadata={uid:-1};
    if(kind==='invalid_gid')io.files[LOCK].metadata={gid:-1};
    if(kind==='invalid_mode')io.files[LOCK].metadata={mode:'0600'};
    if(kind==='invalid_size')io.files[LOCK].statSize=-1;
    if(kind==='invalid_time')io.files[LOCK].metadata={ctimeMs:NaN};
    const report=collect(io),lock=lockRecord(report);
    assert.equal(report.collectionComplete,false);assert.ok(lock);assert.notEqual(lock.status,'coordination_metadata_observed');
    assert.equal(lock.sha256,null);noLockContentIo(io);noPermissions(report);privacy(report);
  }
});

test('R7 lock exception never exempts the File/Unincorp trigger registries from real content hashing',()=>{
  const io=fixture(),open=io.open,path='/var/lib/dpkg/triggers/File';
  io.open=(p,flags)=>{if(p===path)throw Error('SYNTHETIC_PRIVATE_REGISTRY_ERROR');return open(p,flags);};
  const report=collect(io);assert.equal(report.collectionComplete,false);
  assert.equal(report.files.find(f=>f.role==='trigger_registry'&&f.ordinal===1).status,'read_unavailable');
  metadataOnlyLock(report,io);noPermissions(report);privacy(report);
});

test('R7 max permitted directory record workload remains512KiB and64KiB per disk read',()=>{
  const io=fixture(),shared=Buffer.alloc(65536,0x61);
  fill(io,'apt_parts',256,shared);fill(io,'dpkg_parts',256,shared);fill(io,HANDLERS,1024,shared);
  // Large valid UID/GID values exercise public field width without allocating a large body per entry.
  for(const directory of DIRECTORIES)for(const name of io.directories[directory.path])
    io.files[directory.path+'/'+name]={bytes:shared,metadata:{uid:4294967295,gid:4294967295},mode:0o100777};
  const report=collect(io);assert.equal(report.collectionComplete,true);assert.equal(MAX_PUBLIC_BYTES,512*1024);
  assert.equal(report.directories.reduce((n,d)=>n+d.count,0),1536);
  assert.ok(io.reads.every(r=>r.length<=65536));metadataOnlyLock(report,io);noPermissions(report);privacy(report);
});
