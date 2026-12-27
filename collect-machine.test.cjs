'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {collect,packageState,FIXED,DIRECTORIES,MAX_PUBLIC_BYTES}=require('./collect-machine.cjs');
const {syntheticIo}=require('./synthetic-io.cjs');
function fixture(){
  const status='Package: google-chrome-stable\nStatus: install ok installed\nArchitecture: amd64\nVersion: 159.0.8154.112-1\n\n'+
    'Package: SYNTHETIC_PRIVATE_OTHER\nTriggers-Pending: SYNTHETIC_PRIVATE_TRIGGER\nTriggers-Awaited: SYNTHETIC_PRIVATE_DEPENDENCY\n\n';
  const files={'/var/lib/dpkg/status':Buffer.from(status),
    '/proc/self/status':{bytes:Buffer.from('NoNewPrivs:\t1\nSeccomp:\t2\nCapEff:\t0000000000000000\n'),statSize:0}};
  const directories=Object.fromEntries(DIRECTORIES.map(d=>[d.path,[]]));
  for(const [role,paths] of Object.entries(FIXED))for(const p of paths)
    files[p]=role==='stock_protection'&&p!=='/etc/apparmor.d/chrome'?{bytes:Buffer.from('1\n'),statSize:4096}:
      Buffer.from('SYNTHETIC_PRIVATE_CONTENT_'+role);
  return syntheticIo(files,directories);
}
test('complete synthetic collection includes fixed defaults, dpkg and trigger roles but never grants install',()=>{
  const io=fixture(),r=collect(io);
  assert.equal(r.collectionComplete,true);assert.equal(r.installationAllowed,false);assert.equal(r.browserLaunchPermitted,false);
  assert.equal(r.browserAttempted,false);assert.equal(r.quoteVerified,false);assert.equal(r.semanticHookAudit,'not_performed');
  for(const role of ['chrome_defaults','dpkg_main','chrome_old_scripts','trigger_registry','package_admin','system_targets'])
    assert.ok(r.files.some(f=>f.role===role));
  for(const role of ['dpkg_parts','registered_trigger_handlers','pending_dpkg_updates','trigger_entries'])
    assert.ok(r.directories.some(d=>d.role===role));
  assert.equal(r.packageState.chromeVersion,'159.0.8154.112-1');assert.equal(r.packageState.pendingPackageCount,1);
  assert.equal(r.packageState.awaitedPackageCount,1);assert.deepEqual(r.processProtection,{noNewPrivs:1,seccomp:2,capEffZero:true});
  const text=JSON.stringify(r);for(const sentinel of ['PRIVATE','/etc/','/home/','SYNTHETIC','google-chrome-stable'])assert.equal(text.includes(sentinel),false);
  assert.equal(text.includes('159.0.8154.112-1'),true);
});
test('dynamic configuration/trigger/script filenames are ordinal metadata without leaking names or bodies',()=>{
  const io=fixture();
  for(const d of DIRECTORIES){const n=d.role==='registered_trigger_handlers'?'SYNTHETIC_PRIVATE.triggers':'SYNTHETIC_PRIVATE';
    io.directories[d.path]=[n];io.files[d.path+'/'+n]=Buffer.from('SYNTHETIC_PRIVATE_BODY');}
  const r=collect(io);assert.equal(r.collectionComplete,true);assert.equal(JSON.stringify(r).includes('PRIVATE'),false);
  for(const d of DIRECTORIES)assert.ok(r.files.some(f=>f.role===d.role&&f.ordinal===1&&f.status==='hashed'));
});
test('unreadable config/registry/listings and malformed filenames do not become empty known inventories',()=>{
  for(const kind of ['stat','read','list','name','directory_symlink']) {
    const io=fixture(),oldStat=io.stat,oldRead=io.readChunk,oldList=io.list;
    if(kind==='stat')io.stat=p=>{if(p==='/etc/dpkg/dpkg.cfg')throw Error('SYNTHETIC_PRIVATE');return oldStat(p);};
    if(kind==='read')io.readChunk=(fd,b,o,l,p)=>{throw Error('SYNTHETIC_PRIVATE');};
    if(kind==='list')io.list=()=>{throw Error('SYNTHETIC_PRIVATE');};
    if(kind==='name')io.list=p=>p==='/etc/dpkg/dpkg.cfg.d'?['../SYNTHETIC_PRIVATE']:oldList(p);
    if(kind==='directory_symlink')io.stat=p=>p==='/etc/dpkg/dpkg.cfg.d'?{isDirectory:()=>false}:oldStat(p);
    const r=collect(io);assert.equal(r.collectionComplete,false);assert.equal(r.installationAllowed,false);
    assert.equal(JSON.stringify(r).includes('PRIVATE'),false);
  }
});
test('missing optional file is explicit absent, observed symlink is not followed or hash-audited',()=>{
  const io=fixture();delete io.files['/etc/apt/apt.conf'];
  io.files['/etc/default/google-chrome']={bytes:Buffer.from('SYNTHETIC_PRIVATE'),symlink:true};
  const r=collect(io),defaults=r.files.find(f=>f.role==='chrome_defaults');
  assert.equal(defaults.status,'nonregular_not_followed');assert.equal(defaults.sha256,null);
  assert.ok(r.files.some(f=>f.role==='apt_main'&&f.status==='absent'));
  assert.equal(io.opens.some(x=>x.path==='/etc/default/google-chrome'),false);assert.equal(r.installationAllowed,false);
});
test('directory count cap explicitly marks truncation and prevents completeness',()=>{
  const io=fixture(),p='/etc/apt/apt.conf.d';io.directories[p]=Array.from({length:257},(_,i)=>'n'+i);
  for(const n of io.directories[p])io.files[p+'/'+n]=Buffer.from('SYNTHETIC');
  const r=collect(io),d=r.directories.find(x=>x.role==='apt_parts');
  assert.equal(d.status,'truncated');assert.equal(d.count,256);assert.equal(d.skippedCount,1);assert.equal(r.collectionComplete,false);
});
test('maximum permitted role inventories fit the finite512KiB public JSON bound',()=>{
  const io=fixture();
  for(const d of DIRECTORIES){io.directories[d.path]=Array.from({length:256},(_,i)=>'n'+i+(d.role==='registered_trigger_handlers'?'.triggers':''));
    for(const n of io.directories[d.path])io.files[d.path+'/'+n]=Buffer.from('SYNTHETIC');}
  const r=collect(io);assert.equal(r.collectionComplete,true);assert.ok(Buffer.byteLength(JSON.stringify(r))+1<MAX_PUBLIC_BYTES);
});
test('malformed/duplicate/oversized package status cannot fabricate a clean installed package or trigger state',()=>{
  for(const text of ['Package: google-chrome-stable\nArchitecture: amd64\nVersion: PRIVATE\n',
    'Package: google-chrome-stable\nArchitecture: amd64\nVersion: 1\n\nPackage: google-chrome-stable\n',
    'Package: google-chrome-stable\nArchitecture: amd64\nVersion: 1\nVersion: 2\n','\0PRIVATE']) {
    const io=fixture();io.files['/var/lib/dpkg/status']=Buffer.from(text);
    assert.equal(packageState(io).status,'unknown');assert.equal(JSON.stringify(packageState(io)).includes('PRIVATE'),false);
  }
  const io=fixture();io.files['/var/lib/dpkg/status']={bytes:Buffer.from(''),statSize:32*1024*1024+1};
  assert.equal(packageState(io).status,'unknown');
});
test('virtual protection hashes are explicitly snapshots, not exact payload hashes',()=>{
  const r=collect(fixture()),snapshots=r.files.filter(f=>f.role==='stock_protection'&&f.ordinal>1);
  assert.equal(snapshots.length,4);for(const row of snapshots){assert.equal(row.status,'snapshot_read');assert.equal(row.sha256,null);assert.match(row.snapshotSha256,/^[a-f0-9]{64}$/);}
});
test('unexpected changes between outer metadata observation and hashing remain Unknown',()=>{
  const io=fixture(),old=io.stat;let n=0;
  io.stat=p=>p==='/etc/default/google-chrome'?{...old(p),ino:++n===1?1:2}:old(p);
  const r=collect(io);assert.equal(r.files.find(f=>f.role==='chrome_defaults').status,'changed');assert.equal(r.collectionComplete,false);
});
