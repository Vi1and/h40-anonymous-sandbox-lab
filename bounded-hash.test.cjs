'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const {MAX_FILE_BYTES,CHUNK_BYTES,digest,readStableFile,hashReviewedFile,readPseudo}=require('./bounded-hash.cjs');
const {syntheticIo}=require('./synthetic-io.cjs');
const path='/opt/google/chrome/chrome';
function fixture(){const bytes=Buffer.from('SYNTHETIC executable');return {bytes,io:syntheticIo({[path]:bytes}),spec:{sizeBytes:bytes.length,sha256:digest(bytes)}};}
test('reviewed Chrome-sized synthetic stream is hashed beyond old256MiB without a full-file allocation',()=>{
  const size=311631176,chunk=Buffer.alloc(CHUNK_BYTES,0x61),expected=crypto.createHash('sha256');
  for(let at=0;at<size;at+=chunk.length)expected.update(chunk.subarray(0,Math.min(chunk.length,size-at)));
  const f=fixture(),base=f.io.stat(path);let reads=0,maxRead=0;
  f.io.stat=()=>({...base,size});f.io.fstat=()=>f.io.stat();
  f.io.readChunk=(fd,b,offset,length,position)=>{reads++;maxRead=Math.max(maxRead,length);const n=Math.min(length,Math.max(0,size-position));b.fill(0x61,offset,offset+n);return n;};
  const r=hashReviewedFile(path,{sizeBytes:size,sha256:expected.digest('hex')},f.io);
  assert.equal(r.status,'hashed');assert.equal(r.sizeBytes,size);assert.ok(reads>4096);assert.ok(maxRead<=65536);
  assert.equal(f.io.opens.length,1);assert.equal(f.io.closes.length,1);
});
test('oversize or unreviewed size/hash prevents opening a payload',()=>{
  for(const spec of [{sizeBytes:MAX_FILE_BYTES+1,sha256:'a'.repeat(64)},{sizeBytes:0,sha256:'a'.repeat(64)},
    {sizeBytes:1,sha256:null},{sizeBytes:-1,sha256:'a'.repeat(64)},{}]) {
    const f=fixture();assert.equal(hashReviewedFile(path,spec,f.io).status,'reviewed_identity_unavailable');assert.equal(f.io.opens.length,0);
  }
  const f=fixture(),base=f.io.stat(path);f.io.stat=()=>({...base,size:MAX_FILE_BYTES+1});
  assert.equal(readStableFile(path,MAX_FILE_BYTES,f.io).status,'oversized');assert.equal(f.io.opens.length,0);
});
test('wrong reviewed bytes or smaller observed file never matches exact identity',()=>{
  const f=fixture();assert.equal(hashReviewedFile(path,{...f.spec,sha256:'a'.repeat(64)},f.io).status,'reviewed_identity_mismatch');
  assert.equal(hashReviewedFile(path,{...f.spec,sizeBytes:f.spec.sizeBytes+1},f.io).status,'reviewed_identity_mismatch');
});
test('getters and proxies in reviewed specifications are rejected without invoking traps',()=>{
  let calls=0;const trap=()=>{calls++;throw Error('SYNTHETIC_PRIVATE');};
  const accessor={};Object.defineProperty(accessor,'sizeBytes',{get:trap});
  for(const spec of [accessor,new Proxy({},{get:trap,getOwnPropertyDescriptor:trap})])
    assert.equal(hashReviewedFile(path,spec,fixture().io).status,'reviewed_identity_unavailable');
  assert.equal(calls,0);
});
test('symlink/nonregular/incomplete metadata is rejected before open',()=>{
  for(const mutate of [s=>({...s,isFile:()=>false}),s=>({...s,ino:undefined}),s=>({...s,mtimeMs:NaN})]) {
    const f=fixture(),base=f.io.stat(path);f.io.stat=()=>mutate(base);
    assert.equal(hashReviewedFile(path,f.spec,f.io).status,'not_regular_or_metadata_unknown');assert.equal(f.io.opens.length,0);
  }
});
test('descriptor/path substitution, post-read metadata change, growth and early EOF are closed failures',()=>{
  for(const kind of ['descriptor','path','mtime','growth','short','throw']) {
    const f=fixture(),base=f.io.stat(path),oldStat=f.io.stat,oldFstat=f.io.fstat,oldRead=f.io.readChunk;
    let statCalls=0,fstatCalls=0;
    if(kind==='descriptor')f.io.fstat=()=>({...base,ino:2});
    if(kind==='path')f.io.stat=()=>++statCalls===1?base:{...base,ino:2};
    if(kind==='mtime')f.io.fstat=fd=>++fstatCalls===1?oldFstat(fd):{...base,mtimeMs:2};
    if(kind==='growth')f.io.readChunk=(fd,b,o,l,p)=>p===f.spec.sizeBytes?1:oldRead(fd,b,o,l,p);
    if(kind==='short')f.io.readChunk=()=>0;
    if(kind==='throw')f.io.readChunk=()=>{throw Error('SYNTHETIC_PRIVATE');};
    const r=hashReviewedFile(path,f.spec,f.io);assert.notEqual(r.status,'hashed');assert.equal(r.sha256,null);
    assert.equal(f.io.closes.length,1);assert.equal(JSON.stringify(r).includes('PRIVATE'),false);
  }
});
test('read deadline and call budget do not expose partial hashes',()=>{
  const f=fixture();let t=0;f.io.now=()=>t++===0?0:30001;
  assert.equal(hashReviewedFile(path,f.spec,f.io).status,'read_budget_exceeded');assert.equal(f.io.closes.length,1);
  const slow=fixture(),base=slow.io.stat(path);let reads=0;
  slow.io.stat=()=>({...base,size:20000});slow.io.fstat=()=>slow.io.stat();
  slow.io.readChunk=(fd,b,o)=>{reads++;b[o]=0x61;return 1;};
  const r=hashReviewedFile(path,{sizeBytes:20000,sha256:'a'.repeat(64)},slow.io);
  assert.equal(r.status,'read_budget_exceeded');assert.equal(r.sha256,null);assert.equal(reads,16384);
});
test('fixed virtual metadata can have stat size0 without treating kernel content as file growth',()=>{
  const io=syntheticIo({'/proc/self/status':{bytes:Buffer.from('NoNewPrivs:\t1\n'),statSize:0}});
  const r=readPseudo('/proc/self/status',io);assert.equal(r.status,'read');assert.equal(r.text,'NoNewPrivs:\t1\n');
  assert.equal(io.closes.length,1);assert.equal(readPseudo('/home/SYNTHETIC_PRIVATE',io).status,'virtual_path_rejected');
});
test('sysfs declared4096bytes with2actualbytes is a bounded virtual snapshot',()=>{
  const path='/sys/module/apparmor/parameters/enabled',io=syntheticIo({[path]:{bytes:Buffer.from('Y\n'),statSize:4096}});
  const r=readPseudo(path,io);assert.equal(r.status,'read');assert.equal(r.text,'Y\n');assert.equal(io.closes.length,1);
});
test('virtual symlink/error/identitychange/deadline are unknown without raw errors',()=>{
  const path='/proc/self/status';
  for(const kind of ['symlink','read','identity','time']) {
    const io=syntheticIo({[path]:{bytes:Buffer.from('NoNewPrivs:\t1\n'),statSize:0}}),base=io.stat(path);
    if(kind==='symlink')io.stat=()=>({...base,isFile:()=>false,isSymbolicLink:()=>true});
    if(kind==='read')io.readChunk=()=>{throw Error('SYNTHETIC_PRIVATE');};
    if(kind==='identity')io.fstat=()=>({...base,ino:2});
    if(kind==='time'){let n=0;io.now=()=>n++===0?0:1001;}
    const r=readPseudo(path,io);assert.equal(r.status,'virtual_read_unavailable');assert.equal(JSON.stringify(r).includes('PRIVATE'),false);
  }
});
test('virtual content cap and invalid UTF8 are finite unknown outcomes',()=>{
  for(const bytes of [Buffer.alloc(65537),Buffer.from([0xff])]) {
    const io=syntheticIo({'/proc/self/status':{bytes,statSize:0}});
    assert.equal(readPseudo('/proc/self/status',io).status,'virtual_read_unavailable');assert.equal(io.closes.length,1);
  }
});
