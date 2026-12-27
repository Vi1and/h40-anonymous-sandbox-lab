'use strict';
// Read-only bounded hashing. O_NOFOLLOW + descriptor/path identity checks; no executable loading.
const fs=require('node:fs'),crypto=require('node:crypto'),{types}=require('node:util');
const MAX_FILE_BYTES=512*1024*1024,CHUNK_BYTES=64*1024,MAX_READ_CALLS=16384;
const SHA=/^[a-f0-9]{64}$/;
const digest=b=>crypto.createHash('sha256').update(b).digest('hex');
function own(s,k) {
  if(!s||typeof s!=='object'||types.isProxy(s))return undefined;
  const d=Object.getOwnPropertyDescriptor(s,k);return d&&Object.hasOwn(d,'value')?d.value:undefined;
}
function identity(s) {
  if(!s||!s.isFile()||!Number.isSafeInteger(s.size)||s.size<0)return null;
  const out={};
  for(const key of ['dev','ino','size','mode','uid','gid','mtimeMs','ctimeMs']) {
    if(typeof s[key]!=='number'||!Number.isFinite(s[key]))return null;
    out[key]=s[key];
  }
  return out;
}
const same=(a,b)=>a!==null&&b!==null&&Object.keys(a).every(k=>a[k]===b[k]);
function readStableFile(path,maximum=MAX_FILE_BYTES,io={},consume=()=>{}) {
  const lstat=io.stat||fs.lstatSync,open=io.open||fs.openSync,fstat=io.fstat||fs.fstatSync,
    read=io.readChunk||fs.readSync,close=io.close||fs.closeSync,now=io.now||Date.now;
  const failed=reason=>({status:reason,sizeBytes:null,sha256:null});
  if(!Number.isSafeInteger(maximum)||maximum<0||maximum>MAX_FILE_BYTES)return failed('invalid_bound');
  let fd,closed=false;
  try {
    const before=identity(lstat(path));
    if(!before)return failed('not_regular_or_metadata_unknown');
    if(before.size>maximum)return failed('oversized');
    fd=open(path,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW||0)|(fs.constants.O_NONBLOCK||0));
    if(!same(before,identity(fstat(fd))))return failed('changed');
    const started=now(),hash=crypto.createHash('sha256'),chunk=Buffer.alloc(CHUNK_BYTES);
    let position=0,calls=0;
    while(position<before.size) {
      if(++calls>MAX_READ_CALLS||now()-started>30000)return failed('read_budget_exceeded');
      const requested=Math.min(CHUNK_BYTES,before.size-position),n=read(fd,chunk,0,requested,position);
      if(!Number.isSafeInteger(n)||n<=0||n>requested)return failed('short_or_invalid_read');
      const bytes=chunk.subarray(0,n);hash.update(bytes);consume(bytes);position+=n;
    }
    if(read(fd,chunk,0,1,position)!==0)return failed('grew');
    if(!same(before,identity(fstat(fd)))||!same(before,identity(lstat(path))))return failed('changed');
    close(fd);closed=true;
    return {status:'hashed',sizeBytes:before.size,sha256:hash.digest('hex')};
  } catch {return failed('read_unavailable');}
  finally {if(fd!==undefined&&!closed)try{close(fd);}catch{}}
}
function hashReviewedFile(path,spec,io={}) {
  const size=own(spec,'sizeBytes'),sha=own(spec,'sha256');
  if(!Number.isSafeInteger(size)||size<=0||size>MAX_FILE_BYTES||typeof sha!=='string'||!SHA.test(sha))
    return {status:'reviewed_identity_unavailable',sizeBytes:null,sha256:null};
  const out=readStableFile(path,size,io);
  if(out.status!=='hashed')return out;
  if(out.sizeBytes!==size||out.sha256!==sha)return {status:'reviewed_identity_mismatch',sizeBytes:out.sizeBytes,sha256:null};
  return out;
}
function readBoundedText(path,maximum,io={}) {
  // Only for fixed public system metadata, never arbitrary caller/profile paths.
  const chunks=[];
  const out=readStableFile(path,maximum,io,b=>chunks.push(Buffer.from(b)));
  if(out.status!=='hashed')return {status:out.status,text:null};
  try{return {status:'read',text:new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks))};}
  catch{return {status:'invalid_text',text:null};}
}
const PSEUDO_PATHS=new Set(['/proc/self/status','/sys/module/apparmor/parameters/enabled',
  '/proc/sys/kernel/apparmor_restrict_unprivileged_userns','/proc/sys/kernel/unprivileged_userns_clone',
  '/proc/sys/user/max_user_namespaces']);
function readPseudo(path,io={}) {
  if(!PSEUDO_PATHS.has(path))return {status:'virtual_path_rejected',text:null,sha256:null};
  const stat=io.stat||fs.lstatSync,open=io.open||fs.openSync,fstat=io.fstat||fs.fstatSync,
    read=io.readChunk||fs.readSync,close=io.close||fs.closeSync,now=io.now||Date.now;
  let fd;
  try {
    const before=identity(stat(path));if(!before)throw Error('metadata');
    fd=open(path,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW||0)|(fs.constants.O_NONBLOCK||0));
    if(!same(before,identity(fstat(fd))))throw Error('changed');
    const chunk=Buffer.alloc(4096),chunks=[],started=now();let total=0;
    // procfs/sysfs often reports size zero or 4096 regardless of content. Fixed 64 KiB cap.
    for(let i=0;i<65;i++) {
      if(now()-started>1000)throw Error('deadline');
      const n=read(fd,chunk,0,Math.min(chunk.length,65537-total),null);
      if(!Number.isSafeInteger(n)||n<0||n>chunk.length)throw Error('read');
      total+=n;if(total>65536)throw Error('size');
      if(n===0) {
        if(!same(before,identity(fstat(fd)))||!same(before,identity(stat(path))))throw Error('changed');
        const bytes=Buffer.concat(chunks),text=new TextDecoder('utf-8',{fatal:true}).decode(bytes);
        close(fd);fd=undefined;return {status:'read',text,sha256:digest(bytes)};
      }
      chunks.push(Buffer.from(chunk.subarray(0,n)));
    }
    throw Error('budget');
  } catch {return {status:'virtual_read_unavailable',text:null,sha256:null};}
  finally {if(fd!==undefined)try{close(fd);}catch{}}
}
module.exports={MAX_FILE_BYTES,CHUNK_BYTES,digest,identity,readStableFile,hashReviewedFile,readBoundedText,readPseudo};
