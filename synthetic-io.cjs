'use strict';
// Test-only adapter. No actual filesystem reads, processes or network.
function syntheticIo(files={},directories={}) {
  const handles=new Map();let sequence=0;
  const fail=()=>{throw Object.assign(Error('SYNTHETIC_PRIVATE_ERROR'),{code:'ENOENT'});};
  const io={files,directories,reads:[],opens:[],closes:[],
    stat(path) {
      const node=files[path];
      if(node===undefined) {
        if(!Object.hasOwn(directories,path))return fail();
        return {isFile:()=>false,isDirectory:()=>true,isSymbolicLink:()=>false,dev:1,ino:1,
          mode:0o40755,uid:0,gid:0,size:0,mtimeMs:1,ctimeMs:1};
      }
      const value=Buffer.isBuffer(node)?{bytes:node}:node;
      return {isFile:()=>!value.symlink,isDirectory:()=>false,isSymbolicLink:()=>!!value.symlink,
        dev:1,ino:1,mode:value.mode??0o100644,uid:0,gid:0,size:value.statSize??value.bytes?.length??0,
        mtimeMs:1,ctimeMs:1,...value.metadata};
    },
    list:path=>Object.hasOwn(directories,path)?directories[path]:fail(),
    open(path,flags) {io.opens.push({path,flags});const fd=++sequence;handles.set(fd,{path,position:0});return fd;},
    fstat(fd) {return io.stat(handles.get(fd).path);},
    close(fd) {io.closes.push(fd);handles.delete(fd);},
    readChunk(fd,buffer,offset,length,position) {
      const handle=handles.get(fd),node=files[handle.path],bytes=Buffer.isBuffer(node)?node:node.bytes;
      const at=position??handle.position,n=bytes.copy(buffer,offset,at,at+length);
      handle.position=at+n;io.reads.push({length,count:n});return n;
    }};
  return io;
}
module.exports={syntheticIo};
