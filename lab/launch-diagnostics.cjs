'use strict';
// Diagnostic projection only. Never returns an exception, command, path from an
// exception, stderr, environment value or profile. It does not launch anything.
const fs = require('node:fs');
const { types } = require('node:util');
const MAX_MESSAGE = 128 * 1024;
const SIGNALS = new Set(['SIGHUP','SIGINT','SIGQUIT','SIGILL','SIGTRAP','SIGABRT',
  'SIGBUS','SIGFPE','SIGKILL','SIGSEGV','SIGSYS','SIGTERM']);
const ERRNOS = new Set(['EPERM','EACCES','ENOENT','ETIMEDOUT']);
const PATTERNS = [
  ['no_usable_sandbox', /No usable sandbox[!.]?/i],
  ['sandbox_helper_configuration', /SUID sandbox helper binary was found, but is not configured correctly|sandbox helper[^\r\n]*(?:not configured correctly|mode 4755)/i],
  ['sandbox_helper_not_root', /sandbox helper[^\r\n]*(?:must be owned by root|not owned by root)|chrome[-_]sandbox[^\r\n]*not owned by root/i],
  ['sandbox_helper_permissions', /sandbox helper[^\r\n]*(?:permission denied|incorrect permissions)|setuid sandbox[^\r\n]*(?:permission denied|not permitted)/i],
  ['namespace_creation_failed', /Failed to move to new namespace|Failed to (?:create|enter|unshare)[^\r\n]*namespace/i],
  ['executable_missing', /Executable doesn't exist at|spawn[^\r\n]* ENOENT|Failed to launch[^\r\n]*ENOENT/i],
  ['dependency_missing', /error while loading shared libraries:|cannot open shared object file: No such file or directory|Host system is missing dependencies to run browsers/i],
  ['launch_timeout', /browserType\.launch: Timeout \d+ms exceeded|Timeout \d+ms exceeded while launching/i]
];

function object(value) {
  return value !== null && typeof value === 'object' && !types.isProxy(value);
}
function own(value, key) {
  if (!object(value)) return undefined;
  const d = Object.getOwnPropertyDescriptor(value, key);
  return d && Object.hasOwn(d, 'value') ? d.value : undefined;
}
function integer(value, max = 2147483647) {
  return Number.isSafeInteger(value) && value >= 0 && value <= max ? value : null;
}
function signal(value) { return SIGNALS.has(value) ? value : null; }
function baseError(inputStatus) {
  return { inputStatus, category:'unknown', indicators:[], errno:null,
    exitCode:null, signal:null, exitEvidence:'not_observed', causeEstablished:false };
}

function classifyLaunchError(error) {
  try {
    if (!object(error) || Array.isArray(error)) return baseError('rejected');
    for (const key of ['message','name','code','exitCode','signal']) {
      const d = Object.getOwnPropertyDescriptor(error,key);
      if (d && !Object.hasOwn(d,'value')) return baseError('rejected');
    }
    const raw = own(error,'message');
    if (typeof raw !== 'string') return baseError('unavailable');
    if (raw.length > MAX_MESSAGE) return baseError('oversized');
    const out = baseError('read');
    for (const [name, pattern] of PATTERNS) if (pattern.test(raw)) out.indicators.push(name);
    if (own(error,'name') === 'TimeoutError' && !out.indicators.includes('launch_timeout'))
      out.indicators.push('launch_timeout');
    const code = own(error,'code');
    const errnoMatches = [...ERRNOS].filter(x => new RegExp('\\b'+x+'\\b').test(raw));
    if (/Operation not permitted/i.test(raw) && !errnoMatches.includes('EPERM')) errnoMatches.push('EPERM');
    if (/Permission denied/i.test(raw) && !errnoMatches.includes('EACCES')) errnoMatches.push('EACCES');
    if (ERRNOS.has(code) && !errnoMatches.includes(code)) errnoMatches.push(code);
    out.errno = errnoMatches.length === 1 ? errnoMatches[0] : null;
    if (!out.indicators.length && out.errno === 'EPERM') out.indicators.push('operation_not_permitted');
    if (!out.indicators.length && out.errno === 'EACCES') out.indicators.push('permission_denied');
    out.category = out.indicators.length === 1 ? out.indicators[0]
      : out.indicators.length > 1 ? 'multiple_indicators' : 'unknown';

    // This is log/property evidence, not an independently observed child exit.
    const exits = [];
    const propertyExit = integer(own(error,'exitCode'),255), propertySignal = signal(own(error,'signal'));
    if (propertyExit !== null || propertySignal !== null)
      exits.push({ code:propertyExit, signal:propertySignal, source:'error_property' });
    const line = /^\s*(?:-\s*)?(?:\[pid=\d+\]\s*)?<process did exit: exitCode=(null|\d{1,3}), signal=(null|SIG[A-Z]+)>\s*$/gm;
    for (const match of raw.matchAll(line)) {
      const n = match[1] === 'null' ? null : integer(Number(match[1]),255);
      const s = match[2] === 'null' ? null : signal(match[2]);
      if ((match[1] !== 'null' && n === null) || (match[2] !== 'null' && s === null)) continue;
      if (n !== null || s !== null) exits.push({code:n,signal:s,source:'playwright_log'});
    }
    if (exits.length) {
      const first=exits[0];
      if (exits.some(x=>x.code!==first.code || x.signal!==first.signal)) out.exitEvidence='ambiguous';
      else {
        out.exitCode=first.code; out.signal=first.signal;
        out.exitEvidence=new Set(exits.map(x=>x.source)).size > 1 ? 'combined' : first.source;
      }
    }
    return out;
  } catch { return baseError('rejected'); }
}

const PATHS = Object.freeze({
  status:'/proc/self/status', security:'/proc/self/attr/current',
  usernsClone:'/proc/sys/kernel/unprivileged_userns_clone',
  maxUserns:'/proc/sys/user/max_user_namespaces',
  apparmorUserns:'/proc/sys/kernel/apparmor_restrict_unprivileged_userns',
  helper:'/opt/google/chrome/chrome-sandbox', binary:'/opt/google/chrome/chrome'
});
const defaults = {
  platform:process.platform, readFileSync:fs.readFileSync, statSync:fs.statSync,
  getuid:typeof process.getuid === 'function' ? ()=>process.getuid() : undefined,
  geteuid:typeof process.geteuid === 'function' ? ()=>process.geteuid() : undefined
};
function call(io,key,...args) {
  const fn=own(io,key);
  try { return typeof fn==='function' ? fn(...args) : undefined; } catch { return undefined; }
}
function text(io,path,max=65536) {
  const value=call(io,'readFileSync',path,'utf8');
  return typeof value==='string' && value.length<=max ? value : null;
}
function numericText(io,path,max) {
  const raw=text(io,path,32);
  return raw!==null && /^\d+$/.test(raw.trim()) ? integer(Number(raw.trim()),max) : null;
}
function stat(io,path) {
  const value=call(io,'statSync',path);
  const uid=integer(own(value,'uid')), gid=integer(own(value,'gid'));
  const mode=integer(own(value,'mode'),0xffffffff);
  const regular=mode!==null && (mode & 0o170000)===0o100000;
  return { observed:regular, uid:regular?uid:null, gid:regular?gid:null,
    mode:regular?(mode & 0o7777).toString(8).padStart(4,'0'):null,
    setuidBitPresent:regular?(mode & 0o4000)!==0:null };
}
function collectLaunchContext(options) {
  const io=options===undefined ? defaults : options;
  const linux=own(io,'platform')==='linux';
  const empty={ observed: false, uid:null, gid:null, mode:null, setuidBitPresent:null };
  const result={ platform:linux?'linux':own(io,'platform')==='win32'?'windows':'other',
    uid:null,euid:null,noNewPrivs:null,seccomp:null,securityProfile:'not_observed',
    unprivilegedUsernsClone:null,maxUserNamespaces:null,apparmorUsernsRestriction:null,
    sandboxHelper:{...empty},chromiumBinary:{...empty} };
  if (!linux) return result;
  result.uid=integer(call(io,'getuid')); result.euid=integer(call(io,'geteuid'));
  const status=text(io,PATHS.status);
  if (status!==null) for (const [name,key,max] of [['NoNewPrivs','noNewPrivs',1],['Seccomp','seccomp',2]]) {
    const matches=[...status.matchAll(new RegExp('^'+name+':\\s*(\\d+)\\s*$','gm'))];
    if(matches.length===1) result[key]=integer(Number(matches[0][1]),max);
  }
  const attr=text(io,PATHS.security,4096)?.replace(/\0/g,'').trim();
  if(attr!==undefined && attr!==null) result.securityProfile=attr==='kernel'?'kernel'
    :attr==='unconfined'?'unconfined':/\(enforce\)$/.test(attr)?'enforced_profile':'other';
  result.unprivilegedUsernsClone=numericText(io,PATHS.usernsClone,1);
  result.maxUserNamespaces=numericText(io,PATHS.maxUserns,2147483647);
  result.apparmorUsernsRestriction=numericText(io,PATHS.apparmorUserns,1);
  result.sandboxHelper=stat(io,PATHS.helper); result.chromiumBinary=stat(io,PATHS.binary);
  return result;
}
module.exports={classifyLaunchError,collectLaunchContext};
