'use strict';
const { isProxy } = require('node:util').types;
const own = (o,k) => o && typeof o==='object' && !isProxy(o)
  ? Object.getOwnPropertyDescriptor(o,k)?.value : undefined;
function rows(a) {
  if (!Array.isArray(a) || isProxy(a)) return null;
  const n=own(a,'length');
  if (!Number.isInteger(n) || n<0 || n>8) return null;
  return Array.from({length:n},(_,i)=>own(a,String(i)));
}
const idOk = x => typeof x==='string' && x.length>0 && x.length<=256;
function correlate(input) {
  const unknown={networkCount:null,ackCount:null,abortLayer:'unknown',frameMatched:false,
    bodyPresent:false,originMatchesExpected:false,requestFailed:false,matched:false};
  try {
    const net=rows(own(input,'network')),route=rows(own(input,'routeAcks')),
      cdp=rows(own(input,'cdpAcks')),failed=rows(own(input,'failedIds'));
    if (!net || !route || !cdp || !failed) return unknown;
    const n=net[0],id=own(n,'id'),count=route.length+cdp.length;
    const frameMatched=net.length===1 && own(n,'frameMatched')===true;
    const bodyPresent=net.length===1 && own(n,'bodyPresent')===true;
    const originMatchesExpected=net.length===1 && own(n,'originMatchesExpected')===true;
    const requestFailed=idOk(id) && failed.includes(id);
    const abortLayer=route.length && cdp.length ? 'both' : route.length ? 'route' : cdp.length ? 'cdp' : 'unknown';
    const matched=net.length===1 && idOk(id) && frameMatched && requestFailed && count>=1 && count<=2
      && route.length<=1 && cdp.length<=1
      && route.every(x=>own(x,'frameMatched')===true)
      && cdp.every(x=>own(x,'frameMatched')===true && own(x,'networkId')===id)
      && (own(input,'requireBody')===false || bodyPresent)
      && (own(input,'requireOrigin')===false || originMatchesExpected);
    return {networkCount:net.length,ackCount:count,abortLayer,frameMatched,bodyPresent,
      originMatchesExpected,requestFailed,matched};
  } catch { return unknown; }
}
module.exports={correlate};
