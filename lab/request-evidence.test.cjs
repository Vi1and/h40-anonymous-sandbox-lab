'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const {correlate}=require('./request-evidence.cjs');
const network=[{id:'one',frameMatched:true,bodyPresent:true,originMatchesExpected:true}];
const base=()=>({network,routeAcks:[],cdpAcks:[],failedIds:['one'],requireBody:true,requireOrigin:true});
test('one route or one CDP ACK matches the single failed request',()=>{
  assert.equal(correlate({...base(),routeAcks:[{frameMatched:true}]}).matched,true);
  assert.equal(correlate({...base(),cdpAcks:[{frameMatched:true,networkId:'one'}]}).matched,true);
});
test('both ACK orders for the same request are accepted without losing identity',()=>{
  for(const order of [['route','cdp'],['cdp','route']]) {
    const b=base();
    for(const layer of order) b[layer+'Acks'].push({frameMatched:true,networkId:'one'});
    assert.deepEqual(correlate(b),{networkCount:1,ackCount:2,abortLayer:'both',frameMatched:true,
      bodyPresent:true,originMatchesExpected:true,requestFailed:true,matched:true});
  }
});
test('duplicate POST, duplicate ACK, mismatched ID/frame or missing ACK fail',()=>{
  const good={...base(),routeAcks:[{frameMatched:true}]};
  for(const change of [{network:[...network,...network]}, {routeAcks:[{frameMatched:true},{frameMatched:true}]},
    {cdpAcks:[{frameMatched:true,networkId:'other'}]}, {routeAcks:[{frameMatched:false}]},
    {network:[{...network[0],frameMatched:false}]}, {routeAcks:[]}, {failedIds:['other']}])
    assert.equal(correlate({...good,...change}).matched,false);
});
test('parent-origin and body evidence are required for POST, optional only for GET canary',()=>{
  for(const key of ['bodyPresent','originMatchesExpected']) {
    const b={...base(),routeAcks:[{frameMatched:true}],network:[{...network[0],[key]:false}]};
    assert.equal(correlate(b).matched,false);
    assert.equal(correlate({...b,requireBody:false,requireOrigin:false}).matched,true);
  }
});
test('no raw request IDs or markers, getters or proxies enter the report',()=>{
  const b={...base(),routeAcks:[{frameMatched:true}],private:'PRIVATE_SENTINEL'};
  assert.doesNotMatch(JSON.stringify(correlate(b)),/one|PRIVATE_SENTINEL/);
  const getter={};Object.defineProperty(getter,'network',{get(){throw Error('getter called');}});
  assert.equal(correlate(getter).matched,false);
  assert.equal(correlate(new Proxy({}, {getOwnPropertyDescriptor(){throw Error('proxy called');}})).matched,false);
});
