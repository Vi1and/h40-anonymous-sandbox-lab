'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const { fixture, finiteTrace, launchOptions }=require('./fixture.cjs');
const f=fixture(43000,43001);
test('only two distinct unprivileged loopback ports',()=>{
  for (const p of [0,80,65536,1.9,'43002',{},43000,NaN]) {
    assert.throws(()=>fixture(43000,p));
    assert.throws(()=>fixture(p,43000));
  }
  for(const u of [f.source,f.frame,f.sink]) assert.equal(new URL(u).hostname,'127.0.0.1');
});
test('exact document GETs only; synthetic POST cannot reach the server through either guard',()=>{
  for(const doc of [f.source,f.frame]){
    assert.equal(f.permit('GET',doc,'document'),true);
    for(const m of ['POST','PUT','OPTIONS','get','HEAD']) assert.equal(f.permit(m,doc,'document'),false);
    for(const t of ['fetch','websocket','script',null,'xhr']) assert.equal(f.permit('GET',doc,t),false);
  }
  for(const u of [f.source+'?q=1',f.frame+'/',f.sink,'http://127.0.0.1:43002/page',
      f.canary,'https://outside.invalid/page','http://127.0.0.1:43000@outside.invalid/page',null]){
    for (const m of ['GET','POST']) assert.equal(f.permit(m,u,'document'),false);
  }
});
test('parent-origin form targets a named child, with no scripts or remote assets',()=>{
  for (const part of [f.page,f.child]) {
    assert.doesNotMatch(part.html,/script|<link|<img|on\w+=/i);
    assert.match(part.headers['Content-Security-Policy'],/default-src 'none'/);
  }
  assert.match(f.page.html,/<iframe name="local-target"/);
  assert.ok(f.page.html.includes('<form method="post" action="'+f.sink+'" target="local-target">'));
  assert.match(f.page.html,/<input type="hidden" name="shape" value="circle">/);
  assert.equal((f.page.html.match(/<button/g)||[]).length,1);
  assert.doesNotMatch(f.child.html,/<form|<input|<button/);
  assert.equal(f.expectedOrigin,new URL(f.source).origin);
  assert.notEqual(f.expectedOrigin,new URL(f.frame).origin);
});
test('unknown event text and type are not emitted',()=>{
  const marker='FICTIONAL_MARKER';
  const t=finiteTrace([marker,'submit',...Array(30).fill('cdp_ack')],{network:marker,route:'Document'});
  assert.equal(t.order.length,31);
  assert.deepEqual(t.postTypes,{network:'unknown',route:'document',cdp:'unknown'});
  assert.ok(!JSON.stringify(t).includes(marker));
});

test('fixed launch options always request sandbox, no security overrides or persistent profile',()=>{
  for(const ms of [1,100,12000,27000]) {
    const o=launchOptions(ms);
    assert.equal(o.chromiumSandbox,true);assert.equal(o.headless,true);
    assert.equal(o.executablePath,'/opt/google/chrome/chrome');assert.ok(o.timeout>0&&o.timeout<=12000);
    assert.deepEqual(o.args,['--disable-background-networking','--disable-sync','--dns-prefetch-disable']);
    assert.deepEqual(Object.keys(o).sort(),['args','chromiumSandbox','executablePath','headless','timeout']);
  }
  for(const bad of [0,-1,NaN,Infinity,'100'])assert.throws(()=>launchOptions(bad));
});
