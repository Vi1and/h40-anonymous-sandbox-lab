'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { verdict } = require('./verdict.cjs');
const good = Object.freeze({
  sourceLoads: 1, frameLoads: 1, uniquePosts: 1, targetPostHits: 0,
  unexpectedHits: 0, abortAcks: 1, canaryAbortAcks:1, uniqueCanaries:1, canaryHits:0,
  handlerErrors: 0, abortLayer: 'route',
  routeArmed: true, cdpArmed: true, sandboxLaunchSucceeded: true, unlistedRequestDenied: true,
  frameLoaded: true, sameChildFrame: true, bodyPresent: true, originMatchesExpected:true, abortMatched: true,
  requestFailed: true, canaryObserved:true,canaryNotDelivered:true,eventsDrained: true, cleanupConfirmed: true, timedOut: false
});
const rejects = x => assert.equal(verdict(x).verified, false);
test('one matching abort ACK from either layer with both guards armed', () => {
  for (const abortLayer of ['route','cdp']) {
    assert.equal(verdict({ ...good, abortLayer }).verified, true);
  }
  assert.equal(verdict({...good,abortLayer:'both',abortAcks:2,canaryAbortAcks:2}).verified,true);
});
test('a silent target does not prove that the fixture ran', () => {
  rejects({ targetPostHits: 0 });
  for (const key of Object.keys(good)) {
    const partial = { ...good };
    delete partial[key];
    rejects(partial);
    if (typeof good[key] === 'boolean') rejects({ ...good, [key]: !good[key] });
  }
});
test('duplicate, late delivery, unmatched or multiple ACKs and handler errors fail closed', () => {
  for (const changes of [{ uniquePosts: 2 }, { targetPostHits: 1 }, { unexpectedHits: 1 },
    { abortMatched: false }, { abortLayer: 'unknown' }, { abortAcks: 0 }, { abortAcks: 2 },
    { handlerErrors: 1 }, { frameLoads: 2 }]) rejects({ ...good, ...changes });
});
test('malformed or inherited evidence never supplies a successful count', () => {
  for (const n of [false, null, '0', NaN, -1, 0.1, Infinity, 1025]) rejects({ ...good, targetPostHits: n });
  rejects(Object.create(good));
  rejects(new Proxy({}, { getOwnPropertyDescriptor() { throw Error('fixture'); } }));
});
test('report drops unknown data and hostile fields without invoking getters', () => {
  const marker = 'FAKE_ONLY_PRIVATE_MARKER';
  let reads = 0;
  const report = verdict({ ...good, body: marker, headers: marker, exception: marker, url: marker,
    id: marker, abortLayer: marker, get abortAcks() { reads++; return 1; } });
  assert.equal(reads, 0);
  assert.equal(report.verified, false);
  assert.equal(JSON.stringify(report).includes(marker), false);
  assert.deepEqual(Object.keys(report).sort(), [...Object.keys(good), 'verified', 'status'].sort());
});
