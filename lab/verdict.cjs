'use strict';
const {isProxy}=require('node:util').types;
// Local fixture only. Evaluate AFTER both servers have closed. The runner must
// correlate events in memory and provide only typed observations, never bodies.
const flags = [
  'routeArmed', 'cdpArmed', 'sandboxLaunchSucceeded', 'unlistedRequestDenied',
  'frameLoaded', 'sameChildFrame', 'bodyPresent', 'originMatchesExpected', 'abortMatched',
  'requestFailed', 'canaryObserved', 'canaryNotDelivered', 'eventsDrained', 'cleanupConfirmed'
];
const expectedCounts = Object.freeze({
  sourceLoads: 1, frameLoads: 1, uniquePosts: 1, targetPostHits: 0,
  unexpectedHits: 0, uniqueCanaries: 1, canaryHits: 0, handlerErrors: 0
});
function verdict(input) {
  const unknown = { status: 'unverified', verified: false };
  try {
    if (!input || typeof input !== 'object' || Array.isArray(input) || isProxy(input)) return unknown;
    const field = key => Object.getOwnPropertyDescriptor(input, key)?.value;
    const result = {};
    for (const key of flags) result[key] = field(key) === true;
    for (const key of Object.keys(expectedCounts)) {
      const n = field(key);
      result[key] = Number.isSafeInteger(n) && n >= 0 && n <= 1024 ? n : null;
    }
    for (const key of ['abortAcks','canaryAbortAcks']) {
      const n=field(key);result[key]=Number.isSafeInteger(n) && n>=0 && n<=1024 ? n : null;
    }
    const layer = field('abortLayer');
    result.abortLayer = ['route', 'cdp', 'both'].includes(layer) ? layer : 'unknown';
    const ackValid=result.abortLayer==='both' ? result.abortAcks===2
      : ['route','cdp'].includes(result.abortLayer) && result.abortAcks===1;
    const verified = flags.every(key => result[key])
      && Object.entries(expectedCounts).every(([key, n]) => result[key] === n)
      && ackValid && [1,2].includes(result.canaryAbortAcks)
      && field('timedOut') === false;
    return { ...result, timedOut: field('timedOut') !== false,
      status: verified ? 'local_abort_confirmed' : 'unverified', verified };
  } catch {
    return unknown;
  }
}
module.exports = { verdict };
