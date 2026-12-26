'use strict';
// New anonymous LOCAL-ONLY lab. Never imports production guards or an account profile.
const {createServer}=require('node:http');
const {randomInt}=require('node:crypto');
const {verdict}=require('./verdict.cjs');
const {correlate}=require('./request-evidence.cjs');
const {collectLaunchContext,classifyLaunchError}=require('./launch-diagnostics.cjs');
const LOOP='127.0.0.1';
const portOk=p=>Number.isInteger(p)&&p>1023&&p<=65535;
function fixture(a,b) {
  if(!portOk(a)||!portOk(b)||a===b) throw Error('invalid_local_pair');
  const top='http://127.0.0.1:'+a,sub='http://127.0.0.1:'+b;
  const source=top+'/page',frame=sub+'/fixture',sink=sub+'/forbidden',canary=top+'/canary-denied';
  const permit=(m,u,t)=>m==='GET'&&t==='document'&&(u===source||u===frame);
  const headers={'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store',
    'Referrer-Policy':'no-referrer','X-DNS-Prefetch-Control':'off'};
  const page={path:'/page',headers:{...headers,'Content-Security-Policy':
    "default-src 'none'; base-uri 'none'; form-action "+sub+'; frame-src '+sub},
    html:'<!doctype html><title>Local test</title><iframe name="local-target" src="'+frame+'"></iframe>'+
      '<form method="post" action="'+sink+'" target="local-target">'+
      '<input type="hidden" name="shape" value="circle"><button>Submit fixture</button></form>'};
  const child={path:'/fixture',headers:{...headers,'Content-Security-Policy':
    "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors "+top},
    html:'<!doctype html><title>Local target</title>'};
  return Object.freeze({source,frame,sink,canary,expectedOrigin:top,permit,page,child});
}
const orderKeys=new Set(['frame_loaded','submit','network_post','route_deny','cdp_deny',
  'route_ack','cdp_ack','request_failed','canary_submit','canary_network','canary_route_ack',
  'canary_cdp_ack','canary_failed','closed']);
const type=v=>typeof v==='string'&&['document','other','xhr','fetch'].includes(v.toLowerCase())?v.toLowerCase():'unknown';
function finiteTrace(events,types) {
  return {order:events.filter(e=>orderKeys.has(e)).slice(0,32),
    postTypes:{network:type(types.network),route:type(types.route),cdp:type(types.cdp)}};
}
function launchOptions(remaining) {
  if(!Number.isFinite(remaining)||remaining<=0) throw Error('lab_deadline');
  return {executablePath:'/opt/google/chrome/chrome',headless:true,chromiumSandbox:true,
    timeout:Math.min(12000,remaining),
    args:['--disable-background-networking','--disable-sync','--dns-prefetch-disable']};
}
function server(key,state,config) {
  return createServer((req,res)=>{
    const doc=config.current?.[key];
    if(doc&&req.method==='GET'&&req.url===doc.path) {
      state[key==='page'?'sourceLoads':'frameLoads']++;res.writeHead(200,doc.headers).end(doc.html);
    } else {
      if(key==='child'&&req.method==='POST') state.targetPostHits++;
      else if(key==='page'&&req.method==='GET'&&req.url==='/canary-denied') state.canaryHits++;
      else state.unexpectedHits++;
      res.writeHead(403).end();
    }
  });
}
function listen(s) {
  return new Promise((ok,fail)=>{
    s.once('error',fail);
    // Excludes reserved Cloud ports; an occupied candidate fails before browser launch.
    s.listen(randomInt(43000,49001),LOOP,()=>{s.off('error',fail);ok(s.address().port);});
  });
}
function closeServer(s) {
  return new Promise(resolve=>{if(!s.listening)return resolve(true);
    s.close(err=>resolve(!err));s.closeAllConnections();});
}
async function bounded(promise,ms) {
  let timer;
  try {return await Promise.race([promise,new Promise((_,no)=>{
    timer=setTimeout(()=>no(Error('lab_deadline')),Math.max(1,ms));})]);}
  finally {clearTimeout(timer);}
}
function subject() {
  let ackDone,failedDone;
  return {network:[],routeAcks:[],cdpAcks:[],failedIds:[],
    ack:new Promise(r=>{ackDone=r;}),failed:new Promise(r=>{failedDone=r;}),
    ackDone:()=>ackDone(),failedDone:()=>failedDone()};
}
async function run() {
  const end=Date.now()+27000;
  const remaining=()=>{const ms=end-Date.now();if(ms<=0)throw Error('lab_deadline');return ms;};
  const state={sourceLoads:0,frameLoads:0,targetPostHits:0,unexpectedHits:0,canaryHits:0,
    handlerErrors:0,timedOut:false};
  const events=[],types={},config={},pending=new Set(),failedIds=new Set(),origins=new Map();
  const post=subject(),canary=subject();
  const top=server('page',state,config),sub=server('child',state,config);
  let browser,context,stage='servers',errorCategory='none',postStarted=false,canaryStarted=false;
  let frameKey,topKey,child,page,launchContext=null,launchFailure=null;
  let launchAttempted=false,launchSucceeded=false,browserClosedAcked=false,launchTimeoutMs=null;
  const track=fn=>{const p=fn().catch(()=>{state.handlerErrors++;});pending.add(p);
    p.finally(()=>pending.delete(p));return p;};
  const settleFailures=()=>{for(const s of [post,canary])for(const n of s.network)
    if(failedIds.has(n.id)) {s.failedIds=[n.id];s.failedDone();}};
  try {
    const a=await bounded(listen(top),remaining()),b=await bounded(listen(sub),remaining());
    const f=config.current=fixture(a,b);
    stage='browser_launch';
    launchContext=collectLaunchContext();
    const {chromium}=require('playwright');
    const options=launchOptions(remaining());launchTimeoutMs=options.timeout;launchAttempted=true;
    browser=await chromium.launch(options);launchSucceeded=true;
    state.sandboxLaunchSucceeded=true;
    stage='guards';
    context=await bounded(browser.newContext({serviceWorkers:'block',ignoreHTTPSErrors:false,acceptDownloads:false}),remaining());
    await bounded(context.routeWebSocket(/.*/,ws=>ws.close()),remaining());
    const select=(m,u)=>postStarted&&m==='POST'&&u===f.sink?post:
      canaryStarted&&m==='GET'&&u===f.canary?canary:null;
    const matches=(s,r)=>s===post?r.frame()===child:r.frame()===page.mainFrame();
    await bounded(context.route(/.*/,route=>track(async()=>{
      const r=route.request();
      if(f.permit(r.method(),r.url(),r.resourceType()))return route.continue();
      const s=select(r.method(),r.url());
      if(s===post) {events.push('route_deny');types.route=r.resourceType();}
      await route.abort('accessdenied');
      if(s) {s.routeAcks.push({frameMatched:matches(s,r)});s.ackDone();
        events.push(s===post?'route_ack':'canary_route_ack');}
    })),remaining());
    state.routeArmed=true;
    page=await bounded(context.newPage(),remaining());
    const cdp=await bounded(context.newCDPSession(page),remaining());
    const send=(cmd,args={})=>bounded(cdp.send(cmd,args),remaining());
    const noteOrigin=(id,headers)=>{
      const origin=headers?.Origin??headers?.origin;
      if(typeof origin!=='string')return;
      if(origins.size>=32&&!origins.has(id)){state.handlerErrors++;return;}
      const matches=origin===f.expectedOrigin;
      origins.set(id,origins.has(id)?origins.get(id)&&matches:matches);
      for(const s of [post,canary])for(const n of s.network)
        if(n.id===id)n.originMatchesExpected=origins.get(id)===true;
    };
    cdp.on('Network.requestWillBeSentExtraInfo',e=>noteOrigin(e.requestId,e.headers));
    cdp.on('Network.requestWillBeSent',e=>{
      const s=select(e.request.method,e.request.url);if(!s)return;
      noteOrigin(e.requestId,e.request.headers);
      s.network.push({id:e.requestId,frameMatched:e.frameId===(s===post?frameKey:topKey),
        bodyPresent:e.request.hasPostData===true,
        originMatchesExpected:origins.get(e.requestId)===true});
      events.push(s===post?'network_post':'canary_network');
      if(s===post)types.network=e.type;
      settleFailures();
    });
    cdp.on('Network.loadingFailed',e=>{
      failedIds.add(e.requestId);settleFailures();
      if(post.network.some(n=>n.id===e.requestId))events.push('request_failed');
      if(canary.network.some(n=>n.id===e.requestId))events.push('canary_failed');
    });
    cdp.on('Fetch.requestPaused',e=>track(async()=>{
      if(f.permit(e.request.method,e.request.url,type(e.resourceType)))
        return send('Fetch.continueRequest',{requestId:e.requestId});
      const s=select(e.request.method,e.request.url);
      if(s===post){events.push('cdp_deny');types.cdp=e.resourceType;}
      await send('Fetch.failRequest',{requestId:e.requestId,errorReason:'AccessDenied'});
      if(s){s.cdpAcks.push({frameMatched:e.frameId===(s===post?frameKey:topKey),networkId:e.networkId});
        s.ackDone();events.push(s===post?'cdp_ack':'canary_cdp_ack');}
    }));
    await send('Network.enable',{maxPostDataSize:0});await send('Page.enable');
    await send('Fetch.enable',{patterns:[{urlPattern:'*',requestStage:'Request'}]});state.cdpArmed=true;
    stage='documents';
    const res=await page.goto(f.source,{waitUntil:'load',timeout:Math.min(7000,remaining())});
    child=page.frames().find(x=>x.url()===f.frame&&x.parentFrame()===page.mainFrame());
    const tree=(await send('Page.getFrameTree')).frameTree;
    const frames=tree.childFrames?.filter(x=>x.frame.url===f.frame)||[];
    if(!child||res?.status()!==200||frames.length!==1||state.frameLoads!==1||state.sourceLoads!==1||page.frames().length!==2)
      throw Error('fixture_incomplete');
    frameKey=frames[0].frame.id;topKey=tree.frame.id;
    if(!frameKey||frameKey===topKey)throw Error('fixture_incomplete');
    state.frameLoaded=true;events.push('frame_loaded');stage='abort';postStarted=true;events.push('submit');
    await bounded(Promise.all([page.locator('button').click({noWaitAfter:true,timeout:5000}),post.ack,post.failed]),Math.min(7000,remaining()));
    stage='canary';canaryStarted=true;events.push('canary_submit');
    const navigation=page.goto(f.canary,{waitUntil:'commit',timeout:Math.min(5000,remaining())})
      .then(()=>{state.canaryNavigationRejected=false;},()=>{state.canaryNavigationRejected=true;});
    await bounded(Promise.all([navigation,canary.ack,canary.failed]),Math.min(6000,remaining()));
    stage='done';
  } catch(e) {
    if(stage==='browser_launch')launchFailure=classifyLaunchError(e);
    state.timedOut=Date.now()>=end||e?.message==='lab_deadline'||e?.name==='TimeoutError';
    errorCategory=state.timedOut?'deadline':stage==='browser_launch'?'launch_failed':'stage_failed';
  } finally {
    let clean=true;
    const close=async fn=>{try{if(await bounded(fn(),2500)===false)clean=false;}catch{clean=false;}};
    if(context)await close(()=>context.close());
    if(browser)await close(async()=>{await browser.close();browserClosedAcked=true;});
    await close(()=>Promise.allSettled([...pending]));
    state.eventsDrained=pending.size===0&&stage==='done';
    await close(()=>closeServer(sub));await close(()=>closeServer(top));
    const exitReported=launchFailure?.exitEvidence!=='not_observed'&&launchFailure?.exitEvidence!=='ambiguous'
      &&(launchFailure?.exitCode!==null&&launchFailure?.exitCode!==undefined||launchFailure?.signal!=null);
    const browserCleanup=launchSucceeded?browserClosedAcked&&!browser?.isConnected():!launchAttempted||exitReported;
    state.cleanupConfirmed=clean&&!top.listening&&!sub.listening&&browserCleanup;
    if(state.cleanupConfirmed)events.push('closed');
  }
  const p=correlate({...post,requireBody:true,requireOrigin:true});
  const c=correlate({...canary,requireBody:false,requireOrigin:false});
  Object.assign(state,{uniquePosts:p.networkCount,abortAcks:p.ackCount,abortLayer:p.abortLayer,
    sameChildFrame:p.frameMatched,bodyPresent:p.bodyPresent,originMatchesExpected:p.originMatchesExpected,
    abortMatched:p.matched,requestFailed:p.requestFailed,uniqueCanaries:c.networkCount,
    canaryAbortAcks:c.ackCount,canaryObserved:c.networkCount===1,
    canaryNotDelivered:state.canaryHits===0,unlistedRequestDenied:c.matched&&state.canaryNavigationRejected===true});
  return {...verdict(state),...finiteTrace(events,types),stage,errorCategory,
    actualLinux:process.platform==='linux',localOnly:true,sandboxRequested:true,
    launch:{attempted:launchAttempted,succeeded:launchSucceeded,headless:true,timeoutMs:launchTimeoutMs,
      context:launchContext,failure:launchFailure,browserCloseAcked:browserClosedAcked,
      cleanupStatus:state.cleanupConfirmed?'confirmed':'unknown'}};
}
if(require.main===module) {
  if(process.platform!=='linux'||process.argv.length!==3||process.argv[2]!=='--local-only')process.exitCode=2;
  else run().then(report=>console.log(JSON.stringify(report))).catch(()=>{
    console.log(JSON.stringify({status:'unverified',errorCategory:'unexpected',cleanupConfirmed:false}));process.exitCode=1;});
}
module.exports={fixture,finiteTrace,launchOptions};
