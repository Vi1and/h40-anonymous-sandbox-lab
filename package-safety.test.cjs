'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const root=__dirname,read=n=>fs.readFileSync(path.join(root,n),'utf8');
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const collectorPins={'collect-machine.cjs':'6c0838a9ea96804a9c1d39cd7b1453d20e7daab752c011409aa75d27188e828b',
  'bounded-hash.cjs':'5dc5b0ea2809036edfd4971ac6f27ceb2bcd6dcd66804ab4d7326585bccf656f',
  'bounded-hash.test.cjs':'df09a8160b6720de08ba308392c6b2f213852fc94e144eb340ace7ddb681dc9b',
  'collect-machine.test.cjs':'05cc6154911cca4d628c7ef5f994fd41b272de3afd0d3a57447f3f2bd5137345',
  'synthetic-io.cjs':'31e6faab3b65ac45b7e7ac52de49a4ba8222920b14bf2070c4acd2b09707d6d8',
  'collector-r7-regression.test.cjs':'2db4f61a817532dc5c4cfb9a63911f24262ff6b791461b7b7dc78dcd925b96dd'};
test('stable collector modules retain exact reviewed bytes',()=>{
  for(const [name,hash]of Object.entries(collectorPins))assert.equal(sha(fs.readFileSync(path.join(root,name))),hash);
});
test('runtime graph consists of collector and bounded hash plus allowlisted Node builtins',()=>{
  const graph=[];const visit=name=>{if(graph.includes(name))return;graph.push(name);
    const text=read(name).replace(/^\s*\/\/.*$/mg,'');assert.doesNotMatch(text,/\b(?:import\s*\(|eval\s*\(|new\s+Function|child_process|https?:\/\/|process\.env)/);
    for(const m of text.matchAll(/require\(['"]([^'"]+)['"]\)/g)) {
      if(m[1].startsWith('./')) {assert.equal(m[1],'./bounded-hash.cjs');visit('bounded-hash.cjs');}
      else assert.ok(['node:fs','node:crypto','node:util'].includes(m[1]));
    }};visit('collect-machine.cjs');assert.deepEqual(graph,['collect-machine.cjs','bounded-hash.cjs']);
});
test('JSON-form YAML workflow is syntactically valid and manual public stock-runner only',()=>{
  const w=JSON.parse(read('.github/workflows/h40-metadata-r7.yml'));
  assert.deepEqual(w.on,{workflow_dispatch:{}});assert.deepEqual(w.permissions,{contents:'read'});
  const j=w.jobs.metadata;assert.equal(j['runs-on'],'ubuntu-24.04');assert.equal(j['timeout-minutes'],5);
  for(const gate of ["github.event_name == 'workflow_dispatch'","github.event.repository.private == false",
    "github.event.repository.visibility == 'public'","github.run_attempt == '1'","github.run_number == 1"])assert.ok(j.if.includes(gate));
  assert.equal(w.concurrency['cancel-in-progress'],false);assert.equal(Object.keys(w.jobs).length,1);
  const steps=j.steps;assert.equal(steps[0].uses,'actions/checkout@11d5960a326750d5838078e36cf38b85af677262');
  assert.equal(steps[0].with['persist-credentials'],false);assert.equal(steps.filter(s=>s.uses).length,1);
  assert.doesNotMatch(JSON.stringify(w),/upload-artifact|actions\/cache|setup-node|npm install|playwright|secrets\.|schedule|pull_request|self-hosted|docker/i);
  const pureTests='bounded-hash.test.cjs collect-machine.test.cjs collector-r7-regression.test.cjs package-safety.test.cjs';
  assert.ok(steps[1].run.includes('node --test --test-reporter=tap '+pureTests));
  assert.equal(JSON.parse(read('package.json')).scripts.test,'node --test '+pureTests);
  assert.ok(steps.some(s=>s.if==='always()'));
});
test('service retains reviewed nonroot NNP cap0 private-network read-only and bounded controls',()=>{
  const s=read('h40-metadata-r7.service');
  for(const line of ['User=h40-metadata-r7','Group=h40-metadata-r7','StateDirectoryMode=0700','UMask=0077',
    'NoNewPrivileges=yes','CapabilityBoundingSet=','AmbientCapabilities=','PrivateNetwork=yes','PrivateTmp=yes',
    'ProtectSystem=strict','ProtectHome=yes','ReadWritePaths=/var/lib/h40-metadata-r7','MemoryMax=2G','CPUQuota=200%',
    'TasksMax=256','TimeoutStartSec=90s','TimeoutStopSec=5s','KillMode=control-group','Restart=no','StandardError=null'])assert.ok(s.split('\n').includes(line));
  assert.ok(s.includes('set -euC; umask 077;'));assert.ok(s.indexOf('metadata-attempt-spent')<s.indexOf(' --collect-metadata-only'));
  assert.match(s,/runtime-node \/opt\/h40-metadata-r7\/collect-machine\.cjs --collect-metadata-only > \/var\/lib\/h40-metadata-r7\/result\.json/);
  assert.doesNotMatch(s,/chrome-sandbox|preflight|metadata-once|run-once|AlwaysAllow|--no-sandbox/);
});
test('setup touches only new service paths and reuses stock Node without a protection repair',()=>{
  const s=read('prepare-runner.sh');assert.doesNotMatch(s,/\b(?:chmod|chown|apt|apt-get|dpkg|curl|wget|npm|unshare|sysctl)\s|--no-sandbox|chrome.*--version|preflight\.cjs/);
  assert.ok(s.includes('--no-create-home'));assert.ok(s.includes('!==22'));
  assert.match(s,/for source in collect-machine\.cjs bounded-hash\.cjs h40-metadata-r7\.service/);
  assert.ok(s.includes('dedicated_paths_in_use'));assert.ok(s.includes('node_changed_during_copy'));
});
test('root version check executes only sealed Node after copy identity checks with an empty environment',()=>{
  const s=read('prepare-runner.sh');assert.doesNotMatch(s,/^\s*"\$h40_node"\s/m);
  const command='/usr/bin/env -i PATH=/usr/bin:/bin /opt/h40-metadata-r7/runtime-node -e';
  assert.ok(s.includes(command));assert.ok(s.indexOf(command)>s.indexOf('node_changed_during_copy'));
  const w=JSON.parse(read('.github/workflows/h40-metadata-r7.yml'));
  assert.doesNotMatch(JSON.stringify(w),/sudo\s+(?:node|"\$h40_node")\s/);
  assert.ok(w.jobs.metadata.steps.at(-1).run.includes('sudo /usr/bin/env -i PATH=/usr/bin:/bin /opt/h40-metadata-r7/runtime-node'));
});
test('source manifest and SHA256SUMS cover only reviewed source files',()=>{
  const m=JSON.parse(read('source-manifest.json'));assert.equal(m.mode,'metadata_only');assert.equal(m.published,false);
  assert.equal(m.installationAllowed,false);assert.equal(m.browserLaunchPermitted,false);
  assert.equal(m.sourceFiles,13);assert.equal(m.files.length,13);
  assert.ok(m.files.some(f=>f.path==='collector-r7-regression.test.cjs'));
  assert.equal(new Set(m.files.map(f=>f.path)).size,m.files.length);
  for(const f of m.files){assert.ok(!path.isAbsolute(f.path)&&!f.path.split('/').includes('..'));
    const file=path.join(root,f.path),st=fs.lstatSync(file);assert.ok(st.isFile()&&!st.isSymbolicLink());
    assert.equal(st.size,f.bytes);assert.equal(sha(fs.readFileSync(file)),f.sha256);}
  const sums=read('SHA256SUMS').trim().split('\n');assert.equal(sums.length,m.files.length+1);
  for(const line of sums){const match=/^([a-f0-9]{64})  ([A-Za-z0-9_.\/-]+)$/.exec(line);assert.ok(match);
    assert.equal(sha(fs.readFileSync(path.join(root,match[2]))),match[1]);}
  assert.equal(m.collectorGraph.join(','),'collect-machine.cjs,bounded-hash.cjs');
  assert.ok(!m.files.some(f=>/installer|preview|preflight|run-once|metadata-once|package-lock|\.zip$/.test(f.path)));
});
