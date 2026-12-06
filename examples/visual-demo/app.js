const nodes = {
  issuer: ['Issuer', '<b>Creates the root of trust.</b> An issuer signs a passport with its Ed25519 private key. The verifier later uses the trusted public key to check the signature.'],
  orchestrator: ['Orchestrator', '<b>Narrows authority.</b> The orchestrator can delegate only capabilities it already holds. It signs a child hop with a shorter or equal lifetime.'],
  worker: ['Worker Agent', '<b>Carries the proof.</b> The worker sends the passport and optional delegation chain alongside its tool request.'],
  verifier: ['MCP Verifier', '<b>Checks locally and fails closed.</b> It validates signatures, audience, expiry, chain continuity, caveats, and the tool policy before the handler runs.'],
  tool: ['Tool Handler', '<b>Runs only after authorization.</b> A denied request never reaches the protected operation.']
};
const scenarios = {
  allowed: { kicker:'DECISION · REQUEST 01', title:'ALLOWED', detail:'The worker has the delegated capability and satisfies the tool allowlist caveat.', trace:[['✓','passport signature valid'],['✓','chain attenuated: sql_read'],['✓','actual tool matches policy: sql_read']] },
  capability: { kicker:'DECISION · REQUEST 02', title:'DENIED · CAPABILITY', detail:'The worker presents a valid identity, but the delegated grant does not include sql_write.', trace:[['✓','passport signature valid'],['✓','identity and audience valid'],['×','AGENTID_CAPABILITY_DENIED · sql_write not granted']] },
  tamper: { kicker:'DECISION · REQUEST 03', title:'DENIED · TAMPERED', detail:'Changing a signed passport claim invalidates the Ed25519 signature.', trace:[['!','received capability differs from signed payload'],['×','AGENTID_BAD_SIGNATURE · passport rejected'],['×','tool handler is never called']] },
  widen: { kicker:'DECISION · REQUEST 04', title:'DENIED · ATTENUATION', detail:'A child delegation cannot restore a capability removed by its parent hop.', trace:[['✓','parent hop grants sql_read only'],['×','AGENTID_ATTENUATION_VIOLATION · sql_write exceeds parent'],['×','new delegation is rejected']] }
};
const $ = (s) => document.querySelector(s);
function selectNode(name){ document.querySelectorAll('.node').forEach(n=>n.classList.toggle('active',n.dataset.node===name)); const n=nodes[name]; $('#node-detail').innerHTML=`<b>${n[0]}</b> · ${n[1]}`; }
function showScenario(name){ document.querySelectorAll('.scenario').forEach(s=>s.classList.toggle('active',s.dataset.scenario===name)); const s=scenarios[name]; $('#scenario-result').innerHTML=`<div class="result-kicker">${s.kicker}</div><h3>${s.title}</h3><p class="result-detail">${s.detail}</p><div class="trace">${s.trace.map(x=>`<div><span class="${x[0]==='×'?'bad':''}">${x[0]}</span> &nbsp;${x[1]}</div>`).join('')}</div>`; $('#payload-json').textContent=JSON.stringify({passport:{iss:'did:agentid:org:acme',sub:'did:agentid:agent:orchestrator-01',aud:'mcp://tools.acme.internal',cap:['tool:sql_read','tool:sql_write'],alg:'EdDSA'},delegation:[{iss:'orchestrator-01',sub:'worker-01',cap:['tool:sql_read'],cav:[{type:'tool_allowlist',value:['sql_read']}]}],request:{tool:name==='capability'?'sql_write':'sql_read',meta:['agentid.passport','agentid.chain']}},null,2); }
let playback = [];
function cancelPlayback(){ playback.forEach(clearTimeout); playback=[]; }
function play(){ cancelPlayback(); const sequence=['issuer','orchestrator','worker','verifier','tool']; sequence.forEach((n,i)=>playback.push(setTimeout(()=>selectNode(n),i*500))); playback.push(setTimeout(()=>showScenario('allowed'),sequence.length*500)); }
document.querySelectorAll('.node').forEach(n=>n.addEventListener('click',()=>{cancelPlayback();selectNode(n.dataset.node)}));
document.querySelectorAll('.scenario').forEach(s=>s.addEventListener('click',()=>{cancelPlayback();showScenario(s.dataset.scenario)}));
$('[data-action="play"]').addEventListener('click',play); $('[data-action="reset"]').addEventListener('click',()=>{cancelPlayback();selectNode('issuer');showScenario('allowed');}); selectNode('issuer'); showScenario('allowed');
