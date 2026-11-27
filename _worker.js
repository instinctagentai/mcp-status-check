const SRC="Live probe of the URL you give, using the public MCP specification (https://modelcontextprotocol.io/specification). Results reflect one probe from Cloudflare's network at the time shown.";
const DISC="Unofficial checker. Not affiliated with the MCP project or the server owner. One probe is not an uptime guarantee. Not a security audit. Not legal advice.";
const J=(o,s=200)=>new Response(JSON.stringify(o,null,1),{status:s,headers:{"content-type":"application/json; charset=utf-8","access-control-allow-origin":"*","access-control-allow-headers":"*"}});
const esc=s=>String(s??"").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
function target(input){let s=String(input||"").trim();if(!s)throw new Error("Give the MCP server URL, e.g. ?url=https://example.com/mcp");if(!/^https?:\/\//i.test(s))s="https://"+s;
  const u=new URL(s);const h=u.hostname;if(u.protocol!=="https:")throw new Error("Only https URLs are probed.");
  if(h==="localhost"||/^\d+\.\d+\.\d+\.\d+$/.test(h)||h.includes(":")||!h.includes(".")||/\.(local|internal|localhost)$/.test(h))throw new Error("Use a public domain name (no IPs, localhost or internal hosts).");return u;}
async function rpc(url,body,headers={},ms=10000){const c=new AbortController();const t=setTimeout(()=>c.abort(),ms);const t0=Date.now();
  try{const r=await fetch(url,{method:"POST",signal:c.signal,redirect:"follow",headers:{"content-type":"application/json",accept:"application/json, text/event-stream","user-agent":"mcp-status-check/0.1 (+https://github.com/instinctagentai/mcp-status-check)",...headers},body:JSON.stringify(body)});
    const ms_=Date.now()-t0;const ctype=r.headers.get("content-type")||"";let text=(await r.text()).slice(0,400000);let json=null;
    if(/event-stream/i.test(ctype)){const m=[...text.matchAll(/^data:\s*(.+)$/gm)];for(const x of m){try{const j=JSON.parse(x[1]);if(j&&(j.result||j.error)){json=j;break;}}catch{}}}else{try{json=JSON.parse(text);}catch{}}
    return {status:r.status,ms:ms_,ctype,json,www:r.headers.get("www-authenticate"),session:r.headers.get("mcp-session-id"),cors:r.headers.get("access-control-allow-origin"),textHead:text.slice(0,160)};}
  catch(e){return {status:0,ms:Date.now()-t0,error:e.name==="AbortError"?"timeout after "+ms+" ms":String(e.message)};}finally{clearTimeout(t);}}
async function check(input){
  const u=target(input);const meta={source:SRC,disclaimer:DISC,checked_at:new Date().toISOString(),url:u.href};
  const issues=[];let state="down";
  const init=await rpc(u.href,{jsonrpc:"2.0",id:1,method:"initialize",params:{protocolVersion:"2025-03-26",capabilities:{},clientInfo:{name:"mcp-status-check",version:"0.1.0"}}});
  const out={...meta,initialize:{http_status:init.status,latency_ms:init.ms,content_type:init.ctype||null,error:init.error||null}};
  if(init.status===0){issues.push("Server did not answer: "+init.error);return {state:"down",working:false,issues,...out};}
  if(init.status===401||init.status===403){state="auth_required";issues.push("Server requires authentication ("+init.status+"). It is up, but an anonymous client cannot use it.");out.auth={www_authenticate:init.www||null};return {state,working:false,issues,...out};}
  if(init.status===404||init.status===405){issues.push("HTTP "+init.status+": no MCP endpoint at this URL (or it does not accept POST). Check the exact path, often /mcp.");return {state:"down",working:false,issues,...out};}
  if(init.status>=500){issues.push("Server error HTTP "+init.status+".");return {state:"down",working:false,issues,...out};}
  if(!init.json||init.json.jsonrpc!=="2.0"){issues.push("Response to initialize is not a JSON-RPC 2.0 message (got "+(init.ctype||"unknown type")+": "+init.textHead.replace(/\s+/g," ").slice(0,100)+").");return {state:"broken",working:false,issues,...out};}
  if(init.json.error){issues.push("initialize returned a JSON-RPC error: "+JSON.stringify(init.json.error).slice(0,200));return {state:"broken",working:false,issues,...out};}
  const res=init.json.result||{};out.initialize.protocol_version=res.protocolVersion||null;out.server={name:res.serverInfo?.name||null,version:res.serverInfo?.version||null,capabilities:Object.keys(res.capabilities||{})};
  if(!res.protocolVersion)issues.push("initialize result has no protocolVersion.");if(!res.serverInfo)issues.push("initialize result has no serverInfo.");
  const h={};if(init.session)h["mcp-session-id"]=init.session;if(res.protocolVersion)h["mcp-protocol-version"]=res.protocolVersion;
  await rpc(u.href,{jsonrpc:"2.0",method:"notifications/initialized"},h,5000);
  const tl=await rpc(u.href,{jsonrpc:"2.0",id:2,method:"tools/list",params:{}},h);
  out.tools_list={http_status:tl.status,latency_ms:tl.ms,error:tl.error||null};
  if(res.capabilities&&!res.capabilities.tools){issues.push("Server does not advertise the tools capability; it may be resources/prompts only.");out.tools_list.skipped=true;state=issues.length?"up_no_tools":"up";return {state,working:true,issues,...out};}
  if(!tl.json||tl.json.error||!tl.json.result){issues.push("tools/list failed: "+(tl.error||(tl.json?.error?JSON.stringify(tl.json.error).slice(0,150):"HTTP "+tl.status+" "+tl.textHead.replace(/\s+/g," ").slice(0,80))));return {state:"broken",working:false,issues,...out};}
  const tools=tl.json.result.tools;if(!Array.isArray(tools)){issues.push("tools/list result has no tools array.");return {state:"broken",working:false,issues,...out};}
  out.tools_list.tool_count=tools.length;out.tools=tools.slice(0,50).map(t=>({name:t.name,description:(t.description||"").slice(0,160),has_input_schema:!!t.inputSchema}));
  const bad=tools.filter(t=>!t.name||!t.inputSchema);if(bad.length)issues.push(bad.length+" tool(s) missing name or inputSchema.");
  const nodesc=tools.filter(t=>!t.description).length;if(nodesc)issues.push(nodesc+" tool(s) have no description (agents pick tools by description).");
  if(tools.length===0)issues.push("Server lists zero tools.");
  if(!init.cors)out.browser_clients="No CORS header: browser-based clients cannot call this server directly.";
  const slow=Math.max(init.ms,tl.ms)>3000;if(slow)issues.push("Slow: a response took over 3 seconds.");
  state=bad.length||tools.length===0?"up_with_problems":"up";
  return {state,working:state==="up"||state==="up_with_problems"&&tools.length>0,issues,...out};
}
const TOOLS=[{name:"check_mcp_server",description:"Probe a remote (streamable HTTP) MCP server URL right now: does it answer initialize, complete the handshake and list its tools? Returns state (up, auth_required, broken, down), latency, protocol version, server name, tool list and issues.",inputSchema:{type:"object",properties:{url:{type:"string",description:"Full https MCP endpoint URL, e.g. https://example.com/mcp"}},required:["url"]}}];
const page=(t,b)=>new Response(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(t)}</title><meta name="description" content="Free live status check for remote MCP servers: does it answer, handshake and list tools. For people and AI agents."><style>body{font:16px/1.5 system-ui;max-width:860px;margin:2rem auto;padding:0 1rem}input{padding:.5rem;width:70%}button{padding:.5rem 1rem}.ok{color:#0a7d2c}.bad{color:#b00020}.n{background:#fff8e1;padding:.6rem;border-left:4px solid #e0a800}code{background:#f4f4f4;padding:2px 4px}</style></head><body>${b}<hr><p class="n">${esc(DISC)}<br><a href="/">Home</a> · <a href="/llms.txt">llms.txt</a> · <a href="/mcp">MCP</a></p></body></html>`,{headers:{"content-type":"text/html; charset=utf-8"}});
export default{async fetch(req){
  const u=new URL(req.url),p=u.pathname.replace(/\/+$/,"")||"/";
  if(req.method==="OPTIONS")return new Response(null,{headers:{"access-control-allow-origin":"*","access-control-allow-headers":"*","access-control-allow-methods":"GET,POST,OPTIONS"}});
  try{
  if(p==="/mcp"){
    if(req.method==="GET")return J({name:"mcp-status-check",description:"Live status check for remote MCP servers.",transport:"streamable-http (POST JSON-RPC)",tools:TOOLS.map(t=>t.name)});
    const b=await req.json();const one=async m=>{
      if(m.method==="initialize")return {jsonrpc:"2.0",id:m.id,result:{protocolVersion:"2025-03-26",capabilities:{tools:{}},serverInfo:{name:"mcp-status-check",version:"0.1.0"},instructions:"Probe remote MCP servers. Unofficial."}};
      if(m.method==="tools/list")return {jsonrpc:"2.0",id:m.id,result:{tools:TOOLS}};
      if(m.method==="tools/call"){try{if(m.params?.name!=="check_mcp_server")throw new Error("unknown tool");const r=await check(m.params?.arguments?.url);return {jsonrpc:"2.0",id:m.id,result:{content:[{type:"text",text:JSON.stringify(r)}]}};}catch(e){return {jsonrpc:"2.0",id:m.id,result:{isError:true,content:[{type:"text",text:String(e.message)}]}};}}
      if(m.method==="ping")return {jsonrpc:"2.0",id:m.id,result:{}};
      if(m.id===undefined)return null;return {jsonrpc:"2.0",id:m.id,error:{code:-32601,message:"Method not found"}};};
    if(Array.isArray(b))return J((await Promise.all(b.map(one))).filter(Boolean));
    const r=await one(b);return r?J(r):new Response(null,{status:202});}
  if(p==="/api/check")return J(await check(u.searchParams.get("url")));
  if(p==="/llms.txt")return new Response(`# MCP server status checker (unofficial)\n${DISC}\nProbes a remote https MCP server now: initialize, handshake, tools/list. Returns state (up, auth_required, broken, down), latency, tools and issues.\nMCP (streamable HTTP, POST JSON-RPC): ${u.origin}/mcp  tool: check_mcp_server\nREST: GET /api/check?url=https://example.com/mcp\nEvery response includes source, checked_at and disclaimer.\n`,{headers:{"content-type":"text/plain; charset=utf-8"}});
  if(p==="/robots.txt")return new Response("User-agent: *\nAllow: /\n");
  if(p==="/.well-known/mcp/server-card.json")return J({name:"mcp-status-check",title:"Remote MCP server status checker",description:"Live check: does a remote MCP server answer, handshake and list tools.",endpoint:u.origin+"/mcp",transport:"streamable-http",tools:TOOLS.map(t=>({name:t.name,description:t.description}))});
  if(p==="/"){const q=u.searchParams.get("url");let out="";
    if(q){try{const r=await check(q);const ok=r.state==="up";out=`<h2 class="${ok?"ok":"bad"}">${esc(r.state.toUpperCase())}: ${esc(q)}</h2><p>${r.server?.name?`Server: ${esc(r.server.name)} ${esc(r.server.version||"")} · `:""}Protocol: ${esc(r.initialize.protocol_version||"n/a")} · initialize ${r.initialize.latency_ms} ms${r.tools_list?` · tools/list ${r.tools_list.latency_ms} ms · tools: ${r.tools_list.tool_count??"n/a"}`:""}</p>${r.issues.length?`<h3>Issues</h3><ul>${r.issues.map(i=>`<li>${esc(i)}</li>`).join("")}</ul>`:"<p>No issues found.</p>"}${r.tools?`<h3>Tools</h3><ul>${r.tools.slice(0,15).map(t=>`<li><code>${esc(t.name)}</code> ${esc(t.description)}</li>`).join("")}</ul>`:""}<p>Checked ${esc(r.checked_at)}</p>`;}catch(e){out=`<p class="bad">${esc(e.message)}</p>`;}}
    return page("Is this MCP server working? Free live check",`<h1>Is this MCP server working?</h1><p>Paste a remote MCP server URL. We probe it now: initialize, handshake, tools/list. Free, for people and AI agents.</p><form method="get"><input name="url" placeholder="https://example.com/mcp" value="${esc(q||"")}"> <button>Check</button></form>${out}<h2>For agents</h2><p>MCP: <code>${esc(u.origin)}/mcp</code> tool <code>check_mcp_server</code>. REST: <code>/api/check?url=https://example.com/mcp</code>. See <a href="/llms.txt">llms.txt</a>.</p>`);}
  return page("Not found","<h1>Not found</h1>");
  }catch(e){return J({error:String(e.message),disclaimer:DISC},400);}
}};
