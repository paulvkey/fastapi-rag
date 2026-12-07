import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {createServer as createNetServer} from 'node:net';
import http from 'node:http';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {resolve,dirname,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {Client} from '@modelcontextprotocol/sdk/client/index.js';
import {StreamableHTTPClientTransport} from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import {createHTTPServer,validateHTTPConfig} from '../http-server.mjs';
const root=resolve(dirname(fileURLToPath(import.meta.url)),'../..');
const c={gatewayUrl:'http://127.0.0.1:8093',host:'127.0.0.1',port:8094,publicUrl:'https://mcp.fixture/mcp',issuer:'https://login.fixture'};
test('HTTP MCP public config rejects unsafe binding, extra identity and non-HTTPS public endpoint',()=>{
 for(const input of [{...c,host:'0.0.0.0'},{...c,publicUrl:'http://public/mcp'},{...c,employee_id:'forged'},{...c,publicUrl:'https://example.com/not-mcp'},{...c,gatewayUrl:'http://private/v1'}])assert.throws(()=>validateHTTPConfig(input));
});
test('real SDK HTTP MCP → real Uvicorn → synthetic authority/backends, isolated personal subjects',async t=>{
 const py=process.env.FASTAPI_TEST_PYTHON??join(root,'.venv','bin','python');
 const fixture=spawn(py,[join(root,'gateway','test_http.py')],{stdio:['ignore','pipe','pipe'],env:{...process.env,PYTHONDONTWRITEBYTECODE:'1'}});
 let logs='';fixture.stderr.on('data',p=>logs+=p);const lines=createInterface({input:fixture.stdout});
 let timer;const first=await Promise.race([once(lines,'line'),new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error('fixture_start_timeout')),15000);})]).finally(()=>clearTimeout(timer));
 const port=JSON.parse(first[0]).port,gatewayUrl=`http://127.0.0.1:${port}`;
 let ready=false;for(let i=0;i<100;i++){try{if((await fetch(gatewayUrl+'/healthz')).ok){ready=true;break;}}catch{}await new Promise(r=>setTimeout(r,30));}assert.ok(ready,logs);
 const reservation=createNetServer();reservation.listen(0,'127.0.0.1');await once(reservation,'listening');const httpPort=reservation.address().port;await new Promise(r=>reservation.close(r));
 const server=createHTTPServer({...c,port:httpPort,gatewayUrl});server.listen(httpPort,'127.0.0.1');await once(server,'listening');const url=new URL(`http://127.0.0.1:${httpPort}/mcp`);
 const clients=[];
 async function client(token){const cl=new Client({name:'fixture-client',version:'3.0.0'});const tr=new StreamableHTTPClientTransport(url,{requestInit:{headers:{Authorization:'Bearer '+token,Host:'mcp.fixture','X-User-ID':'not-trusted'}}});await cl.connect(tr);clients.push(cl);return cl;}
 try{
  await t.test('protected resource metadata has AS/resource but no identity',async()=>{const r=await fetch(new URL('/.well-known/oauth-protected-resource/mcp',url),{headers:{Host:'mcp.fixture'}});assert.equal(r.status,200);const d=await r.json();assert.equal(d.resource,c.publicUrl);assert.deepEqual(d.authorization_servers,[c.issuer]);assert.equal('user_id' in d,false);});
  await t.test('unauthorized and duplicate identity-free challenges',async()=>{for(const headers of [{Host:'mcp.fixture'},{Host:'mcp.fixture',Authorization:'Bearer '+'Z'.repeat(48)}]){const r=await fetch(url,{method:'POST',headers,body:'{}'});assert.equal(r.status,401);assert.match(r.headers.get('www-authenticate'),/resource_metadata=/);assert.ok(!JSON.stringify(await r.json()).includes('employee'));}});
  await t.test('valid OAuth token without scope returns standard insufficient_scope challenge',async()=>{const r=await fetch(url,{method:'POST',headers:{Authorization:'Bearer '+'C'.repeat(48)},body:'{}'});assert.equal(r.status,403);assert.match(r.headers.get('www-authenticate'),/insufficient_scope/);assert.match(r.headers.get('www-authenticate'),/knowledge.retrieve/);});
  await t.test('untrusted host and Origin rejected before authentication',async()=>{
   for(const headers of [{Host:'untrusted.example'},{Origin:'https://untrusted.example'}]){
    const status=await new Promise((resolve,reject)=>{const req=http.request(url,{method:'POST',headers},res=>{res.resume();resolve(res.statusCode);});req.on('error',reject);req.end('{}');});assert.equal(status,403);
   }
  });
  const [a,b]=await Promise.all([client('A'.repeat(48)),client('B'.repeat(48))]);
  await t.test('only two query/limit tools, no employee or scope fields',async()=>{const tools=await a.listTools();assert.deepEqual(tools.tools.map(x=>x.name),['search_ragflow','search_weknora']);for(const tool of tools.tools)assert.deepEqual(Object.keys(tool.inputSchema.properties),['query','limit']);});
  for(const engine of ['ragflow','weknora'])await t.test(engine+' concurrent employees get different permitted documents without IDs',async()=>{
   const results=await Promise.all([a,b].map(cl=>cl.callTool({name:'search_'+engine,arguments:{query:'fixture',limit:1}})));
   for(const r of results){assert.equal(r.structuredContent.ok,true);for(const s of ['private-employee-a','private-employee-b','pairwise-a','pairwise-b','principal','token_sha256'])assert.ok(!JSON.stringify(r).includes(s));}
   assert.notEqual(results[0].structuredContent.knowledge.evidence[0].document_id,results[1].structuredContent.knowledge.evidence[0].document_id);
  });
  await t.test('forged tool identity parameters rejected, not reflected',async()=>{const r=await a.callTool({name:'search_ragflow',arguments:{query:'fixture',user_id:'private-user-injected'}});assert.equal(r.isError,true);assert.ok(!JSON.stringify(r).includes('private-user-injected'));});
 }finally{
  await Promise.all(clients.map(cl=>cl.close().catch(()=>{})));server.closeAllConnections();await new Promise(r=>server.close(r));fixture.kill('SIGTERM');await once(fixture,'exit');lines.close();
 }
});
