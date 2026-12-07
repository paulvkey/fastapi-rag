/** Fixed FastAPI transport and strict response checks; no backend credentials or dynamic destinations. */
import http from 'node:http';
import https from 'node:https';
import {lstat,open,realpath} from 'node:fs/promises';
import {constants} from 'node:fs';
import {resolve} from 'node:path';
export class GatewayError extends Error{constructor(code){super(code);this.name='GatewayError';this.code=code;}}
const fail=code=>{throw new GatewayError(code);};
export function assertRuntime(){const [major,minor,patch]=process.versions.node.split('.').map(Number);if(major<24||major===24&&(minor<22||minor===22&&patch<1))fail('node_version_unsupported');}
const record=x=>x!==null&&typeof x==='object'&&!Array.isArray(x);
function exact(value,keys){if(!record(value)||Object.keys(value).sort().join(',')!==[...keys].sort().join(','))fail('invalid_gateway_response');}
function boundedText(value,max,{empty=false}={}){return typeof value==='string'&&(empty||value.trim().length>0)&&[...value].length<=max&&!/[\u0000\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(value);}
const id=value=>typeof value==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(value);
export function gatewayEndpoint(value){
 if(typeof value!=='string'||value.length>2048)fail('invalid_gateway_url');let u;try{u=new URL(value);}catch{fail('invalid_gateway_url');}
 if(u.username||u.password||u.search||u.hash||!['','/'].includes(u.pathname)||!(u.protocol==='https:'||u.protocol==='http:'&&['127.0.0.1','[::1]'].includes(u.hostname)))fail('invalid_gateway_url');
 return u;
}
export function validateConfig(config){
 if(!record(config)||Object.keys(config).sort().join(',')!=='credentialState,gatewayUrl'||typeof config.credentialState!=='string'||!config.credentialState.startsWith('/')||config.credentialState.includes('\0')||resolve(config.credentialState)!==config.credentialState)fail('invalid_config');
 gatewayEndpoint(config.gatewayUrl);return Object.freeze({...config});
}
export function argumentsFor(args){
 if(!record(args)||Object.keys(args).some(k=>!['query','limit'].includes(k)))fail('invalid_arguments');
 const query=typeof args.query==='string'?args.query.trim():'';const limit=args.limit===undefined?6:args.limit;
 if(!boundedText(query,2000)||!Number.isInteger(limit)||limit<1||limit>10)fail('invalid_arguments');
 return {query,limit};
}
export async function readPrivateConfig(path){
 try{
  const absolute=resolve(path),stat=await lstat(absolute);
  if(stat.isSymbolicLink()||!stat.isFile()||stat.uid!==(process.geteuid?.()??process.getuid?.())||stat.nlink!==1||(stat.mode&0o777)!==0o600||stat.size>8192||await realpath(absolute)!==absolute)fail('unsafe_config_file');
  const handle=await open(absolute,constants.O_RDONLY|constants.O_NOFOLLOW);
  try{const after=await handle.stat();if(after.ino!==stat.ino||after.dev!==stat.dev||after.nlink!==1||after.uid!==stat.uid||(after.mode&0o777)!==0o600||after.size>8192)fail('unsafe_config_file');return await handle.readFile();}finally{await handle.close();}
 }catch(error){if(error instanceof GatewayError)throw error;fail('config_unavailable');}
}
function safePosition(value,depth=0){
 if(depth>6)return false;if(value===null||typeof value==='boolean')return true;
 if(typeof value==='number')return Number.isFinite(value)&&Math.abs(value)<=1e12;
 if(typeof value==='string')return boundedText(value,256,{empty:true});
 if(Array.isArray(value))return value.length<=64&&value.every(v=>safePosition(v,depth+1));
 if(record(value))return Object.keys(value).length<=16&&Object.entries(value).every(([k,v])=>/^[A-Za-z0-9_.-]{1,64}$/.test(k)&&!['__proto__','constructor','prototype'].includes(k)&&safePosition(v,depth+1));
 return false;
}
function sourceURL(value){if(value===null)return true;if(typeof value!=='string'||value.length>2048||/[\u0000-\u0020\u007f]/.test(value))return false;try{const u=new URL(value);return u.protocol==='https:'&&!u.username&&!u.password&&!u.search&&!u.hash;}catch{return false;}}
export function validateResponse(body,engine,limit,token){
 if(typeof token!=='string'||!/^[A-Za-z0-9._~+/=-]{32,4096}$/.test(token))fail('invalid_gateway_credential');
 // Refuse the complete response before selecting/truncating fields, including reflected metadata.
 if(!record(body))fail('invalid_gateway_response');
 let serialized;try{serialized=JSON.stringify(body);}catch{fail('invalid_gateway_response');}
 if(serialized.includes(token))fail('credential_reflection_refused');
 exact(body,['request_id','engine','status','evidence']);
 if(!id(body.request_id)||body.engine!==engine||!['ok','no_evidence'].includes(body.status)||!Array.isArray(body.evidence)||body.evidence.length>limit||(body.status==='ok')!==(body.evidence.length>0))fail('invalid_gateway_response');
 let total=0;
 for(const item of body.evidence){
  exact(item,['engine','kind','knowledge_base_id','document_id','chunk_id','title','content','positions','version','source_url','truncated']);
  if(item.engine!==engine||!(engine==='ragflow'?['source_chunk']:['text','faq','image_ocr']).includes(item.kind)||!id(item.knowledge_base_id)||!id(item.document_id)||!id(item.chunk_id)||!boundedText(item.title,256)||!boundedText(item.content,3000)||!Array.isArray(item.positions)||item.positions.length>20||!safePosition(item.positions)||Buffer.byteLength(JSON.stringify(item.positions))>4096||item.version!==null&&!boundedText(item.version,128,{empty:true})||!sourceURL(item.source_url)||typeof item.truncated!=='boolean')fail('invalid_gateway_response');
  total+=[...item.content].length;if(total>18000)fail('gateway_response_too_large');
 }
 return body;
}
export async function searchGateway(config,engine,args,token,{signal,transportKind='stdio',resource=null}={}){
 if(!['stdio','http'].includes(transportKind))fail('invalid_config');
 if(transportKind==='http'&&typeof resource!=='string')fail('invalid_config');
 if(!['ragflow','weknora'].includes(engine))fail('invalid_engine');
 const url=new URL('/v1/search',gatewayEndpoint(config.gatewayUrl));
 if(typeof token!=='string'||!/^[A-Za-z0-9._~+/=-]{32,4096}$/.test(token))fail('invalid_gateway_credential');
 const requestBody=JSON.stringify({engine,...argumentsFor(args)}),timeout=AbortSignal.timeout(60000),combined=signal?AbortSignal.any([signal,timeout]):timeout;
 const raw=await new Promise((resolveReply,reject)=>{
  let settled=false;
  const finish=(error,value)=>{if(settled)return;settled=true;error?reject(error):resolveReply(value);};
  const req=(url.protocol==='https:'?https:http).request(url,{method:'POST',agent:false,rejectUnauthorized:true,signal:combined,headers:{Accept:'application/json','Accept-Encoding':'identity','Content-Type':'application/json',Authorization:`Bearer ${token}`,'X-Knowledge-Transport':transportKind,...(transportKind==='http'?{'X-Knowledge-Resource':resource}:{}),'Content-Length':Buffer.byteLength(requestBody)}},res=>{
   const rejectResponse=code=>{finish(new GatewayError(code));res.destroy();};
   if(res.statusCode!==200){rejectResponse(res.statusCode>=300&&res.statusCode<400?'gateway_redirect_refused':[401,403,409,429,502,503].includes(res.statusCode)?`gateway_http_${res.statusCode}`:'gateway_unavailable');return;}
   if(res.headers['content-encoding']&&res.headers['content-encoding']!=='identity'){rejectResponse('gateway_encoding_refused');return;}
   if(!/^application\/json(?:\s*;|$)/i.test(res.headers['content-type']??'')){rejectResponse('invalid_gateway_response');return;}
   let bytes=0;const parts=[];
   res.on('data',part=>{bytes+=part.length;if(bytes>512*1024){rejectResponse('gateway_response_too_large');return;}parts.push(part);});
   res.on('error',()=>finish(new GatewayError('gateway_unavailable')));res.on('aborted',()=>finish(new GatewayError('gateway_unavailable')));
   res.on('end',()=>finish(null,Buffer.concat(parts)));
  });
  req.on('error',()=>finish(new GatewayError(combined.aborted?'gateway_timeout_or_cancelled':'gateway_unavailable')));
  req.end(requestBody);
 });
 let body;try{body=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw));}catch{fail('invalid_gateway_response');}
 return validateResponse(body,engine,args.limit??6,token);
}
