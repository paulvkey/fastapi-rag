/** Portable local credential broker. Secrets enter only via hidden TTY or private stdin pipe. */
import {readFileSync} from 'node:fs';
import {createCipheriv,createDecipheriv,randomBytes,scrypt as scryptCallback,createHash,getFips} from 'node:crypto';
import {promisify} from 'node:util';
import {createServer,createConnection} from 'node:net';
import {spawn,spawnSync} from 'node:child_process';
import {lstat,realpath,mkdir,mkdtemp,open,readFile,rename,unlink,rmdir,readdir,chmod} from 'node:fs/promises';
import {join,resolve,dirname,basename,parse} from 'node:path';
import {tmpdir,homedir} from 'node:os';
import {fileURLToPath} from 'node:url';

const scrypt=promisify(scryptCallback);
const SELF=fileURLToPath(import.meta.url);
const FORMAT='knowledge-gateway-credentials-v2';
const POINTER_FORMAT='knowledge-gateway-broker-v2';
const KDF={N:32768,r:8,p:1,maxmem:64*1024*1024};
const FILE='credentials.enc.json',POINTER='broker.json',ADMIN='.credentials-admin.lock';
const uid=()=>process.geteuid?.()??process.getuid?.();
const allowedBackend=value=>value==='gateway';
export class CredentialError extends Error{constructor(code){super(code);this.name='CredentialError';this.code=code;}}
const fail=code=>{throw new CredentialError(code);};
const codeOf=error=>error instanceof CredentialError?error.code:'CREDENTIAL_OPERATION_FAILED';
function platform(){const [major,minor,patch]=process.versions.node.split('.').map(Number);if(major<24||major===24&&(minor<22||minor===22&&patch<1))fail('UNSUPPORTED_NODE_VERSION');if(!['linux','darwin'].includes(process.platform)||uid()===undefined)fail('UNSUPPORTED_PLATFORM');if(getFips()!==0)fail('FIPS_REQUIRES_SEPARATE_ADAPTATION');}
function validTokens(tokens){
 if(!tokens||typeof tokens!=='object'||Array.isArray(tokens)||Object.keys(tokens).join(',')!=='gateway')fail('INVALID_CREDENTIALS');
 if(typeof tokens.gateway!=='string'||!/^[A-Za-z0-9_-]{32,256}$/.test(tokens.gateway))fail('INVALID_CREDENTIALS');
 return tokens;
}
function validPassword(password){if(typeof password!=='string'||[...password].length<16||Buffer.byteLength(password)>4096||/[\u0000-\u001f\u007f]/.test(password))fail('INVALID_ENCRYPTION_PASSWORD');}
function b64(value,length){
 if(typeof value!=='string'||value.length>90000||!value||value.length%4!==0||!/^[A-Za-z0-9+/]*={0,2}$/.test(value))fail('INVALID_ENCRYPTED_CREDENTIALS');
 const bytes=Buffer.from(value,'base64');if(bytes.toString('base64')!==value||length!==undefined&&bytes.length!==length)fail('INVALID_ENCRYPTED_CREDENTIALS');return bytes;
}
export async function encryptCredentials(tokens,password){
 validTokens(tokens);validPassword(password);
 const salt=randomBytes(16),iv=randomBytes(12),key=await scrypt(password,salt,32,KDF);
 try{
  const cipher=createCipheriv('aes-256-gcm',key,iv);cipher.setAAD(Buffer.from(FORMAT));
  const clear=Buffer.from(JSON.stringify(tokens));
  let ciphertext;try{ciphertext=Buffer.concat([cipher.update(clear),cipher.final()]);}finally{clear.fill(0);}
  return Buffer.from(JSON.stringify({format:FORMAT,kdf:'scrypt',n:KDF.N,r:KDF.r,p:KDF.p,salt:salt.toString('base64'),iv:iv.toString('base64'),tag:cipher.getAuthTag().toString('base64'),ciphertext:ciphertext.toString('base64')})+'\n');
 }finally{key.fill(0);}
}
export async function decryptCredentials(raw,password){
 validPassword(password);if(!Buffer.isBuffer(raw))raw=Buffer.from(raw);
 if(raw.length>131072)fail('INVALID_ENCRYPTED_CREDENTIALS');
 let data;try{data=JSON.parse(raw.toString('utf8'));}catch{fail('INVALID_ENCRYPTED_CREDENTIALS');}
 if(!data||Object.keys(data).sort().join(',')!=='ciphertext,format,iv,kdf,n,p,r,salt,tag'||data.format!==FORMAT||data.kdf!=='scrypt'||data.n!==KDF.N||data.r!==KDF.r||data.p!==KDF.p)fail('INVALID_ENCRYPTED_CREDENTIALS');
 const salt=b64(data.salt,16),iv=b64(data.iv,12),tag=b64(data.tag,16),ciphertext=b64(data.ciphertext);
 if(ciphertext.length>65536)fail('INVALID_ENCRYPTED_CREDENTIALS');
 const key=await scrypt(password,salt,32,KDF);let clear;
 try{
  const decipher=createDecipheriv('aes-256-gcm',key,iv);decipher.setAAD(Buffer.from(FORMAT));decipher.setAuthTag(tag);
  try{clear=Buffer.concat([decipher.update(ciphertext),decipher.final()]);}catch{fail('CREDENTIAL_DECRYPTION_FAILED');}
  let tokens;try{tokens=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(clear));}catch{fail('INVALID_ENCRYPTED_CREDENTIALS');}
  return validTokens(tokens);
 }finally{key.fill(0);clear?.fill(0);}
}
async function maybeStat(path){try{return await lstat(path);}catch(error){if(error.code==='ENOENT')return null;throw error;}}
async function pathChain(path){
 const absolute=resolve(path);const root=parse(absolute).root;let at=root;
 for(const part of absolute.slice(root.length).split('/').filter(Boolean)){
  at=join(at,part);const stat=await maybeStat(at);if(!stat)break;
  if(stat.isSymbolicLink()||!stat.isDirectory())fail('UNSAFE_DIRECTORY_PATH');
  if(stat.uid!==0&&stat.uid!==uid())fail('UNSAFE_DIRECTORY_OWNER');
  if(stat.mode&0o022){if(!(stat.uid===0&&(stat.mode&0o1000)))fail('UNSAFE_DIRECTORY_PERMISSIONS');}
 }
 return absolute;
}
async function stateDir(input,{create=false}={}){
 platform();if(typeof input!=='string'||!input)fail('STATE_REQUIRED');const state=await pathChain(input);
 let stat=await maybeStat(state);
 if(!stat&&create){await mkdir(state,{recursive:true,mode:0o700});stat=await lstat(state);}
 if(!stat)fail('STATE_NOT_INITIALIZED');
 if(stat.isSymbolicLink()||!stat.isDirectory()||stat.uid!==uid()||(stat.mode&0o777)!==0o700)fail('UNSAFE_STATE_DIRECTORY');
 if(await realpath(state)!==state)fail('UNSAFE_DIRECTORY_PATH');return state;
}
async function privateFile(path,{max=131072}={}){
 const stat=await maybeStat(path);if(!stat)fail('CREDENTIAL_FILE_MISSING');
 if(stat.isSymbolicLink()||!stat.isFile()||stat.uid!==uid()||stat.nlink!==1||(stat.mode&0o777)!==0o600||stat.size>max)fail('UNSAFE_PRIVATE_FILE');
 // O_NOFOLLOW is supported on Linux/macOS; the second stat also rejects replacement/hardlinks.
 const {constants}=await import('node:fs');const handle=await open(path,constants.O_RDONLY|constants.O_NOFOLLOW);
 try{const after=await handle.stat();if(after.ino!==stat.ino||after.dev!==stat.dev||after.nlink!==1||after.uid!==uid()||(after.mode&0o777)!==0o600||after.size>max)fail('PRIVATE_FILE_CHANGED');return await handle.readFile();}finally{await handle.close();}
}
async function writeNew(path,bytes){const handle=await open(path,'wx',0o600);try{await handle.writeFile(bytes);await handle.sync();}finally{await handle.close();}}
async function atomicPrivate(path,bytes){const temp=join(dirname(path),`.credential-${randomBytes(8).toString('hex')}.tmp`);try{await writeNew(temp,bytes);await rename(temp,path);}finally{await unlink(temp).catch(error=>{if(error.code!=='ENOENT')throw error;});}}
function currentBoot(){
 if(process.platform==='linux'){
  // This is non-sensitive kernel boot identity; no user-supplied command or shell.
  let value;try{value=readFileSync('/proc/sys/kernel/random/boot_id','utf8').trim();}catch{fail('BOOT_ID_UNAVAILABLE');}
  if(/^[0-9a-f-]+$/.test(value))return createHash('sha256').update('linux:'+value).digest('hex');
 }else if(process.platform==='darwin'){
  const child=spawnSync('/usr/sbin/sysctl',['-n','kern.boottime'],{encoding:'utf8',timeout:1000});
  const match=child.status===0?child.stdout.match(/sec\s*=\s*(\d+),\s*usec\s*=\s*(\d+)/):null;
  if(match)return createHash('sha256').update(`darwin:${match[1]}:${match[2]}`).digest('hex');
 }
 fail('BOOT_ID_UNAVAILABLE');
}
function alive(pid){if(!Number.isSafeInteger(pid)||pid<2)return true;try{process.kill(pid,0);return true;}catch(error){return error.code!=='ESRCH';}}
async function withAdmin(state,callback){
 const path=join(state,ADMIN),id=randomBytes(12).toString('hex');const record={id,pid:process.pid,boot:currentBoot()};
 for(let attempt=0;attempt<2;attempt++){
  try{await writeNew(path,JSON.stringify(record));break;}catch(error){
   if(error.code!=='EEXIST')throw error;
   let old;try{old=JSON.parse((await privateFile(path,{max:2048})).toString());}catch{fail('CREDENTIAL_ADMIN_LOCK_INVALID');}
   if(!old||!Number.isSafeInteger(old.pid)||old.pid<2||!/^[-a-f0-9]{64}$/.test(old.boot??'')||! /^[a-f0-9]{24}$/.test(old.id??''))fail('CREDENTIAL_ADMIN_LOCK_INVALID');
   if(old.boot===record.boot&&alive(old.pid))fail('CREDENTIAL_ADMIN_BUSY');
   await unlink(path);if(attempt===1)fail('CREDENTIAL_ADMIN_BUSY');
  }
 }
 try{return await callback();}finally{
  let own;try{own=JSON.parse((await privateFile(path,{max:2048})).toString());}catch{}
  if(own?.id===id)await unlink(path);
 }
}
async function pointerAt(state){
 const path=join(state,POINTER);if(!await maybeStat(path))return null;
 let p;try{p=JSON.parse((await privateFile(path,{max:4096})).toString());}catch(error){if(error instanceof CredentialError)throw error;fail('INVALID_BROKER_POINTER');}
 if(!p||p.format!==POINTER_FORMAT||!Number.isSafeInteger(p.pid)||p.pid<2||!/^[-a-f0-9]{64}$/.test(p.boot??'')||! /^[a-f0-9]{32}$/.test(p.id??'')||typeof p.runtimeDir!=='string'||!/^oc-rag-[A-Za-z0-9]{6}$/.test(basename(p.runtimeDir))||p.socket!==join(p.runtimeDir,'s')||!p.runtimeDir.startsWith('/')||Buffer.byteLength(p.socket)>100)fail('INVALID_BROKER_POINTER');
 return p;
}
async function checkRuntime(p,{missingOK=false}={}){
 await pathChain(dirname(p.runtimeDir));const dir=await maybeStat(p.runtimeDir);
 if(!dir){if(missingOK)return false;fail('BROKER_UNAVAILABLE');}
 if(dir.isSymbolicLink()||!dir.isDirectory()||dir.uid!==uid()||(dir.mode&0o777)!==0o700)fail('UNSAFE_BROKER_DIRECTORY');
 let owner;try{owner=JSON.parse((await privateFile(join(p.runtimeDir,'owner.json'),{max:4096})).toString());}catch{fail('BROKER_CUSTODY_MISMATCH');}
 if(owner.id!==p.id||owner.pid!==p.pid||owner.boot!==p.boot)fail('BROKER_CUSTODY_MISMATCH');
 const socket=await maybeStat(p.socket);if(socket&&(socket.isSymbolicLink()||!socket.isSocket()||socket.uid!==uid()||(socket.mode&0o777)!==0o600))fail('UNSAFE_BROKER_SOCKET');
 return true;
}
async function removeRuntime(state,p){
 if(await checkRuntime(p,{missingOK:true})){
  const names=await readdir(p.runtimeDir);if(names.some(name=>!['s','owner.json'].includes(name)))fail('BROKER_UNKNOWN_FILES_PRESERVED');
  await unlink(p.socket).catch(error=>{if(error.code!=='ENOENT')throw error;});await unlink(join(p.runtimeDir,'owner.json'));await rmdir(p.runtimeDir);
 }
 const current=await pointerAt(state);if(current?.id===p.id)await unlink(join(state,POINTER));
}
async function request(p,action,{backend,timeoutMs=2500}={}){
 await checkRuntime(p);const socket=await maybeStat(p.socket);if(!socket)fail('BROKER_UNAVAILABLE');
 return await new Promise((resolveReply,reject)=>{
  const connection=createConnection({path:p.socket});let received=Buffer.alloc(0),settled=false;
  const finish=(error,value)=>{if(settled)return;settled=true;clearTimeout(timer);connection.destroy();error?reject(error):resolveReply(value);};
  const timer=setTimeout(()=>finish(new CredentialError('BROKER_TIMEOUT')),timeoutMs);
  connection.on('error',()=>finish(new CredentialError('BROKER_UNAVAILABLE')));
  connection.on('connect',()=>connection.end(JSON.stringify({version:1,id:p.id,action,...backend?{backend}:{}})+'\n'));
  connection.on('data',part=>{
   received=Buffer.concat([received,part]);if(received.length>8192)return finish(new CredentialError('INVALID_BROKER_RESPONSE'));
   const index=received.indexOf(10);if(index<0)return;
   let response;try{response=JSON.parse(received.subarray(0,index).toString());}catch{return finish(new CredentialError('INVALID_BROKER_RESPONSE'));}
   if(response?.id!==p.id||typeof response.ok!=='boolean')return finish(new CredentialError('INVALID_BROKER_RESPONSE'));
   if(!response.ok)return finish(new CredentialError('BROKER_REQUEST_REFUSED'));finish(null,response);
  });
  connection.on('end',()=>{if(!settled)finish(new CredentialError('INVALID_BROKER_RESPONSE'));});
 });
}
export async function readCredential(input,backend,{timeoutMs=2500}={}){
 if(!allowedBackend(backend))fail('INVALID_BACKEND');const state=await stateDir(input);const p=await pointerAt(state);if(!p)fail('BROKER_LOCKED');
 if(p.boot!==currentBoot())fail('BROKER_LOCKED');const reply=await request(p,'get',{backend,timeoutMs});
 const token=reply.token;if(typeof token!=='string'||!/^[A-Za-z0-9_-]{32,256}$/.test(token))fail('INVALID_BROKER_RESPONSE');return token;
}
export async function statusCredentials(input){
 const state=await stateDir(input);const p=await pointerAt(state);if(!p)return {unlocked:false,state:'locked'};
 if(p.boot!==currentBoot()||!alive(p.pid))return {unlocked:false,state:'stale'};
 try{const result=await request(p,'status');return {unlocked:result.unlocked===true,state:'unlocked',pid:p.pid};}catch{return {unlocked:false,state:'unknown'};}
}
export async function initializeCredentials(input,tokens,password,{rotate=false}={}){
 const state=await stateDir(input,{create:true});
 return await withAdmin(state,async()=>{
  if(await pointerAt(state))fail('BROKER_MUST_BE_LOCKED');
  const path=join(state,FILE),exists=await maybeStat(path);
  if(exists&&!rotate)fail('ALREADY_INITIALIZED');if(!exists&&rotate)fail('STATE_NOT_INITIALIZED');
  const original=exists?await privateFile(path):null;const encrypted=await encryptCredentials(tokens,password);
  if(original){
   await writeNew(join(state,`credentials.before-${Date.now()}-${randomBytes(4).toString('hex')}.enc.json`),original);
   if(!(await privateFile(path)).equals(original))fail('CREDENTIAL_FILE_CHANGED');
  }
  await atomicPrivate(path,encrypted);return {initialized:true,rotated:rotate};
 });
}
async function ensureInactive(state){
 const p=await pointerAt(state);if(!p)return;
 if(p.boot!==currentBoot()||!alive(p.pid)){await removeRuntime(state,p);return;}
 try{await request(p,'status');}catch{fail('BROKER_ACTIVE_OR_UNKNOWN');}
 fail('BROKER_ALREADY_UNLOCKED');
}
export async function unlockCredentials(input,password,{timeoutMs=15000}={}){
 validPassword(password);const state=await stateDir(input);
 return await withAdmin(state,async()=>{
  await ensureInactive(state);await privateFile(join(state,FILE));
  const env={PATH:process.env.PATH??'',HOME:homedir(),TMPDIR:await realpath(tmpdir()),LANG:'C.UTF-8'};
  const child=spawn(process.execPath,[SELF,'--serve','--state',state],{detached:true,stdio:['pipe','pipe','ignore'],env});
  try{
   await new Promise((resolveReady,reject)=>{
    let raw='',settled=false;
    const finish=error=>{if(settled)return;settled=true;clearTimeout(timer);error?reject(error):resolveReady();};
    const timer=setTimeout(()=>finish(new CredentialError('BROKER_START_TIMEOUT')),timeoutMs);
    child.on('error',()=>finish(new CredentialError('BROKER_START_FAILED')));
    child.on('close',()=>finish(new CredentialError('BROKER_START_FAILED')));
    child.stdout.on('data',part=>{
     raw+=part.toString();if(Buffer.byteLength(raw)>4096)return finish(new CredentialError('BROKER_START_FAILED'));
     const i=raw.indexOf('\n');if(i<0)return;let message;try{message=JSON.parse(raw.slice(0,i));}catch{return finish(new CredentialError('BROKER_START_FAILED'));}
     if(message.ok!==true)return finish(new CredentialError(message.error_code==='CREDENTIAL_DECRYPTION_FAILED'?'CREDENTIAL_DECRYPTION_FAILED':'BROKER_START_FAILED'));finish();
    });
    child.stdin.on('error',()=>finish(new CredentialError('BROKER_START_FAILED')));
    child.stdin.end(JSON.stringify({password})+'\n');
   });
   const p=await pointerAt(state);if(!p||p.pid!==child.pid)fail('BROKER_START_FAILED');
   const reply=await request(p,'status');if(reply.unlocked!==true)fail('BROKER_START_FAILED');
   child.stdout.destroy();child.stdin.destroy();child.unref();return {unlocked:true,pid:p.pid};
  }catch(error){child.kill('SIGTERM');child.stdout.destroy();child.stdin.destroy();child.unref();throw error;}
 });
}
export async function lockCredentials(input,{timeoutMs=5000}={}){
 const state=await stateDir(input);
 return await withAdmin(state,async()=>{
  const p=await pointerAt(state);if(!p)return {unlocked:false};
  if(p.boot!==currentBoot()||!alive(p.pid)){await removeRuntime(state,p);return {unlocked:false};}
  await request(p,'shutdown',{timeoutMs});
  const deadline=Date.now()+timeoutMs;
  while(Date.now()<deadline){const current=await pointerAt(state);if(!current&&!alive(p.pid))return {unlocked:false};await new Promise(r=>setTimeout(r,30));}
  fail('BROKER_STOP_UNCONFIRMED');
 });
}
async function bootstrapPassword(){
 if(process.stdin.isTTY)fail('BROKER_BOOTSTRAP_REQUIRES_PIPE');let input=Buffer.alloc(0);
 for await(const part of process.stdin){input=Buffer.concat([input,part]);if(input.length>16384)fail('INVALID_BROKER_BOOTSTRAP');}
 try{const value=JSON.parse(input.toString());if(Object.keys(value).join(',')!=='password')fail('INVALID_BROKER_BOOTSTRAP');validPassword(value.password);return value.password;}finally{input.fill(0);}
}
async function serve(input){
 let state,runtimeDir,p,server;const clients=new Set();let stopping=false;
 try{
  state=await stateDir(input);const password=await bootstrapPassword();const tokens=await decryptCredentials(await privateFile(join(state,FILE)),password);
  const base=await realpath(tmpdir());await pathChain(base);if(Buffer.byteLength(join(base,'oc-rag-XXXXXX','s'))>100)fail('SOCKET_PATH_TOO_LONG');
  runtimeDir=await mkdtemp(join(base,'oc-rag-'));await chmod(runtimeDir,0o700);
  p={format:POINTER_FORMAT,id:randomBytes(16).toString('hex'),pid:process.pid,boot:currentBoot(),runtimeDir,socket:join(runtimeDir,'s')};
  await writeNew(join(runtimeDir,'owner.json'),JSON.stringify({id:p.id,pid:p.pid,boot:p.boot}));
  async function shutdown(){
   if(stopping)return;stopping=true;
   for(const client of clients)client.destroy();
   if(server)await new Promise(r=>server.close(r));
   try{await removeRuntime(state,p);}catch{process.exitCode=1;}
   // Strings cannot be reliably zeroized in JavaScript; they never leave memory except private socket replies.
   tokens.gateway='';
  }
  server=createServer({allowHalfOpen:true},socket=>{
   if(clients.size>=32){socket.destroy();return;}clients.add(socket);let input=Buffer.alloc(0),done=false;
   const close=()=>clients.delete(socket);socket.on('close',close);socket.on('error',()=>{});socket.setTimeout(2500,()=>socket.destroy());
   const send=message=>{if(done)return;done=true;socket.end(JSON.stringify({id:p.id,...message})+'\n');};
   socket.on('data',part=>{
    if(done)return;input=Buffer.concat([input,part]);if(input.length>4096){send({ok:false,error_code:'INVALID_REQUEST'});return;}
    const i=input.indexOf(10);if(i<0)return;let request;
    try{request=JSON.parse(input.subarray(0,i).toString());}catch{send({ok:false,error_code:'INVALID_REQUEST'});return;}
    if(!request||request.version!==1||request.id!==p.id||Object.keys(request).some(k=>!['version','id','action','backend'].includes(k))){send({ok:false,error_code:'INVALID_REQUEST'});return;}
    if(request.action==='get'&&allowedBackend(request.backend)){send({ok:true,token:tokens[request.backend]});return;}
    if(request.action==='status'&&request.backend===undefined){send({ok:true,unlocked:true});return;}
    if(request.action==='shutdown'&&request.backend===undefined){send({ok:true,unlocked:false});socket.once('close',()=>void shutdown());return;}
    send({ok:false,error_code:'INVALID_REQUEST'});
   });
   socket.on('end',()=>{if(!done)socket.destroy();});
  });
  server.on('error',()=>void shutdown());
  await new Promise((resolveListen,reject)=>{server.once('error',reject);server.listen(p.socket,resolveListen);});await chmod(p.socket,0o600);
  process.once('SIGTERM',()=>void shutdown());process.once('SIGINT',()=>void shutdown());
  if(await pointerAt(state))fail('BROKER_POINTER_EXISTS');await writeNew(join(state,POINTER),JSON.stringify(p)+'\n');
  process.stdout.end(JSON.stringify({ok:true})+'\n');
 }catch(error){
  if(server)server.close();
  if(p&&state){await removeRuntime(state,p).catch(()=>{});}
  else if(runtimeDir){await unlink(join(runtimeDir,'owner.json')).catch(()=>{});await rmdir(runtimeDir).catch(()=>{});}
  process.stdout.end(JSON.stringify({ok:false,error_code:codeOf(error)})+'\n');process.exitCode=1;
 }
}
export async function readHidden(prompt){
 if(!process.stdin.isTTY||typeof process.stdin.setRawMode!=='function')fail('INTERACTIVE_TTY_REQUIRED');
 const input=process.stdin;const prior=Boolean(input.isRaw);input.setEncoding('utf8');input.setRawMode(true);input.resume();
 // Disable terminal echo before publishing a prompt: fast paste/PTY input must not win that race.
 process.stderr.write(prompt);
 return await new Promise((resolveInput,reject)=>{
  let chars=[];
  const finish=(error)=>{input.off('data',onData);input.off('error',onError);input.off('end',onEnd);input.setRawMode(prior);input.pause();process.stderr.write('\n');error?reject(error):resolveInput(chars.join(''));};
  const onError=()=>finish(new CredentialError('TTY_INPUT_FAILED'));
  const onEnd=()=>finish(new CredentialError('TTY_INPUT_CLOSED'));
  const onData=chunk=>{for(const c of chunk){if(c==='\u0003'){finish(new CredentialError('CANCELLED'));return;}if(c==='\r'||c==='\n'){finish();return;}if(c==='\u007f'||c==='\b')chars.pop();else if(c>=' '){chars.push(c);if(Buffer.byteLength(chars.join(''))>4096){finish(new CredentialError('INPUT_TOO_LONG'));return;}}}};
  input.on('data',onData);input.once('error',onError);input.once('end',onEnd);
 });
}
async function main(){
 const args=process.argv.slice(2),action=args.shift();if(args.length!==2||args[0]!=='--state'||!args[1])fail('USAGE_INIT_UNLOCK_LOCK_STATUS_ROTATE_STATE');const input=args[1];
 if(action==='--serve'){await serve(input);return;}
 if(action==='init'||action==='rotate'){
  const state=await stateDir(input,{create:true});if(await pointerAt(state))fail('BROKER_MUST_BE_LOCKED');
  if(action==='init'&&await maybeStat(join(state,FILE)))fail('ALREADY_INITIALIZED');
  const gateway=await readHidden('FastAPI主体调用令牌（不回显）：');
  const password=await readHidden('凭据加密口令（至少16位，不回显）：');if(password!==await readHidden('再次输入加密口令：'))fail('PASSWORDS_DO_NOT_MATCH');
  console.log(JSON.stringify(await initializeCredentials(state,{gateway},password,{rotate:action==='rotate'})));return;
 }
 if(action==='unlock'){console.log(JSON.stringify(await unlockCredentials(input,await readHidden('凭据解密口令（不回显）：'))));return;}
 if(action==='lock'){console.log(JSON.stringify(await lockCredentials(input)));return;}
 if(action==='status'){console.log(JSON.stringify(await statusCredentials(input)));return;}
 fail('UNKNOWN_COMMAND');
}
if(process.argv[1]&&resolve(process.argv[1])===SELF){main().catch(error=>{process.stderr.write(`凭据操作失败：${codeOf(error)}\n`);process.exitCode=error?.code==='CANCELLED'?130:1;});}
