import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,realpath,mkdir,chmod,readFile,readdir,lstat,symlink,writeFile,unlink,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawn} from 'node:child_process';
import {createConnection} from 'node:net';
import {CredentialError,encryptCredentials,decryptCredentials,initializeCredentials,unlockCredentials,readCredential,lockCredentials,statusCredentials} from '../credentials.mjs';
const cli=fileURLToPath(new URL('../credentials.mjs',import.meta.url));
const tokens={gateway:'G'.repeat(48)};
const password='synthetic-passphrase-123456789';
const next={gateway:'N'.repeat(48)};
async function fixture(){const base=await realpath(tmpdir());const root=await mkdtemp(join(base,'credential-test-'));const state=join(root,'state');return {root,state};}
async function clean(f){try{await lockCredentials(f.state);}catch(error){try{await lstat(join(f.state,'broker.json'));throw Error('Broker cleanup unconfirmed; fixture preserved');}catch(check){if(check.code!=='ENOENT')throw check;}}await rm(f.root,{recursive:true,force:true});}
async function command(args){return await new Promise((resolve,reject)=>{const c=spawn(process.execPath,[cli,...args],{stdio:['pipe','pipe','pipe']});let stdout='',stderr='';c.stdout.on('data',p=>stdout+=p);c.stderr.on('data',p=>stderr+=p);c.on('error',reject);c.on('close',code=>resolve({code,stdout,stderr}));c.stdin.end();});}
async function rawRequest(pointer,message){return await new Promise((resolve,reject)=>{const socket=createConnection(pointer.socket);let raw='';socket.on('connect',()=>socket.end(message));socket.on('data',p=>raw+=p);socket.on('error',reject);socket.on('end',()=>resolve(raw));socket.setTimeout(3000,()=>socket.destroy(Error('timeout')));});}

test('AES-GCM+scrypt roundtrip does not persist plaintext',async()=>{
 const raw=await encryptCredentials(tokens,password);
 for(const value of [...Object.values(tokens),password])assert.ok(!raw.includes(Buffer.from(value)));
 assert.deepEqual(await decryptCredentials(raw,password),tokens);
 const data=JSON.parse(raw);assert.equal(data.n,32768);assert.equal(data.r,8);assert.equal(data.p,1);
});
test('wrong password and authenticated ciphertext tampering fail',async()=>{
 const raw=await encryptCredentials(tokens,password);
 await assert.rejects(decryptCredentials(raw,'wrong-password-123456789'),/CREDENTIAL_DECRYPTION_FAILED/);
 const data=JSON.parse(raw);const bytes=Buffer.from(data.ciphertext,'base64');bytes[0]^=1;data.ciphertext=bytes.toString('base64');
 await assert.rejects(decryptCredentials(JSON.stringify(data),password),/CREDENTIAL_DECRYPTION_FAILED/);
});
test('untrusted KDF parameters and malformed base64 rejected before derivation',async()=>{
 const data=JSON.parse(await encryptCredentials(tokens,password));
 await assert.rejects(decryptCredentials(JSON.stringify({...data,n:2**30}),password),/INVALID_ENCRYPTED_CREDENTIALS/);
 await assert.rejects(decryptCredentials(JSON.stringify({...data,iv:'not-base64'}),password),/INVALID_ENCRYPTED_CREDENTIALS/);
});
test('backend/token/password shapes are bounded',async()=>{
 await assert.rejects(encryptCredentials({gateway:'not-a-valid-token'},password),/INVALID_CREDENTIALS/);
 await assert.rejects(encryptCredentials({...tokens,extra:'x'},password),/INVALID_CREDENTIALS/);
 await assert.rejects(encryptCredentials(tokens,'short'),/INVALID_ENCRYPTION_PASSWORD/);
 await assert.rejects(readCredential('/irrelevant','other'),/INVALID_BACKEND/);
});
test('initialization creates only private encrypted disk file, refuses overwrite',async()=>{
 const f=await fixture();try{
  await initializeCredentials(f.state,tokens,password);
  assert.equal((await lstat(f.state)).mode&0o777,0o700);
  assert.equal((await lstat(join(f.state,'credentials.enc.json'))).mode&0o777,0o600);
  const raw=await readFile(join(f.state,'credentials.enc.json'));
  assert.ok(!raw.includes(Buffer.from(tokens.gateway)));
  await assert.rejects(initializeCredentials(f.state,next,password),/ALREADY_INITIALIZED/);
  assert.deepEqual(await statusCredentials(f.state),{unlocked:false,state:'locked'});
 }finally{await clean(f);}
});
test('real detached Unix broker serves only gateway credential then lock removes it',async()=>{
 const f=await fixture();try{
  await initializeCredentials(f.state,tokens,password);const info=await unlockCredentials(f.state,password);assert.equal(info.unlocked,true);
  const pointer=JSON.parse(await readFile(join(f.state,'broker.json'),'utf8'));
  assert.ok(Buffer.byteLength(pointer.socket)<=100);
  assert.equal((await lstat(pointer.runtimeDir)).mode&0o777,0o700);assert.equal((await lstat(pointer.socket)).mode&0o777,0o600);
  for(const value of [...Object.values(tokens),password])assert.ok(!JSON.stringify(pointer).includes(value));
  assert.equal(await readCredential(f.state,'gateway'),tokens.gateway);
  for(const old of ['ragflow','weknora'])await assert.rejects(readCredential(f.state,old),/INVALID_BACKEND/);
  const status=await statusCredentials(f.state);assert.equal(status.unlocked,true);assert.ok(!JSON.stringify(status).includes(tokens.gateway));
  assert.deepEqual(await lockCredentials(f.state),{unlocked:false});
  assert.throws(()=>process.kill(info.pid,0),e=>e.code==='ESRCH');
  await assert.rejects(readCredential(f.state,'gateway'),/BROKER_LOCKED/);
  await assert.rejects(lstat(pointer.runtimeDir),e=>e.code==='ENOENT');
  await assert.rejects(lstat(join(f.state,'broker.json')),e=>e.code==='ENOENT');
 }finally{await clean(f);}
});
test('wrong unlock password never publishes a broker pointer',async()=>{
 const f=await fixture();try{
  await initializeCredentials(f.state,tokens,password);
  await assert.rejects(unlockCredentials(f.state,'incorrect-password-12345'),CredentialError);
  await assert.rejects(lstat(join(f.state,'broker.json')),e=>e.code==='ENOENT');
  assert.equal((await statusCredentials(f.state)).state,'locked');
 }finally{await clean(f);}
});
test('second unlock and rotation while broker active refuse; locked rotation preserves encrypted recovery',async()=>{
 const f=await fixture();try{
  await initializeCredentials(f.state,tokens,password);await unlockCredentials(f.state,password);
  await assert.rejects(unlockCredentials(f.state,password),/BROKER_ALREADY_UNLOCKED/);
  await assert.rejects(initializeCredentials(f.state,next,password,{rotate:true}),/BROKER_MUST_BE_LOCKED/);
  await lockCredentials(f.state);await initializeCredentials(f.state,next,password,{rotate:true});
  assert.equal((await readdir(f.state)).filter(n=>n.startsWith('credentials.before-')).length,1);
  await unlockCredentials(f.state,password);assert.equal(await readCredential(f.state,'gateway'),next.gateway);
 }finally{await clean(f);}
});
test('unsafe state and symlink credential file refuse',async()=>{
 const f=await fixture();try{
  await mkdir(f.state,{mode:0o755});await chmod(f.state,0o755);await assert.rejects(initializeCredentials(f.state,tokens,password),/UNSAFE_STATE_DIRECTORY/);
  await chmod(f.state,0o700);await initializeCredentials(f.state,tokens,password);
  const outside=join(f.root,'elsewhere');await writeFile(outside,'not a credential',{mode:0o600});
  await unlink(join(f.state,'credentials.enc.json'));await symlink(outside,join(f.state,'credentials.enc.json'));
  await assert.rejects(unlockCredentials(f.state,password),/UNSAFE_PRIVATE_FILE/);
  assert.equal(await readFile(outside,'utf8'),'not a credential');
 }finally{await clean(f);}
});
test('non-private credential file permissions and corrupted admin lock preserved',async()=>{
 const f=await fixture();try{
  await initializeCredentials(f.state,tokens,password);await chmod(join(f.state,'credentials.enc.json'),0o644);
  await assert.rejects(unlockCredentials(f.state,password),/UNSAFE_PRIVATE_FILE/);await chmod(join(f.state,'credentials.enc.json'),0o600);
  await writeFile(join(f.state,'.credentials-admin.lock'),'{}',{mode:0o600});
  await assert.rejects(unlockCredentials(f.state,password),/CREDENTIAL_ADMIN_LOCK_INVALID/);
  assert.equal(await readFile(join(f.state,'.credentials-admin.lock'),'utf8'),'{}');
  await unlink(join(f.state,'.credentials-admin.lock'));
 }finally{await clean(f);}
});
test('malformed/oversize broker messages contain only error metadata',async()=>{
 const f=await fixture();try{
  await initializeCredentials(f.state,tokens,password);await unlockCredentials(f.state,password);
  const pointer=JSON.parse(await readFile(join(f.state,'broker.json'),'utf8'));
  for(const message of [JSON.stringify({version:1,id:pointer.id,action:'get',backend:'other'})+'\n','x'.repeat(5000)+'\n']){
   const raw=await rawRequest(pointer,message);const reply=JSON.parse(raw);assert.equal(reply.ok,false);
   for(const secret of [...Object.values(tokens),password])assert.ok(!raw.includes(secret));
  }
 }finally{await clean(f);}
});
test('status CLI never outputs keys; init/unlock reject non-TTY and plaintext flags',async()=>{
 const f=await fixture();try{
  await initializeCredentials(f.state,tokens,password);await unlockCredentials(f.state,password);
  const status=await command(['status','--state',f.state]);assert.equal(status.code,0);assert.equal(JSON.parse(status.stdout).unlocked,true);
  for(const secret of [...Object.values(tokens),password])assert.ok(!(status.stdout+status.stderr).includes(secret));
  const init=await command(['init','--state',join(f.root,'other')]);assert.equal(init.code,1);assert.match(init.stderr,/INTERACTIVE_TTY_REQUIRED/);
  const unlock=await command(['unlock','--state',f.state]);assert.equal(unlock.code,1);assert.match(unlock.stderr,/INTERACTIVE_TTY_REQUIRED/);
  const bad=await command(['unlock','--state',f.state,'--password','never-supported']);assert.equal(bad.code,1);assert.ok(!bad.stderr.includes('never-supported'));
 }finally{await clean(f);}
});
