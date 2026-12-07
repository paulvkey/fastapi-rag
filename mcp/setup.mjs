/** Install only this managed v3 Agent/MCP through supported OpenClaw CLI. Never edits a running service directly. */
import {spawnSync} from 'node:child_process';
import {readFileSync,writeFileSync,mkdirSync,existsSync,lstatSync,copyFileSync,renameSync,realpathSync,openSync,closeSync,fstatSync,readdirSync,constants} from 'node:fs';
import {dirname,join,resolve,isAbsolute} from 'node:path';
import {homedir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {createInterface} from 'node:readline/promises';
import {createHash} from 'node:crypto';
import {isDeepStrictEqual as equal} from 'node:util';
import {assertRuntime,gatewayEndpoint} from './gateway.mjs';
const source=dirname(fileURLToPath(import.meta.url));
const REQUIRED=["package.json", "package-lock.json", "server.mjs", "gateway.mjs", "credentials.mjs", "setup.mjs", "setup-http.py", "AGENTS.knowledge.md", "skills/ragflow-search/SKILL.md", "skills/weknora-search/SKILL.md", "http-server.mjs", "install-http.sh"];
const ACTIONS=['configure','init-credentials','unlock','lock','status','credential-status','rotate','check','disable-old'];
const hash=raw=>createHash('sha256').update(raw).digest('hex');
const fail=message=>{throw Error(message);};
function privateJSON(path){
 try{
  const stat=lstatSync(path);if(stat.isSymbolicLink()||!stat.isFile()||stat.uid!==(process.geteuid?.()??process.getuid?.())||stat.nlink!==1||(stat.mode&0o777)!==0o600||stat.size>65536||realpathSync(path)!==resolve(path))fail('管理记录不安全，保留现场');
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW);
  try{const after=fstatSync(fd);if(after.ino!==stat.ino||after.dev!==stat.dev||after.size>65536)fail('管理记录读取期间变化');return JSON.parse(readFileSync(fd,'utf8'));}finally{closeSync(fd);}
 }catch(error){if(error?.message==='管理记录不安全，保留现场'||error?.message==='管理记录读取期间变化')throw error;fail('管理记录缺失或JSON无效，保留现场');}
}
function expand(path){return path.startsWith('~/')?join(homedir(),path.slice(2)):resolve(path);}
function safeDirectory(path){
 mkdirSync(path,{recursive:true,mode:0o700});const s=lstatSync(path);
 if(s.isSymbolicLink()||!s.isDirectory()||s.uid!==(process.geteuid?.()??process.getuid?.())||(s.mode&0o777)!==0o700||realpathSync(path)!==resolve(path))fail('部署管理目录必须是当前用户所有、非符号链接的0700目录');
}
function saveJSON(path,value){if(existsSync(path))privateJSON(path);writeFileSync(path,JSON.stringify(value,null,2)+'\n',{mode:0o600});}
function readPublic(path){const stat=lstatSync(path);if(!stat.isFile()||stat.isSymbolicLink()||stat.size>1024*1024)fail('发行文件必须是普通文件');return readFileSync(path);}
function verifyManifest(){
 for(const name of ['ragflow-search','weknora-search']){const dir=join(source,'skills',name),s=lstatSync(dir);if(!s.isDirectory()||s.isSymbolicLink()||!equal(readdirSync(dir).sort(),['SKILL.md']))fail('Skill发行目录只接受清单中的SKILL.md，不安装额外未校验文件');}
 let raw;try{raw=readPublic(join(source,'SHA256SUMS')).toString('utf8');}catch{fail('缺少发行SHA256SUMS或文件不安全');}
 const names=[];
 for(const line of raw.trim().split('\n')){const match=line.match(/^([a-f0-9]{64})  ([A-Za-z0-9_./-]+)$/);if(!match||!REQUIRED.includes(match[2])||names.includes(match[2])||hash(readPublic(join(source,match[2])))!==match[1])fail('发行文件摘要不一致，拒绝部署');names.push(match[2]);}
 if(!equal(names.sort(),[...REQUIRED].sort()))fail('发行清单不完整，拒绝部署');return raw;
}
async function main(){
 assertRuntime();const args=process.argv.slice(2),action=args.shift();let prefix=[],answersPath,confirmed=false;
 while(args.length){const flag=args.shift();if(flag==='--profile'){const v=args.shift();if(!v||! /^[A-Za-z0-9_-]+$/.test(v)||prefix.length)fail('无效或重复profile');prefix=['--profile',v];}else if(flag==='--answers'){answersPath=args.shift();if(!answersPath)fail('缺少非敏感答案JSON路径');}else if(flag==='--confirmed-live-acceptance')confirmed=true;else fail('不支持的参数；凭据仅可通过隐藏TTY输入');}
 if(!ACTIONS.includes(action)||answersPath&&action!=='configure'||confirmed&&action!=='disable-old')fail('用法：node setup.mjs configure|init-credentials|unlock|lock|status|rotate|check|disable-old [--profile NAME]；configure可用--answers 非敏感JSON；disable-old须--confirmed-live-acceptance');
 function oc(argv,{capture=false,optional=false}={}){
  const r=spawnSync('openclaw',[...prefix,...argv],{encoding:'utf8',stdio:capture?'pipe':'inherit'});
  if(r.error)fail('缺少可执行openclaw，或CLI未能启动');
  if(r.status!==0){if(optional&&/Config path (?:not found|is valid but unset)|Plugin not found/i.test((r.stdout??'')+(r.stderr??'')))return undefined;fail(`openclaw ${argv.slice(0,2).join(' ')}失败，退出${r.status}；保留现场，不跳过安全策略`);}return r.stdout?.trim();
 }
 function get(path){const raw=oc(['config','get',path,'--json'],{capture:true,optional:true});if(raw===undefined)return undefined;try{return JSON.parse(raw);}catch{fail('CLI返回非JSON配置，不猜测或重写');}}
 const version=oc(['--version'],{capture:true});if(!/\b2026\.12\.3\b/.test(version))fail('本包只按OpenClaw2026.12.3核验，不自动升级宿主');
 if(get('gateway.mode')!=='local')fail('必须在Gateway实际主机、用户与同一profile执行');
 const file=expand(oc(['config','file'],{capture:true}).split('\n').at(-1));
 const state=join(dirname(file),'operator-managed','company-knowledge-v3'),workspace=join(dirname(file),'workspace-knowledge-v3'),recordPath=join(state,'deployment.json');
 function loadRecord(){const r=privateJSON(recordPath);if(r.schema!==3||r.version!=='3.0.0'||r.workspace!==workspace||!isAbsolute(r.release??'')||dirname(r.release)!==join(state,'releases'))fail('部署记录不属于本包，拒绝接管');return r;}
 function verifyCurrent(record){
  if(record.stage!=='configured'||!record.ops||typeof record.model!=='string')fail('先完成configure；当前部署尚未配置完成');
  if(expand(get('agents.entries.knowledge-v3.workspace')??'')!==workspace)fail('当前Agent工作区已变化，保留现场');
  if(!equal(privateJSON(join(state,'gateway.json')),record.config)||hash(readPublic(join(state,'gateway.json')))!==record.configHash)fail('当前FastAPI配置或摘要已变化，保留现场');
  for(const op of record.ops)if(!equal(get(op.path),op.value))fail(`当前配置已变化：${op.path}；保留人工修改，不宣称就绪`);
  if(hash(readPublic(join(workspace,'AGENTS.md')))!==record.guideHash)fail('当前AGENTS规则已变化，保留现场');
  for(const [name,digest]of Object.entries(record.skillHashes??{}))if(hash(readPublic(join(workspace,'skills',name,'SKILL.md')))!==digest)fail('当前Skill已变化，保留现场');
 }
 if(action==='configure'){
  let input;
  if(answersPath){const bytes=readPublic(answersPath);try{input=JSON.parse(bytes);}catch{fail('答案JSON无效，必须只含非敏感配置');}}
  else{if(!process.stdin.isTTY)fail('需要交互终端；非敏感参数可放--answers JSON');const rl=createInterface({input:process.stdin,output:process.stdout});try{input={gatewayUrl:(await rl.question('FastAPI网关地址 [http://127.0.0.1:18093]：')).trim()||'http://127.0.0.1:18093',model:(await rl.question('已批准并已登录的provider/model标识：')).trim()};}finally{rl.close();}}
  if(!input||typeof input!=='object'||Array.isArray(input)||Object.keys(input).sort().join(',')!=='gatewayUrl,model'||typeof input.model!=='string'||! /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.:/@-]+$/.test(input.model))fail('答案仅接受gatewayUrl/model非敏感配置，禁止token/身份/项目/库字段');
  input.gatewayUrl=gatewayEndpoint(input.gatewayUrl).origin;
  const manifest=verifyManifest(),release=join(state,'releases',`3.0.0-${hash(manifest).slice(0,12)}`),cfg={gatewayUrl:input.gatewayUrl,credentialState:state},cfgPath=join(state,'gateway.json');
  safeDirectory(state);let record=existsSync(recordPath)?loadRecord():null;const oldWorkspace=get('agents.entries.knowledge-v3.workspace');
  if(!record&&(oldWorkspace!==undefined||existsSync(workspace)))fail('已有未知knowledge Agent/工作区，拒绝接管；保留旧部署');
  if(record&&(record.model!==input.model||!equal(record.config,cfg)||record.release!==release))fail('模型/网关/发行包与既有部署不同；configure不静默更换或忽略输入，请先审阅变更');
  if(record?.stage==='configured'){verifyCurrent(record);oc(['config','validate']);console.log(`已配置并核对，重复执行未覆写。\nSTATE=${state}\nRELEASE=${release}`);return;}
  if(record&&oldWorkspace!==undefined&&expand(oldWorkspace)!==workspace)fail('Agent工作区记录不一致，保留现场');
  if(!record){record={schema:3,version:'3.0.0',workspace,release,model:input.model,config:cfg,stage:'preparing'};saveJSON(recordPath,record);}
  safeDirectory(release);
  for(const name of ['package.json','package-lock.json','server.mjs','gateway.mjs','credentials.mjs','AGENTS.knowledge.md']){const target=join(release,name),raw=readPublic(join(source,name));if(existsSync(target)){if(!readPublic(target).equals(raw))fail('发布目录已有人工修改，拒绝覆盖');}else copyFileSync(join(source,name),target);}
  const dependencyRecord=join(release,'dependencies.json'),dependencyState={lockHash:hash(readPublic(join(release,'package-lock.json'))),sdkVersion:'1.32.2'};
  if(existsSync(dependencyRecord)){if(!equal(privateJSON(dependencyRecord),dependencyState))fail('依赖安装记录与锁定版本不同，保留现场');}else{const p=spawnSync('npm',['ci','--ignore-scripts','--omit=dev','--cache',join(state,'npm-cache')],{cwd:release,stdio:'inherit'});if(p.status!==0)fail('锁定SDK依赖安装失败；旧Plugin和业务数据未改动');saveJSON(dependencyRecord,dependencyState);}
  let sdk;try{sdk=JSON.parse(readPublic(join(release,'node_modules','@modelcontextprotocol','sdk','package.json')));}catch{fail('SDK依赖缺失或损坏，保留现场');}if(sdk.version!=='1.32.2')fail('SDK版本不是锁定1.32.2，拒绝继续');
  if(existsSync(cfgPath)){if(!equal(privateJSON(cfgPath),cfg))fail('已有网关配置不同，拒绝覆盖');}else saveJSON(cfgPath,cfg);
  if(oldWorkspace===undefined)oc(['agents','add','knowledge-v3','--workspace',workspace,'--model',input.model,'--non-interactive']);
  const agentFile=join(workspace,'AGENTS.md'),guide=readPublic(join(source,'AGENTS.knowledge.md'));
  if(record.guideHash&&hash(readPublic(agentFile))!==record.guideHash)fail('AGENTS被修改，拒绝覆盖');
  if(!record.guideHash){if(existsSync(agentFile))copyFileSync(agentFile,join(state,`AGENTS.before-${Date.now()}.md`));writeFileSync(agentFile,guide,{mode:0o600});if(existsSync(join(workspace,'BOOTSTRAP.md')))renameSync(join(workspace,'BOOTSTRAP.md'),join(state,`BOOTSTRAP.before-${Date.now()}.md`));record.guideHash=hash(guide);saveJSON(recordPath,record);}
  const skillHashes={};
  for(const name of ['ragflow-search','weknora-search']){const origin=join(source,'skills',name),target=join(workspace,'skills',name),raw=readPublic(join(origin,'SKILL.md'));if(existsSync(target)){if(!readPublic(join(target,'SKILL.md')).equals(raw))fail('已有技能不同，拒绝覆盖');}else oc(['skills','install',origin,'--agent','knowledge-v3']);skillHashes[name]=hash(raw);}
  const spec={enabled:true,command:process.execPath,args:[join(release,'server.mjs'),cfgPath,hash(readPublic(cfgPath))],cwd:release,connectionTimeoutMs:15000,requestTimeoutMs:70000,toolFilter:{include:['search_ragflow','search_weknora']},codex:{agents:['knowledge-v3']}};
  const allow=['read','session_status','company_knowledge_v3__search_ragflow','company_knowledge_v3__search_weknora'];
  const ops=[{path:'mcp.servers.company_knowledge_v3',value:spec},{path:'agents.entries.knowledge-v3.model',value:input.model},{path:'agents.entries.knowledge-v3.utilityModel',value:input.model},{path:'agents.entries.knowledge-v3.tools',value:{profile:'full',allow,fs:{workspaceOnly:true}}},{path:'agents.entries.knowledge-v3.skills',value:['ragflow-search','weknora-search']}];
  for(const op of ops){const current=get(op.path);if(current!==undefined&&!equal(current,op.value))fail(`已有配置不同：${op.path}；拒绝覆盖`);}
  const batch=join(state,'mcp-config.batch.json');saveJSON(batch,ops);oc(['config','set','--batch-file',batch,'--dry-run']);oc(['config','set','--batch-file',batch]);oc(['config','validate']);
  record={...record,stage:'configured',ops,skillHashes,configHash:hash(readPublic(cfgPath))};saveJSON(recordPath,record);verifyCurrent(record);
  console.log(`配置已保存；尚未输入凭据或启动broker。\nSTATE=${state}\nRELEASE=${release}\n随后运行init-credentials、unlock、check、真实tools.invoke与knowledge新会话验收。`);return;
 }
 const record=loadRecord();
 if(['init-credentials','unlock','lock','status','credential-status','rotate'].includes(action)){
  if(record.stage!=='configured')fail('先完成configure');
  // Lock/status remain available even if unrelated Agent policy drifts; never strand an unlocked broker.
  if(!['lock','status','credential-status'].includes(action))verifyCurrent(record);
  const command={'init-credentials':'init','credential-status':'status'}[action]??action;
  const run=spawnSync(process.execPath,[join(record.release,'credentials.mjs'),command,'--state',state],{stdio:'inherit'});
  if(run.status!==0)fail('凭据操作未完成；未自动重试或输出密钥');return;
 }
 if(action==='check'){verifyCurrent(record);oc(['config','validate']);oc(['mcp','doctor','company_knowledge_v3','--probe','--json']);oc(['skills','list','--agent','knowledge-v3','--json']);console.log('配置/工具枚举检查完成；尚不能代替两侧真实tools.invoke与新会话自动路由验收。');return;}
 if(action==='disable-old'){
  if(!confirmed)fail('必须先完成两侧真实tools.invoke及knowledge新会话验收，再以--confirmed-live-acceptance明确确认；check/probe不是业务验收');
  verifyCurrent(record);const found=oc(['plugins','inspect','company-rag','--json'],{capture:true,optional:true});if(found===undefined)console.log('没有旧company-rag Plugin，无需停用');else oc(['plugins','disable','company-rag']);return;
 }
}
main().catch(error=>{process.stderr.write(`部署未完成：${error instanceof Error?error.message:'操作失败'}\n`);process.exitCode=1;});
