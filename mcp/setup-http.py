"""在实际Gateway用户/profile配置个人OAuth HTTP MCP；不配置公司登录，不收集员工ID。"""
from __future__ import annotations
import argparse,hashlib,json,os,re,shutil,subprocess,sys,time
from pathlib import Path
from urllib.parse import urlsplit

SOURCE=Path(__file__).resolve().parent
AGENT='knowledge-v3'
SERVER='company_knowledge_v3'
REQUIRED={'package.json','package-lock.json','server.mjs','gateway.mjs','credentials.mjs','setup.mjs','setup-http.py','AGENTS.knowledge.md','skills/ragflow-search/SKILL.md','skills/weknora-search/SKILL.md','http-server.mjs','install-http.sh'}
def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest()
class SetupError(Exception):pass
def fail(message):raise SetupError(message)
def https(value,resource=False):
    u=urlsplit(value)
    if u.scheme!='https' or not u.hostname or u.username or u.password or u.query or u.fragment or u.path not in (('/mcp',) if resource else ('','/')):fail('需要已部署的HTTPS入口，禁止凭据/参数')
    return value.rstrip('/') if not resource else value
def safe_dir(path):
    path.mkdir(parents=True,mode=0o700,exist_ok=True);s=path.lstat()
    if path.is_symlink() or path.resolve()!=path.absolute() or s.st_uid!=os.getuid() or s.st_mode&0o777!=0o700:fail('管理目录须为本人所有0700普通目录')
def save(path,value):
    if path.is_symlink():fail('拒绝符号链接')
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
    with os.fdopen(fd,'w') as f:os.fchmod(f.fileno(),0o600);json.dump(value,f,ensure_ascii=False,indent=2);f.write('\n')
def manifest():
    names=set()
    for line in (SOURCE/'SHA256SUMS').read_text().splitlines():
        h,name=line.split('  ',1);p=SOURCE/name
        if name not in REQUIRED or name in names or p.is_symlink() or p.resolve()!=p.absolute() or not p.is_file() or digest(p)!=h:fail('MCP发行清单/摘要不匹配')
        names.add(name)
    if names!=REQUIRED:fail('MCP发行清单不完整')
    for name in ['ragflow-search','weknora-search']:
        p=SOURCE/'skills'/name
        if p.is_symlink() or sorted(x.name for x in p.iterdir())!=['SKILL.md']:fail('技能目录含未审定内容')
def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('action',choices=['plan','configure','check']);parser.add_argument('--url');parser.add_argument('--public-origin');parser.add_argument('--model');parser.add_argument('--profile');a=parser.parse_args()
    if os.geteuid()==0:fail('在Gateway服务用户执行，不使用sudo')
    if a.profile and not re.fullmatch('[A-Za-z0-9_-]+',a.profile):fail('profile无效')
    prefix=['--profile',a.profile] if a.profile else []
    def oc(args,missing=False):
        r=subprocess.run(['openclaw',*prefix,*args],capture_output=True,text=True)
        if r.returncode:
            if missing and re.search(r'Config path (?:not found|is valid but unset)',r.stdout+r.stderr,re.I):return None
            fail('OpenClaw命令未完成：'+' '.join(args[:2])+'；保留现场，不输出配置/凭据')
        return r.stdout.strip()
    def get(path):
        raw=oc(['config','get',path,'--json'],True)
        return None if raw is None else json.loads(raw)
    manifest()
    if not re.search(r'\b2026\.12\.3\b',oc(['--version'])):fail('仅按OpenClaw2026.12.3核验，不自动升级宿主')
    if get('gateway.mode')!='local':fail('须在实际Gateway主机/用户/profile执行')
    config=Path(oc(['config','file']).splitlines()[-1]).expanduser().resolve();state=config.parent/'operator-managed/company-knowledge-http-v3';workspace=config.parent/'workspace-knowledge-v3';record_path=state/'deployment.json'
    record=None
    if record_path.exists():
        st=record_path.lstat()
        if record_path.is_symlink() or record_path.resolve()!=record_path.absolute() or st.st_size>65536 or st.st_uid!=os.getuid() or st.st_mode&0o777!=0o600:fail('部署记录不安全')
        record=json.loads(record_path.read_text())
    def verify(r):
        if r.get('schema')!=3 or r.get('stage')!='configured' or r.get('workspace')!=str(workspace):fail('部署记录不属于本脚本或未完成')
        for op in r['ops']:
            if get(op['path'])!=op['value']:fail('现行配置已漂移：'+op['path'])
        if digest(workspace/'AGENTS.md')!=r['guide_hash']:fail('Agent规则已改变')
        for name,h in r['skill_hashes'].items():
            if digest(workspace/'skills'/name/'SKILL.md')!=h:fail('Skill已改变，不自动覆盖')
        oc(['config','validate'])
    if a.action=='check':
        if not record:fail('还没有本脚本的部署记录')
        verify(record);print('配置/Skill一致；仍须本人私聊OAuth登录和真实资料人工验收');return
    if not all([a.url,a.public_origin,a.model]) or not re.fullmatch('[A-Za-z0-9_.-]+/[A-Za-z0-9_.:/@-]+',a.model):fail('需要--url、--public-origin、--model的实际非敏感值')
    url=https(a.url,True);public=https(a.public_origin)
    spec={'enabled':True,'url':url,'transport':'streamable-http','auth':'oauth','oauth':{'identity':'per-requester','scope':'knowledge.retrieve'},'connectionTimeoutMs':15000,'requestTimeoutMs':100000,'toolFilter':{'include':['search_ragflow','search_weknora']},'codex':{'agents':[AGENT]}}
    ops=[{'path':'gateway.publicOrigin','value':public},{'path':'mcp.servers.'+SERVER,'value':spec},{'path':f'agents.entries.{AGENT}.model','value':a.model},{'path':f'agents.entries.{AGENT}.utilityModel','value':a.model},{'path':f'agents.entries.{AGENT}.tools','value':{'profile':'full','allow':['read','session_status',SERVER+'__search_ragflow',SERVER+'__search_weknora'],'fs':{'workspaceOnly':True}}},{'path':f'agents.entries.{AGENT}.skills','value':['ragflow-search','weknora-search']}]
    for op in ops:
        current=get(op['path'])
        if current is not None and current!=op['value']:fail('已有不同配置，不覆盖：'+op['path'])
    if record and (record.get('ops')!=ops or record.get('workspace')!=str(workspace)):fail('部署记录与新输入不同，不静默更换地址或模型')
    if record and record.get('stage')=='configured':verify(record);print('重复执行核对通过，未重新安装/更改凭据');return
    existing=get(f'agents.entries.{AGENT}.workspace')
    if not record and (existing is not None or workspace.exists()):fail('未知同名Agent/工作区，拒绝接管')
    if a.action=='plan':print(json.dumps({'agent':AGENT,'workspace':str(workspace),'ops':ops},ensure_ascii=False,indent=2));return
    safe_dir(state)
    if record is None:record={'schema':3,'stage':'preparing','workspace':str(workspace),'ops':ops};save(record_path,record)
    if existing is None:oc(['agents','add',AGENT,'--workspace',str(workspace),'--model',a.model,'--non-interactive'])
    elif Path(existing).expanduser().resolve()!=workspace:fail('已有Agent工作区不一致')
    guide=workspace/'AGENTS.md';sourceguide=SOURCE/'AGENTS.knowledge.md'
    if workspace.resolve()!=workspace.absolute() or guide.is_symlink():fail('Agent目录或规则不能是符号链接')
    if record.get('guide_hash') and digest(guide)!=record['guide_hash']:fail('Agent规则发生并发修改')
    if not record.get('guide_hash'):
        if guide.is_file():shutil.copy2(guide,state/'AGENTS.before.md')
        guide.write_bytes(sourceguide.read_bytes());guide.chmod(0o600)
        bootstrap=workspace/'BOOTSTRAP.md'
        if bootstrap.is_file():bootstrap.rename(state/'BOOTSTRAP.before.md')
        record['guide_hash']=digest(guide);save(record_path,record)
    hashes={}
    for name in ['ragflow-search','weknora-search']:
        skill=workspace/'skills'/name/'SKILL.md';source=SOURCE/'skills'/name
        if skill.exists():
            if skill.resolve()!=skill.absolute() or skill.is_symlink() or digest(skill)!=digest(source/'SKILL.md'):fail('已有不同Skill或符号链接，拒绝覆盖')
        else:oc(['skills','install',str(source),'--agent',AGENT])
        hashes[name]=digest(source/'SKILL.md')
    batch=state/'config.batch.json';save(batch,ops);oc(['config','set','--batch-file',str(batch),'--dry-run']);oc(['config','set','--batch-file',str(batch)]);oc(['config','validate'])
    record.update(stage='configured',skill_hashes=hashes);save(record_path,record);verify(record)
    print('knowledge-v3 / company_knowledge_v3已配置；没有保存任何员工令牌。下一步在本人认证私聊请求连接MCP，不使用共享mcp login')
if __name__=='__main__':
    try:main()
    except SetupError as exc:print('配置未完成：'+str(exc),file=sys.stderr);raise SystemExit(1)
    except (ValueError,OSError,KeyError,TypeError,json.JSONDecodeError):print('配置未完成：检查输入、版本、归属及是否有人工变更；不输出身份/凭据',file=sys.stderr);raise SystemExit(1)
