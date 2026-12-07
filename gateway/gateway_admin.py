"""v3受控配置与加密凭据管理；员工登录仍由公司系统负责，不读取模型身份参数。"""
from __future__ import annotations
import argparse,base64,getpass,grp,hashlib,json,os,re,secrets,shutil,subprocess,sys,tempfile,time
from pathlib import Path
from cryptography.fernet import Fernet,InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
import httpx
from pydantic import ValidationError
from settings import Settings,load_settings,read_keys,fingerprint,json_load,VERSION
ETC=Path('/etc/fastapi-rag');RUNTIME=Path('/run/fastapi-rag-secrets');SETTINGS=ETC/'settings.json';ACCOUNT='fastapi-rag'
def private_write(path: Path, raw: bytes, mode: int = 0o600, gid: int = -1):
    if path.is_symlink():
        raise ValueError("refuse symlink")
    fd, tmp = tempfile.mkstemp(prefix=".gateway-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            os.fchmod(out.fileno(), mode)
            if gid != -1:
                os.fchown(out.fileno(), 0, gid)
            out.write(raw)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

def require_tty():
    if not sys.stdin.isatty():
        raise ValueError("凭据输入必须使用交互终端；SSH使用-t")

def password_twice(prompt: str, minimum: int, token: bool = False) -> str:
    require_tty()
    first = getpass.getpass(prompt)
    second = getpass.getpass("再次输入：")
    if first != second or len(first) < minimum or len(first) > 256:
        raise ValueError(f"两次输入须一致，长度 {minimum}～256")
    if token and not re.fullmatch(r"[A-Za-z0-9_-]+", first):
        raise ValueError("调用令牌仅支持字母、数字、下划线、短横线")
    return first

def encrypt_key(key: str, password: str) -> bytes:
    salt = secrets.token_bytes(16)
    derived = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode())
    ciphertext = Fernet(base64.urlsafe_b64encode(derived)).encrypt(key.encode())
    return json.dumps({"format": "scrypt-fernet-v1", "salt": base64.b64encode(salt).decode(), "ciphertext": ciphertext.decode()}).encode()

def decrypt_key(raw: bytes, password: str) -> str:
    data = json.loads(raw)
    if data.get("format") != "scrypt-fernet-v1":
        raise ValueError("unsupported encrypted format")
    salt = base64.b64decode(data["salt"], validate=True)
    if len(salt) != 16:
        raise ValueError("invalid salt")
    derived = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode())
    return Fernet(base64.urlsafe_b64encode(derived)).decrypt(data["ciphertext"].encode()).decode()

def backend():
    value=(ETC/'backend').read_text().strip()
    if value not in ('systemd','fernet'):raise ValueError('backend')
    return value

def runtime_key(raw):
    RUNTIME.mkdir(mode=0o750,exist_ok=True);gid=grp.getgrnam(ACCOUNT).gr_gid;os.chmod(RUNTIME,0o750);os.chown(RUNTIME,0,gid);private_write(RUNTIME/'upstream_keys',raw.encode(),0o640,gid)

def admin_key(unlock=False):
    if backend()=='systemd':
        result=subprocess.run(['systemd-creds','decrypt','--name=upstream_keys',str(ETC/'upstream-keys.cred'),'-'],capture_output=True,check=True);raw=result.stdout.decode().strip()
    elif (RUNTIME/'upstream_keys').is_file():raw=json.dumps(read_keys(RUNTIME/'upstream_keys'))
    else:
        require_tty();raw=decrypt_key((ETC/'upstream-keys.enc').read_bytes(),getpass.getpass('RHEL上游凭据解密口令：'))
    keys=validate_key_text(raw)
    if unlock and backend()=='fernet':runtime_key(raw)
    return keys

def validate_key_text(raw):
    values=json_load(raw)
    if set(values)!={'ragflow','weknora','cache_hmac_key','authority_token','introspection_client_secret'}:raise ValueError('secret fields')
    for name,v in values.items():
        if not isinstance(v,str) or not v.isascii() or any(c.isspace() for c in v) or len(v)>4096 or (name in ('ragflow','weknora','cache_hmac_key') and len(v)<16):raise ValueError('secret format')
    return values
def publish_policy(settings):
    settings=Settings.model_validate(settings) if isinstance(settings,dict) else settings
    if SETTINGS.exists():
        recovery=ETC/f'before-policy-{time.time_ns()}';recovery.mkdir(mode=0o700);shutil.copy2(SETTINGS,recovery/'settings.json')
    private_write(SETTINGS,(json.dumps(settings.model_dump(),ensure_ascii=False,indent=2)+'\n').encode(),0o640,grp.getgrnam(ACCOUNT).gr_gid)
    print('schema3配置已保存；默认拒绝/deny优先。仅表示配置有效，须按实际资料人工验收。')
def save_upstream_keys(settings):
    require_tty();values={}
    for engine in ('ragflow','weknora'):values[engine]=getpass.getpass(f'{engine} REST检索API Key（不回显）：').strip()
    values['cache_hmac_key']=secrets.token_hex(32)
    values['authority_token']=getpass.getpass('企业权限接口服务凭据（本地模式直接回车）：').strip() if settings.mode=='enterprise' else ''
    values['introspection_client_secret']=getpass.getpass('OAuth introspection客户端secret（不回显）：').strip() if settings.mode=='enterprise' else ''
    if settings.mode=='enterprise' and (not values['authority_token'] or not values['introspection_client_secret']):raise ValueError('enterprise secrets required')
    if values['weknora'].startswith('mcp_'):raise ValueError('WeKnora REST key required')
    raw=json.dumps(values);validate_key_text(raw)
    if backend()=='systemd':
        encrypted=subprocess.run(['systemd-creds','encrypt','--name=upstream_keys','--with-key=host','-','-'],input=raw.encode(),capture_output=True,check=True).stdout;target=ETC/'upstream-keys.cred'
    else:
        encrypted=encrypt_key(raw,password_twice('RHEL加密口令（至少16位，按公司恢复流程另存）：',16));target=ETC/'upstream-keys.enc'
    if target.exists():
        recovery=ETC/f'before-keys-{time.time_ns()}';recovery.mkdir(mode=0o700);shutil.copy2(target,recovery/target.name)
    private_write(target,encrypted)
    if backend()=='fernet':runtime_key(raw)
    print('服务凭据已加密保存。密钥轮换后须重启服务；没有输出凭据。')
def init():
    secret=ETC/('upstream-keys.cred' if backend()=='systemd' else 'upstream-keys.enc')
    if SETTINGS.exists() and secret.exists():load_settings(SETTINGS);print('已有schema3配置/凭据保留。');return
    if SETTINGS.exists():s=load_settings(SETTINGS)
    else:
        if secret.exists():raise ValueError('unknown partial state')
        template=Path(os.environ.get('GATEWAY_INIT_CONFIG',str(Path(__file__).with_name('settings-template.json'))))
        s=load_settings(template)
        if 'GATEWAY_INIT_CONFIG' not in os.environ:
            from backends import origin
            require_tty();raw=s.model_dump()
            for engine,default in [('ragflow','http://127.0.0.1:8080'),('weknora','http://127.0.0.1:8180')]:raw['backends'][engine]['base_url']=origin(input(f'{engine}地址 [{default}]：').strip() or default)
            raw['model_route']=input('公司批准的模型处理链ID（ASCII字母/数字/下划线/短横线，不是provider/model）：').strip();s=Settings.model_validate(raw)
        publish_policy(s)
    if not secret.exists():save_upstream_keys(s)
def csv(prompt):
    raw=input(prompt).strip();values=[x.strip() for x in raw.split(',') if x.strip()]
    if len(set(values))!=len(values) or any(not re.fullmatch('[A-Za-z0-9_-]{1,128}',x) for x in values):raise ValueError('IDs')
    return values
def mutate(args):
    import fcntl
    with (ETC/'.policy.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX);current=load_settings(SETTINGS)
        if current.mode!='local':raise ValueError('enterprise policy must be changed in company authority, not local JSON')
        require_tty();s=current.model_dump()
        if args.action in ['local-token','local-disable-principal','local-enable-principal']:
            p=s['principals'][args.principal]
            if args.action=='local-token':p['token_sha256']=hashlib.sha256(password_twice('新独立调用令牌（不回显）：',32,True).encode()).hexdigest()
            else:p['active']=args.action=='local-enable-principal'
            publish_policy(s);return
        company=input('公司ID（须与主体/库归属一致）：').strip()
        if args.action=='local-principal':
            name=input('试点权限代号（不要使用真实工号/邮箱）：').strip()
            if name in s['principals']:raise ValueError('principal exists; use reviewed policy apply for rotation')
            token=password_twice('独立随机调用令牌（32~256位base64url，受控生成，不回显）：',32,True)
            s['principals'][name]={'employee_id':name,'company_id':company,'active':True,'groups':csv('授权组ID，逗号分隔：'),'project_ids':csv('获准项目ID，逗号分隔：'),'denied_project_ids':[],'org_path':csv('组织路径ID，逗号分隔（组织不直接授予项目）：'),'clearance':input('人员可读密级L0/L1/L2/L3：').strip(),'token_sha256':hashlib.sha256(token.encode()).hexdigest()}
        elif args.action=='local-library':
            key=f'{company}:{args.engine}:{args.knowledge_base}'
            if key in s['catalog']['libraries']:raise ValueError('library exists')
            s['catalog']['libraries'][key]={'company_id':company,'engine':args.engine,'knowledge_base_id':args.knowledge_base,'enabled':True,'project_ids':csv('此库要求的全部项目ID，逗号分隔：'),'baseline_classification':input('库最低保密基线L0/L1/L2/L3：').strip(),'retrieve_allow':{'principals':[],'groups':csv('允许检索的组ID（须来自人员授权）：')},'retrieve_deny':{'principals':[],'groups':[]},'allowed_model_routes':[s['model_route']],'l0_approved':False,'policy_version':str(time.time_ns())}
        elif args.action=='local-document':
            key=f'{company}:{args.engine}:{args.document}'
            if key in s['catalog']['documents']:raise ValueError('document exists')
            if f'{company}:{args.engine}:{args.knowledge_base}' not in s['catalog']['libraries']:raise ValueError('register library first')
            source=Path(input('已上传原文的本机完整路径（只读计算摘要，不上传）：').strip()).expanduser()
            if source.is_symlink() or not source.is_file():raise ValueError('original regular file required')
            with source.open('rb') as stream:digest=hashlib.file_digest(stream,'sha256').hexdigest()
            mode=input('文档ACL模式inherit/restricted（新文档建议restricted）：').strip()
            s['catalog']['documents'][key]={'company_id':company,'engine':args.engine,'knowledge_base_id':args.knowledge_base,'document_id':args.document,'enabled':True,'title':input('标题：').strip(),'version':input('原文版本（未知回车）：').strip() or None,'source_url':input('重新鉴权的HTTPS原文链接（无则回车，不含签名/工号）：').strip() or None,'classification':input('文档密级L0/L1/L2/L3：').strip(),'project_ids':csv('文档额外要求的全部项目ID：'),'owner_org_id':input('资料归属组织ID：').strip(),'content_digest':digest,'approval_state':'pending','acl_mode':mode,'allow':{'principals':[],'groups':csv('文档额外允许组（restricted必须匹配）：')},'deny':{'principals':[],'groups':[]},'allowed_model_routes':[s['model_route']],'l0_approved':False,'attribute_version':str(time.time_ns())}
        else:
            d=s['catalog']['documents'][f'{company}:{args.engine}:{args.document}']
            if args.action=='local-approve':
                if input('确认已取得资料/模型链路审批，输入APPROVED：')!='APPROVED':raise ValueError('not approved')
                d['approval_state']='approved'
            else:d['enabled']=False
            d['attribute_version']=str(time.time_ns())
        publish_policy(s)
def query(engine,url):
    from backends import origin
    require_tty();token=getpass.getpass('当前固定主体/个人OAuth令牌（不回显，不使用上游Key）：')
    with httpx.Client(trust_env=False,follow_redirects=False,timeout=65) as c:
        r=c.post(origin(url)+'/v1/search',headers={'Authorization':'Bearer '+token},json={'engine':engine,'query':input('检索问题：'),'limit':6})
    if r.status_code!=200:print('检索拒绝/未完成，HTTP='+str(r.status_code));return 1
    print(json.dumps(r.json(),ensure_ascii=False,indent=2));return 0
def main():
    parser=argparse.ArgumentParser(description=__doc__);sub=parser.add_subparsers(dest='action',required=True)
    for action in ['init','keys','unlock','validate','local-principal']:sub.add_parser(action)
    for action in ['local-token','local-disable-principal','local-enable-principal']:
        a=sub.add_parser(action);a.add_argument('principal')
    a=sub.add_parser('apply');a.add_argument('file',type=Path);a.add_argument('--allow-mode-change',action='store_true')
    a=sub.add_parser('export');a.add_argument('file',type=Path)
    a=sub.add_parser('local-library');a.add_argument('engine',choices=['ragflow','weknora']);a.add_argument('knowledge_base')
    a=sub.add_parser('local-document');a.add_argument('engine',choices=['ragflow','weknora']);a.add_argument('knowledge_base');a.add_argument('document')
    for action in ['local-approve','local-disable']:
        a=sub.add_parser(action);a.add_argument('engine',choices=['ragflow','weknora']);a.add_argument('document')
    a=sub.add_parser('query');a.add_argument('engine',choices=['ragflow','weknora']);a.add_argument('--url',default='http://127.0.0.1:8093')
    args=parser.parse_args()
    if args.action!='query' and os.geteuid()!=0:parser.error('配置管理须在服务器上使用sudo')
    try:
        if args.action=='init':init()
        elif args.action=='validate':load_settings(SETTINGS);print('schema3有效，配置校验不代表企业/后端已连通。')
        elif args.action=='keys':save_upstream_keys(load_settings(SETTINGS))
        elif args.action=='unlock':admin_key(unlock=True)
        elif args.action=='query':return query(args.engine,args.url)
        elif args.action=='export':
            if args.file.exists() or args.file.is_symlink():raise ValueError('output exists')
            fd=os.open(args.file,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'w') as f:f.write(json.dumps(load_settings(SETTINGS).model_dump(),ensure_ascii=False,indent=2)+'\n')
            print('权限事实仅导出到root可读文件，不包含服务密钥；不要提交员工资料到Git或交给模型。')
        elif args.action=='apply':
            new=load_settings(args.file);old=load_settings(SETTINGS)
            if new.mode!=old.mode and not args.allow_mode_change:raise ValueError('explicit stopped-service mode migration required')
            import fcntl
            with (ETC/'.policy.lock').open('a') as lock:fcntl.flock(lock,fcntl.LOCK_EX);publish_policy(new)
        else:mutate(args)
    except ValidationError as exc:
        fields={'schema','mode','model_route','backends','principals','catalog','oauth','authority_url','cache_ttl_seconds','employee_id','company_id','active','groups','project_ids','denied_project_ids','org_path','clearance','token_sha256','libraries','documents','knowledge_base_id','document_id','classification','baseline_classification','approval_state','acl_mode','content_digest','owner_org_id','allowed_model_routes','l0_approved','attribute_version','retrieve_allow','retrieve_deny','allow','deny','source_url','issuer','resource','introspection_url','client_id'}
        labels=sorted({str(e['loc'][-1]) if e['loc'] and e['loc'][-1] in fields else '对象约束' for e in exc.errors(include_input=False,include_context=False)})
        print('配置校验未通过，检查字段：'+', '.join(labels)+'；未输出人员ID或原始值。',file=sys.stderr);return 1
    except (ValueError,OSError,InvalidToken,httpx.HTTPError,KeyError,TypeError,subprocess.CalledProcessError):
        print('操作未完成；核对参数、受控配置、口令和接口，详情不输出身份或凭据。',file=sys.stderr);return 1
    return 0
if __name__=='__main__':raise SystemExit(main())
