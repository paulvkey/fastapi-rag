"""完全合成的协议fixture，不是公司人员、资料或人工验收案例。"""
from pathlib import Path
import copy,hashlib,json,time
from settings import Settings
TOKEN='A'*48;OTHER_TOKEN='B'*48
RD='a'*32;RK='b'*32;WD='wk-document';WK='wk-library'
KEYS={'ragflow':'rag-key-synthetic-0123456789','weknora':'wk-key-synthetic-0123456789','cache_hmac_key':'c'*64,'authority_token':'authority-service-synthetic','introspection_client_secret':'oauth-service-synthetic'}
def acl(groups=None,principals=None):return {'principals':principals or [],'groups':groups or []}
def person():return {'employee_id':'employee-hidden-fixture','company_id':'company','active':True,'groups':['team'],'project_ids':['project'],'denied_project_ids':[],'org_path':['root','org'],'clearance':'L2'}
def library(engine,kb):return {'company_id':'company','engine':engine,'knowledge_base_id':kb,'enabled':True,'project_ids':['project'],'baseline_classification':'L2','retrieve_allow':acl(['team']),'retrieve_deny':acl(),'allowed_model_routes':['internal-approved'],'l0_approved':False,'policy_version':'p1'}
def document(engine,kb,doc):return {'company_id':'company','engine':engine,'knowledge_base_id':kb,'document_id':doc,'enabled':True,'title':'合成fixture','version':'rev1','source_url':None,'classification':'L3','project_ids':[],'owner_org_id':'org','content_digest':'d'*64,'approval_state':'approved','acl_mode':'inherit','allow':acl(),'deny':acl(),'allowed_model_routes':['internal-approved'],'l0_approved':False,'attribute_version':'a1'}
def local_settings():
    catalog={'libraries':{},'documents':{}}
    for e,k,d in [('ragflow',RK,RD),('weknora',WK,WD)]:
        catalog['libraries'][f'company:{e}:{k}']=library(e,k);catalog['documents'][f'company:{e}:{d}']=document(e,k,d)
    return {'schema':3,'mode':'local','model_route':'internal-approved','backends':{'ragflow':{'enabled':True,'base_url':'http://127.0.0.1:8080'},'weknora':{'enabled':True,'base_url':'http://127.0.0.1:8180'}},'principals':{'fixed-alias':{**person(),'token_sha256':hashlib.sha256(TOKEN.encode()).hexdigest()}},'catalog':catalog,'oauth':None,'authority_url':None,'cache_ttl_seconds':60}
def enterprise_settings():
    cfg=local_settings();cfg.update(mode='enterprise',principals={},catalog={'libraries':{},'documents':{}},oauth={'issuer':'https://login.fixture','introspection_url':'https://login.fixture/introspect','client_id':'gateway','resource':'https://mcp.fixture/mcp','scope':'knowledge.retrieve'},authority_url='https://authority.fixture')
    return cfg
def save(path,cfg):path.write_text(json.dumps(cfg))
def chunk(engine):
    if engine=='ragflow':return {'id':'chunk','document_id':RD,'dataset_id':RK,'content':'fixture evidence','positions':[[1,0,10,0,10]]}
    return {'id':'chunk','knowledge_id':WD,'knowledge_base_id':WK,'chunk_type':'text','content':'fixture evidence'}
class FakeEnterprise:
    def __init__(self):
        self.person=person();self.catalog=local_settings()['catalog'];self.version='v1';self.active=True;self.fail=False;self.invalidate=False;self.changed_token=False;self.calls=[];self.introspection_calls=0;self.validations=0;self.snapshot_calls=0;self.backend_calls=0;self.backend_override=None;self.on_backend=None;self.claim_overrides={}
    def stamp(self):return {'subject':self.version,'organization':self.version,'policy':self.version,'catalog':self.version,'expires_at':time.time()+30}
    def __call__(self,request):
        import httpx
        body=json.loads(request.content) if request.headers.get('content-type','').startswith('application/json') and request.content else {}
        path=request.url.path;self.calls.append((path,body))
        if request.url.host=='login.fixture':
            self.introspection_calls+=1
            active=self.active and not (self.changed_token and self.introspection_calls%2==0)
            return httpx.Response(200,json={'active':active,'iss':'https://login.fixture','sub':'opaque-pairwise-subject','aud':'https://mcp.fixture/mcp','scope':'knowledge.retrieve','exp':time.time()+300,**self.claim_overrides})
        if request.url.host=='authority.fixture':
            assert request.headers['authorization']=='Bearer '+KEYS['authority_token']
            if self.fail:return httpx.Response(503,json={'private':'employee-hidden-fixture'})
            if path=='/v1/context':return httpx.Response(200,json={'identity':{k:self.person[k] for k in ['employee_id','company_id','active']},'stamp':self.stamp()})
            if path=='/v1/validate':
                self.validations+=1
                valid=body['stamp']['subject']==self.version and not (self.invalidate and self.validations%2==0)
                return httpx.Response(200,json={'valid':valid})
            if path=='/v1/snapshot':
                self.snapshot_calls+=1;engine=body['engine']
                cat={k:{name:row for name,row in rows.items() if row['engine']==engine} for k,rows in self.catalog.items()}
                return httpx.Response(200,json={'person':self.person,'catalog':cat,'stamp':body['stamp']})
        engine='ragflow' if path=='/api/v1/retrieval' else 'weknora'
        self.backend_calls+=1
        if self.on_backend:self.on_backend()
        c=self.backend_override or chunk(engine)
        if engine=='ragflow':
            assert body['document_ids']==[RD] and body['dataset_ids']==[RK]
            assert body['include_knowledge_compilation'] is False and body['use_kg'] is False
            return httpx.Response(200,json={'code':0,'data':{'chunks':[c]}})
        assert body['knowledge_ids']==[WD] and 'knowledge_base_ids' not in body and 'mentioned_items' not in body
        return httpx.Response(200,json={'success':True,'data':[c]})
