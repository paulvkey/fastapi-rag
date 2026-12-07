"""Node完整HTTP MCP测试使用的真实Uvicorn夹具；只有AS/权限/检索上游是合成。"""
import json,socket,tempfile,time,sys
from pathlib import Path
from urllib.parse import parse_qs
import httpx
from app import create_app
from test_support import *
def fixture_app(path):
    cfg=enterprise_settings();save(path/'settings.json',cfg);(path/'keys.json').write_text(json.dumps(KEYS))
    catalog=local_settings()['catalog']
    for engine,kb,first,second in [('ragflow',RK,RD,'e'*32),('weknora',WK,WD,'wk-other')]:
        b=catalog['libraries'][f'company:{engine}:{kb}'];b['retrieve_allow']=acl(['team-a','team-b'])
        for doc,group in [(first,'team-a'),(second,'team-b')]:
            d=document(engine,kb,doc);d.update(acl_mode='restricted',allow=acl([group]));catalog['documents'][f'company:{engine}:{doc}']=d
    def fake(request):
        body=json.loads(request.content) if request.headers.get('content-type','').startswith('application/json') and request.content else {}
        if request.url.host=='login.fixture':
            token=parse_qs(request.content.decode()).get('token',[''])[0];valid=token in (TOKEN,OTHER_TOKEN,'C'*48)
            return httpx.Response(200,json={'active':valid,'iss':'https://login.fixture','sub':'pairwise-a' if token==TOKEN else 'pairwise-b','aud':'https://mcp.fixture/mcp','scope':'profile' if token=='C'*48 else 'knowledge.retrieve','exp':time.time()+300})
        if request.url.host=='authority.fixture':
            if request.headers.get('authorization')!='Bearer '+KEYS['authority_token']:return httpx.Response(401,json={})
            if request.url.path=='/v1/validate':return httpx.Response(200,json={'valid':True})
            who=body.get('subject') or body.get('employee_id');which='a' if who in ('pairwise-a','private-employee-a') else 'b'
            p={**person(),'employee_id':'private-employee-'+which,'groups':['team-'+which]}
            if request.url.path=='/v1/context':return httpx.Response(200,json={'identity':{k:p[k] for k in ['employee_id','company_id','active']},'stamp':{'subject':'v1','organization':'v1','policy':'v1','catalog':'v1','expires_at':time.time()+30}})
            cat={k:{name:r for name,r in rows.items() if r['engine']==body['engine']} for k,rows in catalog.items()}
            return httpx.Response(200,json={'person':p,'catalog':cat,'stamp':body['stamp']})
        engine='ragflow' if request.url.path=='/api/v1/retrieval' else 'weknora';ids=body['document_ids' if engine=='ragflow' else 'knowledge_ids']
        if len(ids)!=1:return httpx.Response(500,json={})
        c=chunk(engine);c['document_id' if engine=='ragflow' else 'knowledge_id']=ids[0]
        return httpx.Response(200,json={'code':0,'data':{'chunks':[c]}} if engine=='ragflow' else {'success':True,'data':[c]})
    return create_app(path/'settings.json',path/'keys.json',transport=httpx.MockTransport(fake))
def main():
    import uvicorn
    with tempfile.TemporaryDirectory(prefix='rag-v3-fixture-') as temp:
        sock=socket.socket();sock.bind(('127.0.0.1',0));sock.listen(128)
        print(json.dumps({'port':sock.getsockname()[1]}),flush=True)
        config=uvicorn.Config(fixture_app(Path(temp)),log_level='critical',access_log=False)
        uvicorn.Server(config).run(sockets=[sock]);sock.close()
if __name__=='__main__':main()
