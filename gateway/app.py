"""企业分层权限双RAG只读网关。权限事实留服务端，响应不含认证主体。"""
from __future__ import annotations
import asyncio,hashlib,hmac,json,logging,os,ssl,time
from collections import OrderedDict,deque
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI,HTTPException,Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
import httpx
from auth import authenticate
from authority import HTTPAuthority,VersionCache
from backends import SearchRequest,BoundaryMiddleware,retrieve,InvalidUpstream,LOG
from policy import scope_for
from settings import load_settings,read_keys,fingerprint,VERSION
CONFIG=Path(os.environ.get('GATEWAY_CONFIG','/etc/fastapi-rag/settings.json'))
KEY_FILE=Path(os.environ.get('UPSTREAM_KEYS_FILE','/run/fastapi-rag-secrets/upstream_keys'))
def create_app(config_path=CONFIG,key_path=KEY_FILE,transport=None):
    @asynccontextmanager
    async def lifespan(api):
        
        try:load_settings(config_path);api.state.keys=read_keys(key_path)
        except Exception:raise RuntimeError('configuration_or_credentials_invalid') from None
        api.state.slots=asyncio.Semaphore(4);api.state.requests=OrderedDict();api.state.cache=VersionCache(api.state.keys['cache_hmac_key'])
        verify=ssl.create_default_context(cafile=os.environ.get('GATEWAY_CA_FILE'))
        async with httpx.AsyncClient(transport=transport,verify=verify,trust_env=False,follow_redirects=False,timeout=httpx.Timeout(20,connect=5),limits=httpx.Limits(max_connections=12)) as c:
            api.state.client=c;yield
    api=FastAPI(title='FastAPI Enterprise RAG',version=VERSION,lifespan=lifespan,docs_url=None,redoc_url=None,openapi_url=None)
    api.add_middleware(BoundaryMiddleware)
    @api.exception_handler(RequestValidationError)
    async def invalid(request,exc):return JSONResponse({'error':'invalid_request','request_id':request.state.request_id},status_code=422)
    @api.exception_handler(HTTPException)
    async def known(request,exc):
        headers={'WWW-Authenticate':'Bearer'} if exc.status_code==401 else {'Retry-After':'60'} if exc.status_code==429 else {'WWW-Authenticate':'Bearer error="insufficient_scope", scope="knowledge.retrieve"'} if exc.status_code==403 and exc.detail=='insufficient_scope' else {}
        return JSONResponse({'error':exc.detail,'request_id':request.state.request_id},status_code=exc.status_code,headers=headers)
    def settings():
        try:return load_settings(config_path)
        except (ValueError,TypeError,KeyError,OSError):raise HTTPException(503,'policy_unavailable') from None
    def unchanged(s):
        if fingerprint(s)!=fingerprint(settings()):raise HTTPException(409,'policy_changed_retry')
    async def auth(s,request):return await authenticate(s,request.headers,api.state.client,api.state.keys)
    def limit(subject):
        key=hmac.new(api.state.keys['cache_hmac_key'].encode(),subject.encode(),hashlib.sha256).hexdigest()
        now=time.monotonic()
        for k,q in list(api.state.requests.items()):
            while q and q[0]<=now-60:q.popleft()
            if not q:api.state.requests.pop(k,None)
        queue=api.state.requests.setdefault(key,deque())
        if len(api.state.requests)>1024 or len(queue)>=60:raise HTTPException(429,'rate_limited')
        queue.append(now)
    @api.get('/healthz')
    async def health():return {'status':'alive','version':VERSION}
    @api.post('/v1/auth/check')
    async def check(request:Request):
        s=settings()
        if request.headers.get('x-knowledge-transport')=='http' and s.mode!='enterprise':raise HTTPException(403,'enterprise_required')
        if request.headers.get('x-knowledge-transport')=='http' and request.headers.get('x-knowledge-resource')!=s.oauth.resource:raise HTTPException(403,'resource_mismatch')
        if api.state.slots.locked():raise HTTPException(429,'concurrency_limited')
        async with api.state.slots:await auth(s,request)
        unchanged(s)
        return {'status':'authenticated','request_id':request.state.request_id}
    @api.post('/v1/search')
    async def search(body:SearchRequest,request:Request):
        s=settings()
        if api.state.slots.locked():raise HTTPException(429,'concurrency_limited')
        async with api.state.slots:
            try:
                async with asyncio.timeout(55):
                    claims,local=await auth(s,request);limit(claims.issuer+'|'+claims.subject)
                    kind=request.headers.get('x-knowledge-transport')
                    if (kind=='stdio' and s.mode!='local') or (kind=='http' and s.mode!='enterprise'):raise HTTPException(403,'transport_mode_mismatch')
                    if kind=='http' and request.headers.get('x-knowledge-resource')!=s.oauth.resource:raise HTTPException(403,'resource_mismatch')
                    if not s.backends[body.engine].enabled:raise HTTPException(403,'access_denied')
                    authority=None;ctx=None
                    if s.mode=='local':person,catalog=local,s.catalog
                    else:
                        authority=HTTPAuthority(api.state.client,s.authority_url,api.state.keys['authority_token'])
                        ctx=await authority.context(claims,body.engine,s.model_route)
                        key=(fingerprint(s),*api.state.cache.key(ctx,body.engine,s.model_route))
                        snap=api.state.cache.get(key)
                        if snap is None:
                            snap=await authority.snapshot(ctx,body.engine,s.model_route)
                            api.state.cache.put(key,snap,s.cache_ttl_seconds)
                        # 缓存的身份必须与本次权威映射完全一致；快照版本只用于复用，不代替每次复核
                        if snap.person.employee_id!=ctx.identity.employee_id or snap.person.company_id!=ctx.identity.company_id:raise HTTPException(503,'authority_invalid')
                        person,catalog=snap.person,snap.catalog
                        await authority.validate(ctx,body.engine,s.model_route)
                    docs=scope_for(person,catalog,body.engine,s.model_route)
                    unchanged(s)
                    evidence=await retrieve(api.state.client,s.model_dump(),api.state.keys,docs,body.engine,body.query,body.limit)
                    if authority:
                        await authority.validate(ctx,body.engine,s.model_route)
                        current,_=await auth(s,request)
                        if (current.issuer,current.subject)!=(claims.issuer,claims.subject):raise HTTPException(409,'authorization_changed_retry')
                    unchanged(s)
            except (httpx.HTTPError,TimeoutError):raise HTTPException(503,'upstream_unavailable') from None
            except InvalidUpstream:raise HTTPException(502,'upstream_invalid_or_scope_mismatch') from None
        result={'request_id':request.state.request_id,'engine':body.engine,'status':'ok' if evidence else 'no_evidence','evidence':evidence}
        serialized=json.dumps(result)
        if any(secret and secret in serialized for secret in [claims.token,*api.state.keys.values()]):raise HTTPException(502,'credential_reflection_refused')
        LOG.info('request_id=%s engine=%s evidence=%s',request.state.request_id,body.engine,len(evidence))
        return result
    return api
app=create_app()
