"""真实身份只取自验证过的Bearer；忽略所有客户端员工/组织身份头。"""
from __future__ import annotations
import hashlib,hmac,re,time
from fastapi import HTTPException
import httpx
from authority import Claims,bounded_post
BEARER=re.compile(r'Bearer ([A-Za-z0-9._~+/=-]{32,4096})\Z')
def token_from(headers):
    values=headers.getlist('authorization')
    match=BEARER.fullmatch(values[0]) if len(values)==1 else None
    if not match:raise HTTPException(401,'invalid_credential')
    return match[1]
async def authenticate(settings,headers,client,keys):
    token=token_from(headers)
    if settings.mode=='local':
        digest=hashlib.sha256(token.encode()).hexdigest();matches=[p for p in settings.principals.values() if hmac.compare_digest(p.token_sha256,digest) and p.active]
        if len(matches)!=1:raise HTTPException(401,'invalid_credential')
        return Claims('local',matches[0].employee_id,token),matches[0]
    cfg=settings.oauth
    if not keys['introspection_client_secret']:raise HTTPException(503,'authority_unavailable')
    result=await bounded_post(client,cfg.introspection_url,data={'token':token,'token_type_hint':'access_token'},auth=httpx.BasicAuth(cfg.client_id,keys['introspection_client_secret']),max_bytes=32768)
    if not isinstance(result,dict) or result.get('active') is not True:raise HTTPException(401,'invalid_credential')
    audience=result.get('aud');audience=[audience] if isinstance(audience,str) else audience
    exp=result.get('exp');sub=result.get('sub');issuer=result.get('iss');scope=result.get('scope');nbf=result.get('nbf',0)
    if (issuer!=cfg.issuer or not isinstance(sub,str) or not 1<=len(sub)<=512 or any(ord(c)<32 for c in sub)
        or not isinstance(exp,(int,float)) or isinstance(exp,bool) or exp<=time.time()
        or not isinstance(audience,list) or any(not isinstance(x,str) for x in audience) or cfg.resource not in audience
        or type(nbf) not in (int,float) or nbf>time.time()):raise HTTPException(401,'invalid_credential')
    if not isinstance(scope,str) or cfg.scope not in scope.split():raise HTTPException(403,'insufficient_scope')
    return Claims(issuer,sub,token),None
