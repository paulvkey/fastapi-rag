"""企业只读HTTP适配契约与有界版本缓存；不推断或改写企业数据库表。"""
from __future__ import annotations
from collections import OrderedDict
from dataclasses import dataclass
import hashlib,hmac,time
from typing import Annotated
from pydantic import Field,StringConstraints
from fastapi import HTTPException
import httpx
from settings import Strict,ID,Person,Catalog,json_load
from policy import cacheable
class Stamp(Strict):
    subject:ID
    organization:ID
    policy:ID
    catalog:ID
    expires_at:float|int
    def versions(self):return (self.subject,self.organization,self.policy,self.catalog)
    def fresh(self,now):return now<self.expires_at<=now+65
class Identity(Strict):
    employee_id:ID
    company_id:ID
    active:bool
class Context(Strict):
    identity:Identity
    stamp:Stamp
class Snapshot(Strict):
    person:Person
    catalog:Catalog
    stamp:Stamp
@dataclass(frozen=True)
class Claims:
    issuer:str
    subject:str
    token:str
async def bounded_post(client,url,*,json=None,data=None,headers=None,auth=None,max_bytes=4*1024*1024):
    try:
        async with client.stream('POST',url,json=json,data=data,headers={**(headers or {}),'Accept-Encoding':'identity'},auth=auth) as r:
            if r.status_code!=200 or r.headers.get('content-encoding','identity') not in ('identity',''):raise ValueError('authority response')
            raw=bytearray()
            async for part in r.aiter_bytes():
                raw.extend(part)
                if len(raw)>max_bytes:raise ValueError('authority response too large')
        return json_load(raw)
    except (httpx.HTTPError,ValueError,TypeError,TimeoutError):raise HTTPException(503,'authority_unavailable') from None
class HTTPAuthority:
    def __init__(self,client,base,token):
        if not token:raise HTTPException(503,'authority_unavailable')
        self.client,self.base,self.token=client,base.rstrip('/'),token
    async def post(self,path,body):
        return await bounded_post(self.client,self.base+path,json=body,headers={'Authorization':'Bearer '+self.token})
    async def context(self,claims,engine,model_route):
        raw=await self.post('/v1/context',{'issuer':claims.issuer,'subject':claims.subject,'engine':engine,'action':'retrieve','model_route':model_route})
        try:ctx=Context.model_validate(raw)
        except ValueError:raise HTTPException(503,'authority_invalid') from None
        if not ctx.identity.active:raise HTTPException(403,'access_denied')
        if not ctx.stamp.fresh(time.time()):raise HTTPException(503,'authority_invalid')
        return ctx
    def body(self,ctx,engine,model_route):
        return {'employee_id':ctx.identity.employee_id,'company_id':ctx.identity.company_id,'engine':engine,'action':'retrieve','model_route':model_route,'stamp':ctx.stamp.model_dump()}
    async def snapshot(self,ctx,engine,model_route):
        raw=await self.post('/v1/snapshot',self.body(ctx,engine,model_route))
        try:snap=Snapshot.model_validate(raw)
        except ValueError:raise HTTPException(503,'authority_invalid') from None
        if snap.stamp!=ctx.stamp or snap.person.employee_id!=ctx.identity.employee_id or snap.person.company_id!=ctx.identity.company_id or not snap.person.active:raise HTTPException(409,'authorization_changed_retry')
        if any(d.engine!=engine for d in snap.catalog.documents.values()) or any(b.engine!=engine for b in snap.catalog.libraries.values()):raise HTTPException(503,'authority_invalid')
        return snap
    async def validate(self,ctx,engine,model_route):
        if not ctx.stamp.fresh(time.time()):raise HTTPException(409,'authorization_changed_retry')
        result=await self.post('/v1/validate',self.body(ctx,engine,model_route))
        if not isinstance(result,dict) or set(result)!={'valid'} or type(result['valid']) is not bool:raise HTTPException(503,'authority_invalid')
        if not result['valid']:raise HTTPException(409,'authorization_changed_retry')
class VersionCache:
    def __init__(self,key,max_entries=256,max_bytes=32*1024*1024,clock=time.monotonic):
        self.secret=key.encode();self.entries=OrderedDict();self.max_entries=max_entries;self.max_bytes=max_bytes;self.current_bytes=0;self.clock=clock
    def key(self,ctx,engine,model_route):
        subject=hmac.new(self.secret,ctx.identity.employee_id.encode(),hashlib.sha256).hexdigest()
        return (ctx.identity.company_id,subject,engine,model_route,*ctx.stamp.versions())
    def get(self,key):
        entry=self.entries.get(key)
        if entry and self.clock()<entry[0]:
            self.entries.move_to_end(key);return entry[1].model_copy(deep=True)
        expired=self.entries.pop(key,None)
        if expired:self.current_bytes-=expired[2]
        return None
    def put(self,key,snapshot,ttl):
        if ttl<=0 or not cacheable(snapshot.catalog):return
        remaining=min(ttl,snapshot.stamp.expires_at-time.time())
        if remaining<=0:return
        size=len(snapshot.model_dump_json().encode())
        if size>self.max_bytes:return
        old=self.entries.pop(key,None)
        if old:self.current_bytes-=old[2]
        self.entries[key]=(self.clock()+remaining,snapshot.model_copy(deep=True),size);self.current_bytes+=size
        self.entries.move_to_end(key)
        while len(self.entries)>self.max_entries or self.current_bytes>self.max_bytes:
            _,removed=self.entries.popitem(last=False);self.current_bytes-=removed[2]
