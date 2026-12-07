"""schema3：互斥的本地试点/企业权威模式；默认拒绝、无schema2隐式迁移。"""
from __future__ import annotations
import hashlib,json,os,re
from pathlib import Path
from typing import Annotated,Literal
from pydantic import BaseModel,ConfigDict,Field,StringConstraints,model_validator,field_validator
from backends import origin
VERSION='3.0.0'
ID=Annotated[str,StringConstraints(pattern=r'^[A-Za-z0-9_-]{1,128}$')]
Label=Literal['L0','L1','L2','L3']
Engine=Literal['ragflow','weknora']
class Strict(BaseModel):
    model_config=ConfigDict(extra='forbid',strict=True)
class ACL(Strict):
    principals:list[ID]=Field(max_length=1000)
    groups:list[ID]=Field(max_length=1000)
class Person(Strict):
    employee_id:ID
    company_id:ID
    active:bool
    groups:list[ID]=Field(max_length=128)
    project_ids:list[ID]=Field(max_length=128)
    denied_project_ids:list[ID]=Field(max_length=128)
    org_path:list[ID]=Field(max_length=64)
    clearance:Label
class Principal(Person):
    token_sha256:Annotated[str,StringConstraints(pattern=r'^[0-9a-f]{64}$')]
class Library(Strict):
    company_id:ID
    engine:Engine
    knowledge_base_id:ID
    enabled:bool
    project_ids:list[ID]=Field(max_length=128)
    baseline_classification:Label
    retrieve_allow:ACL
    retrieve_deny:ACL
    allowed_model_routes:list[ID]=Field(max_length=64)
    l0_approved:bool
    policy_version:ID
class Document(Strict):
    company_id:ID
    engine:Engine
    knowledge_base_id:ID
    document_id:ID
    enabled:bool
    title:Annotated[str,StringConstraints(min_length=1,max_length=256)]
    version:Annotated[str,StringConstraints(max_length=128)]|None
    source_url:Annotated[str,StringConstraints(max_length=2048)]|None
    classification:Label
    project_ids:list[ID]=Field(max_length=128)
    owner_org_id:ID
    content_digest:Annotated[str,StringConstraints(pattern=r'^[0-9a-f]{64}$')]
    approval_state:Literal['pending','approved','rejected']
    acl_mode:Literal['inherit','restricted']
    allow:ACL
    deny:ACL
    allowed_model_routes:list[ID]=Field(max_length=64)
    l0_approved:bool
    attribute_version:ID
    @field_validator('source_url')
    @classmethod
    def url(cls,value):
        if value is not None:
            import httpx
            u=httpx.URL(value)
            if u.scheme!='https' or not u.host or u.username or u.password or u.query or u.fragment or any(c.isspace() for c in value):
                raise ValueError('controlled HTTPS source link required')
        return value
class Catalog(Strict):
    libraries:dict[str,Library]=Field(max_length=10000)
    documents:dict[str,Document]=Field(max_length=10000)
    @model_validator(mode='after')
    def resources(self):
        for key,b in self.libraries.items():
            if key!=f'{b.company_id}:{b.engine}:{b.knowledge_base_id}':raise ValueError('library resource key')
        for key,d in self.documents.items():
            if key!=f'{d.company_id}:{d.engine}:{d.document_id}' or f'{d.company_id}:{d.engine}:{d.knowledge_base_id}' not in self.libraries:raise ValueError('document resource key or library')
            if d.engine=='ragflow' and any(not re.fullmatch('[0-9a-f]{32}',v) for v in [d.document_id,d.knowledge_base_id]):raise ValueError('ragflow physical IDs')
        return self
class Backend(Strict):
    enabled:bool
    base_url:str
    @field_validator('base_url')
    @classmethod
    def url(cls,v):return origin(v)
class OAuth(Strict):
    issuer:str
    introspection_url:str
    client_id:Annotated[str,StringConstraints(min_length=1,max_length=256)]
    resource:str
    scope:Literal['knowledge.retrieve']='knowledge.retrieve'
    @model_validator(mode='after')
    def urls(self):
        import httpx
        for value in [self.issuer,self.introspection_url,self.resource]:
            u=httpx.URL(value)
            if u.scheme!='https' or not u.host or u.username or u.password or u.query or u.fragment:raise ValueError('enterprise endpoints must use HTTPS')
        return self
class Settings(Strict):
    model_config=ConfigDict(extra='forbid',strict=True,serialize_by_alias=True)
    schema_version:Literal[3]=Field(alias='schema')
    mode:Literal['local','enterprise']
    model_route:ID
    backends:dict[Engine,Backend]
    principals:dict[ID,Principal]=Field(max_length=1000)
    catalog:Catalog
    oauth:OAuth|None
    authority_url:str|None
    cache_ttl_seconds:int=Field(ge=0,le=60)
    @model_validator(mode='after')
    def modes(self):
        if set(self.backends)!={'ragflow','weknora'}:raise ValueError('two configured backend endpoints required')
        if self.mode=='enterprise':
            if self.oauth is None or self.authority_url is None or self.principals or self.catalog.libraries or self.catalog.documents:raise ValueError('enterprise authority is exclusive; local grants forbidden')
            if not origin(self.authority_url).startswith('https://'):raise ValueError('HTTPS enterprise authority required')
        elif self.oauth is not None or self.authority_url is not None:raise ValueError('local mode cannot pretend OAuth')
        if len({p.token_sha256 for p in self.principals.values()})!=len(self.principals):raise ValueError('duplicate local credentials')
        if len({p.employee_id for p in self.principals.values()})!=len(self.principals):raise ValueError('one local credential per employee binding')
        return self
def no_duplicates(pairs):
    result={}
    for k,v in pairs:
        if k in result:raise ValueError('duplicate JSON key')
        result[k]=v
    return result
def json_load(raw):
    return json.loads(raw,object_pairs_hook=no_duplicates,parse_constant=lambda _:(_ for _ in ()).throw(ValueError('nonfinite JSON')))
def load_settings(path):
    path=Path(path)
    if path.is_symlink() or path.stat().st_size>8*1024*1024:raise ValueError('unsafe config')
    return Settings.model_validate(json_load(path.read_bytes()))
def fingerprint(s):return hashlib.sha256(json.dumps(s.model_dump(),sort_keys=True,separators=(',',':')).encode()).hexdigest()
def read_keys(path):
    path=Path(path)
    if path.is_symlink() or path.stat().st_size>32768:raise ValueError('unsafe keys')
    keys=json_load(path.read_bytes())
    if set(keys)!={'ragflow','weknora','cache_hmac_key','authority_token','introspection_client_secret'}:raise ValueError('secret fields')
    for key,v in keys.items():
        if not isinstance(v,str) or len(v)>4096 or not v.isascii() or any(c.isspace() for c in v):raise ValueError('secret format')
        if key in ('ragflow','weknora','cache_hmac_key') and len(v)<16:raise ValueError('secret too short')
    return keys
