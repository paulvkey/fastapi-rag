"""公司/项目 ∩ 库 ∩ 有效密级 ∩ 文档例外 ∩ 固定模型链路；deny优先。"""
from __future__ import annotations
from fastapi import HTTPException
from settings import ACL,Catalog,Document,Library,Person
RANK={'L0':0,'L1':1,'L2':2,'L3':3}
MAX_SCOPE=200
def matches(acl:ACL,p:Person):
    return p.employee_id in acl.principals or bool(set(p.groups)&set(acl.groups))
def effective_rank(d:Document,b:Library):return min(RANK[d.classification],RANK[b.baseline_classification])
def allowed(person:Person,b:Library,d:Document,model_route:str)->bool:
    if not person.active or not b.enabled or not d.enabled or d.approval_state!='approved':return False
    if person.company_id!=b.company_id or person.company_id!=d.company_id:return False
    if b.engine!=d.engine or b.knowledge_base_id!=d.knowledge_base_id:return False
    projects=set(b.project_ids)|set(d.project_ids)
    if not projects<=set(person.project_ids) or projects&set(person.denied_project_ids):return False
    if model_route not in b.allowed_model_routes or model_route not in d.allowed_model_routes:return False
    rank=effective_rank(d,b)
    if RANK[person.clearance]>rank:return False
    if rank==0 and not (b.l0_approved and d.l0_approved):return False
    if matches(b.retrieve_deny,person) or matches(d.deny,person):return False
    if not matches(b.retrieve_allow,person):return False
    if d.acl_mode=='restricted' and not matches(d.allow,person):return False
    return True
def scope_for(person:Person,catalog:Catalog,engine:str,model_route:str):
    docs={}
    for d in catalog.documents.values():
        if d.engine!=engine:continue
        b=catalog.libraries[f'{d.company_id}:{d.engine}:{d.knowledge_base_id}']
        if allowed(person,b,d,model_route):docs[d.document_id]=d.model_dump()
    if not docs:raise HTTPException(403,'access_denied')
    if len(docs)>MAX_SCOPE or (engine=='ragflow' and len({d['knowledge_base_id'] for d in docs.values()})>16):raise HTTPException(409,'scope_too_large')
    return docs
def cacheable(catalog:Catalog):
    # 保守处理：快照内有任何高密级资源就不缓存组织/属性，哪怕该资源当前被拒绝
    return all(RANK[b.baseline_classification]>=2 for b in catalog.libraries.values()) and all(RANK[d.classification]>=2 for d in catalog.documents.values())
