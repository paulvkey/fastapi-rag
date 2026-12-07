"""固定后端、精确文档范围、片段归属复核；不调用后端回答/管理API。"""
from __future__ import annotations
import asyncio,json,logging,time,uuid,re
from typing import Annotated,Literal
import httpx
from fastapi.responses import JSONResponse
from pydantic import BaseModel,ConfigDict,Field,StringConstraints
MAX_BODY=16384; MAX_UPSTREAM=2*1024*1024
ID=re.compile(r'^[A-Za-z0-9_-]{1,128}$')
LOG=logging.getLogger('gateway.audit')
LOG.setLevel(logging.INFO)
if not LOG.handlers:
    handler=logging.StreamHandler();handler.setFormatter(logging.Formatter('%(levelname)s %(message)s'));LOG.addHandler(handler)
LOG.propagate=False
class InvalidUpstream(Exception):pass

def exact(value,fields):
    if not isinstance(value,dict) or set(value)!=set(fields):raise ValueError('invalid fields')

def origin(value):
    if not isinstance(value,str):raise ValueError('invalid URL')
    url=httpx.URL(value)
    if url.username or url.password or url.query or url.fragment or url.path not in ('','/') or not url.host:raise ValueError('invalid origin')
    if url.scheme!='https' and not (url.scheme=='http' and url.host in ('127.0.0.1','::1')):raise ValueError('HTTPS or literal loopback only')
    return str(url).rstrip('/')

async def post_json(client,url,payload,headers):
    async with client.stream('POST',url,json=payload,headers={**headers,'Accept-Encoding':'identity'}) as r:
        if r.status_code!=200 or r.headers.get('content-encoding','identity').lower() not in ('identity',''):raise InvalidUpstream()
        raw=bytearray()
        async for part in r.aiter_bytes():
            raw.extend(part)
            if len(raw)>MAX_UPSTREAM:raise InvalidUpstream()
    try:return json.loads(raw,parse_constant=lambda _:(_ for _ in ()).throw(ValueError('NaN')))
    except (ValueError,TypeError):raise InvalidUpstream()

async def retrieve(client,settings,keys,docs,engine,query,limit):
    base=origin(settings['backends'][engine]['base_url'])
    if engine=='ragflow':
        payload={'question':query,'dataset_ids':sorted({d['knowledge_base_id'] for d in docs.values()}),'document_ids':sorted(docs),'page':1,'page_size':limit,'knn_top_k':256,'rerank_candidates_count':32,'similarity_threshold':0.2,'include_knowledge_compilation':False,'use_kg':False,'highlight':False}
        body=await post_json(client,base+'/api/v1/retrieval',payload,{'Authorization':'Bearer '+keys[engine]})
        try:
            if type(body.get('code')) is not int or body['code']!=0:raise InvalidUpstream()
            chunks=body['data']['chunks']
        except (TypeError,KeyError,AttributeError):raise InvalidUpstream()
    else:
        # WeKnora KB IDs与knowledge_ids取并集；这里严禁发送KB IDs、tags或mentioned_items。
        payload={'query':query,'knowledge_ids':sorted(docs),'match_count':limit,'rerank':{'enabled':False},'parent_slot_aggregation':False}
        body=await post_json(client,base+'/api/v1/knowledge-search',payload,{'X-API-Key':keys[engine]})
        if not isinstance(body,dict) or body.get('success') is not True:raise InvalidUpstream()
        chunks=body.get('data')
    if not isinstance(chunks,list) or len(chunks)>200:raise InvalidUpstream()
    evidence=[]
    for chunk in chunks:
        if not isinstance(chunk,dict):raise InvalidUpstream()
        doc_id=chunk.get('document_id' if engine=='ragflow' else 'knowledge_id');kb=chunk.get('dataset_id' if engine=='ragflow' else 'knowledge_base_id')
        if not isinstance(doc_id,str) or not isinstance(kb,str) or doc_id not in docs or docs[doc_id]['knowledge_base_id']!=kb:raise InvalidUpstream()
        if engine=='weknora' and chunk.get('chunk_type') not in ('text','faq','image_ocr'):raise InvalidUpstream()
        content=chunk.get('content');cid=chunk.get('id')
        if not isinstance(content,str) or not content.strip() or not isinstance(cid,str) or not ID.fullmatch(cid):raise InvalidUpstream()
        positions=chunk.get('positions',[]) if engine=='ragflow' else []
        if not isinstance(positions,list) or len(json.dumps(positions))>4096 or not all(isinstance(row,list) and len(row)<=16 and all(type(n) in (int,float) and abs(n)<=1e12 for n in row) for row in positions):positions=[]
        doc=docs[doc_id]
        evidence.append({'engine':engine,'kind':'source_chunk' if engine=='ragflow' else chunk['chunk_type'],'knowledge_base_id':kb,'document_id':doc_id,'chunk_id':cid,'title':doc['title'],'content':content[:3000],'positions':positions[:20],'version':doc['version'],'source_url':doc['source_url'],'truncated':len(content)>3000})
    result=[];remaining=18000
    for item in evidence[:limit]:
        if not remaining:break
        if len(item['content'])>remaining:item['content']=item['content'][:remaining];item['truncated']=True
        remaining-=len(item['content']);result.append(item)
    return result

class SearchRequest(BaseModel):
    model_config=ConfigDict(extra='forbid')
    engine:Literal['ragflow','weknora']
    query:Annotated[str,StringConstraints(strip_whitespace=True,min_length=1,max_length=2000)]
    limit:Annotated[int,Field(strict=True,ge=1,le=10)]=6

class BoundaryMiddleware:
    """读取有界请求体、统一请求 ID、最小审计；不记录正文、令牌或上游错误。"""
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        rid, started = uuid.uuid4().hex, time.monotonic()
        scope.setdefault("state", {})["request_id"] = rid
        messages, size = [], 0
        try:
            async with asyncio.timeout(10):
                while True:
                    message = await receive()
                    if message["type"] == "http.disconnect":
                        return
                    size += len(message.get("body", b""))
                    if size > MAX_BODY:
                        response = JSONResponse({"error": "request_too_large", "request_id": rid}, status_code=413, headers={"X-Request-ID": rid})
                        return await response(scope, receive, send)
                    messages.append(message)
                    if not message.get("more_body", False):
                        break
        except TimeoutError:
            return await JSONResponse({"error": "request_timeout", "request_id": rid}, status_code=408, headers={"X-Request-ID": rid})(scope, receive, send)
        status = 500
        sent_start = False
        async def bounded_receive():
            if messages:
                return messages.pop(0)
            return await receive()
        async def tracked_send(message):
            nonlocal status, sent_start
            if message["type"] == "http.response.start":
                status, sent_start = message["status"], True
                message["headers"] = list(message.get("headers", [])) + [(b"x-request-id", rid.encode()), (b"cache-control", b"no-store")]
            await send(message)
        try:
            await self.app(scope, bounded_receive, tracked_send)
        except Exception:
            if not sent_start:
                await JSONResponse({"error": "internal_error", "request_id": rid}, status_code=500)(scope, receive, tracked_send)
            # 不将含请求或鉴权信息的异常字符串写日志。
        finally:
            LOG.info("request_id=%s route=%s status=%s duration_ms=%s", rid, "search" if scope["path"] == "/v1/search" else "other", status, round(1000 * (time.monotonic() - started)))
