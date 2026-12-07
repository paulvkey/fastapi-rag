> 创建日期：2026-12-07  
> 更新日期：2026-12-07  
> 关联文档：[配置模板](../config/README.md) · [网关实现](../gateway/README.md)

# 企业身份与权限接口契约（v3）

适用公司登录、人员/组织和权限库接口团队。网关客户端已实现；**本仓库没有假设/创建公司员工表、部署授权服务器或提供生产数据库同步器**。已有HTTP接口不同，修改 `gateway/authority.py` 三个方法作映射；若公司只提供数据库，先由接口团队提供受限视图/只读适配服务，不给模型数据库工具

## 1. OAuth与受保护资源

- 公司AS支持MCP OAuth发现、PKCE、授权码及刷新、OpenClaw可用的自动客户端注册流程；回调为实际OpenClaw `gateway.publicOrigin` 加 `/oauth/mcp/callback`，严格白名单，不接受任意重定向
- MCP资源固定为公开HTTPS `/mcp`；OAuth `resource` 与 `aud` 必须对应该完整URL；scope为 `knowledge.retrieve`
- FastAPI通过HTTPS POST `oauth.introspection_url`，Basic认证使用配置client_id与加密凭据中的introspection_client_secret；表单为token/token_type_hint
- 有效响应必须有 `active:true, iss, sub, aud, exp, scope`；iss严格匹配，aud可为字符串或字符串列表、必须含本资源，exp未到期，nbf如存在不得在未来，scope须含knowledge.retrieve。其他字段不投影给模型
- 过期/失效/错误audience/issuer返回401；scope不足返回403/insufficient_scope；AS不可用返回503，不离线信任旧结果
- 本交付按OpenClaw自动客户端注册流程设计。若公司AS只允许静态预注册，须先完成并核实官方支持的注册适配，再继续；本脚本不提供浏览器OAuth client_id/secret注入入口，不手写OpenClaw SQLite。配置中的oauth.client_id只供后端introspection认证，不是浏览器客户端ID
- 个人标识使用按应用生成的不透明pairwise subject；员工ID仅由下面的公司接口在服务端映射。真实工号/邮箱不能当作OpenClaw profile ID、显示名或会话名

## 2. 权威接口通用约束

`authority_url` 是HTTPS origin（不含路径/查询），公司可通过反向代理映射到已有API。网关始终发送 `Authorization: Bearer <服务凭据>`，不发送员工OAuth令牌、问题正文或文档内容。限制服务账号仅能读取本RAG应用所需事实，不能写权限库或获得全表查询能力

请求和响应严格按schema校验；JSON不允许重复键/NaN，响应最多4MiB，拒绝重定向及压缩响应。认证、组织、授权和文档属性必须来自一致版本，不允许从模型请求覆盖字段

### POST /v1/context

输入字段：`issuer, subject, engine, action, model_route`，其中action固定 `retrieve`，engine固定为某一检索工具选择，model_route来自服务器配置

响应字段：

```text
identity: { employee_id, company_id, active }
stamp: { subject, organization, policy, catalog, expires_at }
```

stamp.subject是人员/映射版本，不是OAuth sub或员工ID；前四项是非空版本ID，expires_at是Unix秒，必须为未来不超过65秒（建议30～60秒）。每次查询必须重新读取权威映射/在职状态及当前版本，不以TTL缓存该步骤。无有效映射/离职人员返回active=false；不要返回默认管理员或借用其他员工映射

### POST /v1/snapshot

输入字段：`employee_id, company_id, engine, action, model_route, stamp`，仅由网关从上一步上下文构造

响应字段：`person, catalog, stamp`。stamp须与请求完全一致，person的员工/公司与context一致且active=true。只返回本engine的快照

**person必需字段：** employee_id、company_id、active、groups、project_ids、denied_project_ids、org_path、clearance

**catalog：** libraries/documents两个字典，资源键分别为 `company_id:engine:knowledge_base_id` 与 `company_id:engine:document_id`。字段以 `gateway/settings.py` 的Library/Document为权威；可用Pydantic的model_json_schema导出机器校验约束

- Library：company_id、engine、knowledge_base_id、enabled、project_ids、baseline_classification、retrieve_allow、retrieve_deny、allowed_model_routes、l0_approved、policy_version
- Document：company_id、engine、knowledge_base_id、document_id、enabled、title、version（可null）、source_url（可null）、classification、project_ids、owner_org_id、content_digest（SHA256）、approval_state、acl_mode、allow、deny、allowed_model_routes、l0_approved、attribute_version
- ACL对象固定为 `{principals: [...员工内部ID], groups: [...授权组ID]}`，不接受通配符。组织路径本身不授予项目或库权限
- 分级仅L0/L1/L2/L3；审批状态pending/approved/rejected；ACL模式inherit/restricted。缺必需字段整次拒绝，不在网关补宽默认值
- 公司/项目ID、组、库、文档/版本资源键限1～128位ASCII字母/数字/下划线/短横线。现有公司主键不符合时，在**服务端映射为稳定不透明键**，不能删除校验或将原始值交给模型
- RAGFlow物理库/文档ID另要求32位小写十六进制。不同公司的同名库不是同一资源；公司/引擎/物理ID映射必须核对真实后端租户归属

在同一只读一致性事务中读取人员/组织、项目授权、库/文档属性和版本；任何授权相关变更必须在同一事务推进相关stamp版本；只改文档attribute_version却不推进catalog等版本不满足契约。版本已经变化就拒绝该stamp，不能用新版本号包装旧内容。若公司当前系统不能提供该保证，不能按本设计上线高密级资料

### POST /v1/validate

输入同snapshot；响应**只允许** `{"valid": true}` 或 `{"valid": false}`。应在一致性读取下核对员工仍在职、映射仍有效、公司/组织/项目授权和所有四个版本未变化，stamp未过期

检索前和返回前各调用一次。false时丢弃整次证据返回409，接口异常503；不返回已取到的旧证据，不跨源重试。版本检查通过后仍存在不可消除的传输时间窗口，撤权不能收回已经发出或展示的内容

## 3. 缓存和分层规则

- 每次先context，再以公司/HMAC化员工键/engine/model_route/四版本/本机配置指纹取缓存；最多256条且序列化体积估算不超过32MiB（不是整个Python堆占用），TTL不超过60秒和原stamp有效期
- 快照含任何L0/L1资源时不缓存人员/组织及属性（保守处理，即使当前员工不匹配这些资源）
- 缓存命中也不省略前后validate与OAuth校验；不缓存查询结果，不以过期allow兜底；进程重启自然清空
- 每实例只运行一个Uvicorn worker，限4并发、每主体60次/分钟；多副本限流不全局共享，需在企业入口统一限流，不擅自加workers
- 项目要求是库与文档project_ids的并集，人员必须全部满足且不在denied_project_ids中；公司相等、库retrieve allow匹配、任意deny优先
- 有效密级为文档/库基线rank的min（L0=0最高）；人员rank≤有效rank。L0还必须库/文档两个l0_approved及两层模型链路允许
- restricted文档另匹配文档allow；inherit也不能绕过库权限。disabled/未审批/缺属性拒绝；没有管理员、高职级、父组织通行证

## 4. 对接前由公司确认

登录issuer/发现/注册/回调、introspection客户端及audience、人员主键映射、组织/组/项目和密级资格来源、库/文档归属与审批、四版本原子变更规则、模型链路批准、CA与最小网络访问、离职/撤权时限、历史会话与导出治理

不提供真实数据库/连接串到聊天。只交换脱敏schema和接口说明；现场由公司人员使用实际账号/资料人工验收，不额外导入虚构芯片业务案例
