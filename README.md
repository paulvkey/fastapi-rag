> 创建日期：2026-12-07  
> 更新日期：2026-12-07  
> 关联文档：[企业接口契约](docs/identity-contract.md) · [开发与发行](docs/development.md)

# FastAPI RAG 企业检索网关

**3.0.0 / schema3**：OpenClaw → MCP → FastAPI → RAGFlow / WeKnora，不使用业务 Plugin

FastAPI 是 Web 框架；本仓库才是需要部署的企业业务程序，不修改 FastAPI 第三方包

![系统架构](docs/assets/architecture.svg)

## 当前交付

- 公司/项目、知识库、L0～L3、文档例外、批准模型链路取交集；deny 优先，缺属性/未审批默认拒绝
- RAGFlow 精确 Dataset/document IDs；WeKnora 仅 knowledge_ids；逐片复核，Wiki/派生总结默认拒绝
- 企业 OAuth token introspection、人员映射/组织/权限 HTTP 适配器、版本缓存与返回前复核
- 响应仅 request_id/engine/status/evidence，不返回员工 ID、组、密级资格；无 `/v1/me`
- 固定主体 stdio MCP 与个人 OAuth HTTP MCP 两条互斥使用路径，两份来源路由 Skill
- 独立 Linux 实例：`127.0.0.1:8093`、`/opt/fastapi-rag`、`fastapi-rag.service`；企业 HTTP MCP 使用本机8094

## 两种模式

| 模式 | 现在能做什么 | 不能误认为 |
| --- | --- | --- |
| local | 独立权限域试点；管理员维护分层策略、加密调用令牌 | 员工SSO、共享Gateway的员工身份识别 |
| enterprise | 按已认证OAuth主体向公司权威接口取快照/版本，分层授权与缓存 | 自动发现公司数据库表、自动创建登录系统 |

**企业模式还需公司提供：** OAuth/OIDC授权服务（含PKCE/合法回调、发现与受支持的自动客户端注册）、introspection、3个权威接口、一致版本及获批模型链路。地址和真实字段未提供，因此未连接任何企业数据库。既有接口不同，只在 `gateway/authority.py` 适配，不让模型提供员工ID，不回退到本地JSON放行

## 使用入口

完整系统操作文档位于公司知识库：`公司/技术相关/知识数据库/README` → `统一接入/FastAPI部署` → `权限管理与验收` → `OpenClaw接入`

- [gateway](gateway/README.md)：网关模块、受控配置/凭据与Linux脚本
- [mcp](mcp/README.md)：stdio试点、个人OAuth HTTP资源服务和OpenClaw配置入口
- [config](config/README.md)：无授权模板与配置字段；真实人员/权限/凭据不得提交Git
- [企业接口契约](docs/identity-contract.md)：公司接口团队的实施依据
- [开发与发行](docs/development.md)：回归、清单及发布包
- [验证范围](docs/validation.md)：已验证与尚未验证的边界

不覆盖v2/8091，不自动导入schema2宽授权，不停用旧服务。只在目标Linux由运维安装；本仓库没有被本任务部署到业务服务器，也尚未推送远端

## 安全边界

内网/IP/聊天中的用户名都不构成身份认证。OpenClaw个人OAuth解决工具凭据归属，不解决互不信任员工的历史/文件/其他工具隔离；按公司信任域隔离Gateway/OS用户/会话。模型链路标签不是远程证明，部署、网络出口与后端模型配置仍须受控

内容摘要用于登记版本，不校验后端当前每个片段确实来自该字节版本；应按新ID重新入库、先撤旧授权再切换，不能在同一ID下悄悄升密。网关去除身份字段不等于对文档全文做人员信息DLP
