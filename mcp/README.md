> 创建日期：2026-12-07  
> 更新日期：2026-12-07  
> 关联文档：[项目入口](../README.md) · [企业接口契约](../docs/identity-contract.md)

# MCP 两种接入

工具固定为 `search_ragflow(query,limit)`、`search_weknora(query,limit)`；OpenClaw注册名 `company_knowledge_v3`，两份Skill随独立 `knowledge-v3` Agent安装。两种接入选一条，不同时往同一Agent配置两套身份

| 路径 | 入口 | 身份 |
| --- | --- | --- |
| 本地/小规模隔离试点 | Gateway主机 `node setup.mjs configure` → `init-credentials` → `unlock` → `check` | 一个隔离权限主体，需加密broker和重启后解锁 |
| 企业个人OAuth | Linux `sudo bash mcp/install-http.sh /实际路径/http-mcp.json`；Gateway `python3 setup-http.py plan/configure/check` | 公司AS管理每人OAuth，MCP每个请求独立认证，没有磁盘员工令牌或共享broker |

正式HTTP入口只是**OAuth受保护资源服务器**，不包含公司登录/授权服务器。需要真实企业HTTPS反向代理、AS发现/PKCE及客户端注册/合法回调、token introspection和权威权限接口。HTTP MCP不会接受local模式的固定令牌来冒充个人OAuth

`setup-http.py configure`需传 `--url HTTPS/mcp --public-origin Gateway的实际HTTPS --model 已批准provider/model`；先plan，不覆盖不同的既有服务器/Agent/模型/规则，不更改Gateway认证方式。公司门户须使用不含工号/邮箱的opaque profile，管理员须控制当前用户会话和其他工具隔离

OpenClaw2026.12.3的个人登录由**当前已认证请求者在本人私聊发起连接**；`openclaw mcp login`及设置界面管理的是共享凭据，不代替个人登录。配置脚本不执行登录、不重启Gateway、不发送私有登录链接；更不需要业务Plugin

运行测试：在仓库根先安装Python隔离依赖，再执行 `npm ci --ignore-scripts --prefix mcp`、`npm test --prefix mcp`；HTTP测试启动本机临时Uvicorn服务，AS/公司权限/后端均为合成fixture，不使用真实员工或业务案例
