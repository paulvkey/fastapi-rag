> 创建日期：2026-12-07  
> 更新日期：2026-12-07  
> 关联文档：[项目入口](../README.md) · [企业接口契约](../docs/identity-contract.md)

# 配置模板

| 文件 | 用途 |
| --- | --- |
| local.empty.json | 首次本地试点，零主体/库/文档授权 |
| enterprise.example.json | 企业模式模板，必须替换OAuth及权威接口地址、资源URL和批准模型链路 |
| http-mcp.example.json | Linux HTTP MCP资源服务，固定8093网关/8094入口；公开地址须是真实企业HTTPS/mcp |

`model_route` 是管理员批准的处理链标识，应与公司接口、解析/Embedding/精排/回答模型的受控部署一致，不是让模型自报的字段。企业模式的本地 `principals/catalog` 必须为空；模板域名不是可运行的企业服务

主配置安装在 `/etc/fastapi-rag/settings.json`，root所有、服务组只读。可由 `gatewayctl.sh admin export/apply` 受控修改；先保存审批依据和备份。企业权限事实在权威服务维护，本机不保存人员/组织/授权快照文件，内存缓存最多60秒

服务秘密由隐藏TTY输入并加密保存：两侧API Key、authority_token、introspection_client_secret、随机cache_hmac_key。它们不属于上述JSON模板，不写到Git、Skill、URL、命令参数或模型参数。默认不关闭TLS校验，内网CA按公司流程安装或通过服务drop-in指定CA文件
