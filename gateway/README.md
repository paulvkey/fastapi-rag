> 创建日期：2026-12-07  
> 更新日期：2026-12-07  
> 关联文档：[项目入口](../README.md) · [配置](../config/README.md)

# FastAPI 企业网关

适用 Ubuntu24.04/RHEL8.10 x86-64、Python3.12；两引擎已经按公司批准方式配置好模型/原生检索。安装脚本不管理Docker、后端数据库、防火墙或现行OpenClaw

| 模块 | 作用 |
| --- | --- |
| app.py | 有界HTTP入口、认证、前后复核、去身份响应、限流 |
| auth.py | 固定主体摘要校验或企业OAuth introspection，不读取X-User身份头 |
| authority.py | 公司HTTP适配器和HMAC化、有界、版本绑定的组织/权限内存缓存 |
| settings.py / policy.py | schema3严格校验与公司/项目/库/密级/文档/模型链路规则 |
| backends.py | 两引擎只读检索、精确ID限制、返回归属复核 |
| gateway_admin.py | 终端隐藏输入、凭据加密、local登记与受控apply；不是HTTP管理后台 |

首次安装入口：`sudo bash gateway/install.sh`。企业首次安装由公司补齐config模板后使用 `sudo env GATEWAY_INIT_CONFIG=/实际路径/settings.local.json bash gateway/install.sh`。命令在解压包/仓库根目录执行，完整分步流程见公司知识库的《FastAPI部署》

维护入口为 `/opt/fastapi-rag/gatewayctl.sh`：`health/start/restart/stop/status/logs/keys/update/rollback`；`admin --help`列出配置命令。`admin query ragflow`/`weknora`只做实际授权检索，不代表模型回答已验收

Ubuntu使用systemd加密凭据并开机启动；RHEL使用scrypt+Fernet，重启后由运维输入口令解锁再启动。FIPS环境不在已验证范围，安装器拒绝FIPS模式，不得关闭FIPS以迁就脚本。回退仅限兼容schema3程序和依赖，不回退权限/凭据，不自动回退v2

只提供 `GET /healthz`、`POST /v1/auth/check`、`POST /v1/search`；没有身份/全库列表API。search输入仅 `engine/query/limit`，结果不含认证主体字段。health只证明进程存活；企业模式必须完成公司接口与真实检索验收
