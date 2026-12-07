> 创建日期：2026-12-07  
> 更新日期：2026-12-07  
> 关联文档：[项目入口](../README.md) · [验证记录](validation.md)

# 开发与发行

Python3.12、Node≥24.22.1；在仓库根目录执行，不修改系统Python或现行OpenClaw

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install --require-hashes --only-binary=:all: -r gateway/requirements.lock
npm ci --prefix mcp --ignore-scripts --no-audit --no-fund
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest discover -s gateway -p 'test_*.py' -v
npm test --prefix mcp
python3 tools/release.py verify
```

HTTP测试会启动临时本机Uvicorn/MCP，需允许loopback监听；没有真实企业/模型调用。test_setup.py使用假的OpenClaw CLI验证命令链，不能据此宣称公司个人登录已通过

## 文件职责

- 认证改动在auth.py；公司HTTP接口适配在authority.py；纯业务规则在policy.py；输入/策略schema在settings.py
- 检索参数/返回片段复核在backends.py；不可改为全库检索后由模型过滤
- 单元与HTTP集成回归在gateway/test_*.py；MCP/加密/stdio与真实Uvicorn链在mcp/test/
- mcp/skills仅描述使用策略，不授予权限。模型侧响应契约变化须同时更新FastAPI及MCP严格校验
- 企业本机配置/真实人员/凭据不属于Git。不要把未提交代码当成已同步到远端

## 生成已审核发行

源文件白名单为release-files.json，禁止包含.git、.venv、node_modules、真实settings/密钥。新增代码文件时显式维护白名单与安装器文件清单，先审阅diff、运行全部回归，再生成摘要

```bash
python3 tools/release.py refresh
python3 tools/release.py verify
printf '新建发行包的完整路径（不能覆盖既有文件）：'; read -r ARCHIVE
python3 tools/release.py pack --output "$ARCHIVE"
```

工具不推送Git、不签名、不部署。SHA只证明内容完整性；发行包须来自公司批准的交付渠道。发布新版本须同步VERSION、app版本、MCP包/SDK服务标识、安装器版本约束与验证文档；不能手改摘要来让未审代码绕过检查

主安装脚本将已审核source复制到按版本/内容摘要隔离的release，程序热数据/权限不进release。更新/回退保留当前schema3权限与凭据，拒绝schema2，不把回滚旧授权当成恢复步骤
