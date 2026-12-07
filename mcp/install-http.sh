#!/usr/bin/env bash
# 无插件、无员工凭据落盘。独立低权限账号，只开放loopback，外部由企业HTTPS代理接入。
set +x
set -Eeuo pipefail
umask 077
fail(){ printf '%s\n' "错误：$*" >&2;exit 1; }
[[ $(uname -s) == Linux && $EUID -eq 0 && $# -eq 1 ]] || fail 'sudo bash mcp/install-http.sh 已审核的http-mcp.json'
SOURCE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
NODE_BIN=${NODE_BIN:-$(command -v node)}
[[ -x "$NODE_BIN" ]] || fail '缺少Node24.22.1或更高'
export PATH="$(dirname -- "$NODE_BIN"):$PATH"
"$NODE_BIN" --input-type=module - "$SOURCE" <<'JS'
const {assertRuntime}=await import(process.argv[2]+'/gateway.mjs');assertRuntime();
JS
ROOT=/opt/fastapi-rag-mcp
ETC=/etc/fastapi-rag-mcp
ACCOUNT=fastapi-rag-mcp
UNIT=/etc/systemd/system/fastapi-rag-mcp.service
[[ $(stat -c %u "$NODE_BIN") == 0 && ! -L "$NODE_BIN" ]] || fail '服务Node须为root所有的普通可执行文件；不使用可被普通员工替换的用户目录Node'
[[ $((8#$(stat -c %a "$NODE_BIN") & 8#022)) == 0 ]] || fail 'Node不能由组或其他用户写入'
CONFIG=$(realpath -- "$1");[[ -f "$CONFIG" && ! -L "$1" ]] || fail '配置不是普通文件'
exec 9>/run/lock/fastapi-rag-mcp.lock;flock -n 9 || fail '另一安装操作正在运行'
if [[ -e "$ROOT" ]];then [[ ! -L "$ROOT" && -f "$ROOT/.managed-v3" ]] || fail '未知安装目录';else [[ ! -e "$ETC" && ! -e "$UNIT" ]] || fail '已有未知配置/服务';install -d -m 0755 "$ROOT" "$ROOT/releases";install -m 0600 /dev/null "$ROOT/.managed-v3";fi
if [[ -f "$ETC/http-mcp.json" ]];then cmp -s "$CONFIG" "$ETC/http-mcp.json" || fail '现有地址/配置不同，先停止并受控备份迁移，不静默覆盖';fi
python3.12 - "$SOURCE" <<'PY'
from pathlib import Path
import hashlib,sys
r=Path(sys.argv[1]);expected={'package.json','package-lock.json','server.mjs','gateway.mjs','credentials.mjs','setup.mjs','setup-http.py','AGENTS.knowledge.md','skills/ragflow-search/SKILL.md','skills/weknora-search/SKILL.md','http-server.mjs','install-http.sh'};seen=set()
for line in (r/'SHA256SUMS').read_text().splitlines():
 h,name=line.split('  ',1);p=r/name
 if name not in expected or name in seen or p.is_symlink() or p.resolve()!=p.absolute() or not p.is_file() or hashlib.sha256(p.read_bytes()).hexdigest()!=h:raise SystemExit('MCP发行清单/摘要不匹配')
 seen.add(name)
if seen!=expected:raise SystemExit('MCP清单不完整')
PY
HASH=$(sha256sum "$SOURCE/SHA256SUMS" | cut -c1-12)
RELEASE="$ROOT/releases/3.0.0-$HASH"
install -d -m 0755 "$RELEASE"
for f in package.json package-lock.json http-server.mjs gateway.mjs;do if [[ -e "$RELEASE/$f" ]];then cmp -s "$SOURCE/$f" "$RELEASE/$f" || fail '同一发布内容变化';else install -m 0644 "$SOURCE/$f" "$RELEASE/$f";fi;done
if [[ ! -f "$RELEASE/.complete" ]];then
 [[ ! -L "$ROOT/current" || $(readlink -f "$ROOT/current") != "$RELEASE" ]] || fail '当前发布不完整，先保留现场排查，不在线重装依赖'
 (umask 022; cd "$RELEASE"; npm ci --ignore-scripts --omit=dev --no-audit --no-fund)
fi
"$NODE_BIN" --input-type=module - "$RELEASE" "$CONFIG" <<'JS'
import {readFileSync} from 'node:fs';
try{
 const {validateHTTPConfig}=await import(process.argv[2]+'/http-server.mjs');const c=validateHTTPConfig(JSON.parse(readFileSync(process.argv[3],'utf8')));if(c.port!==8094||c.gatewayUrl!=='http://127.0.0.1:8093')throw new Error('topology');
 if(JSON.parse(readFileSync(process.argv[2]+'/node_modules/@modelcontextprotocol/sdk/package.json')).version!=='1.32.2')throw new Error('sdk');
}catch{process.stderr.write('HTTP MCP配置/SDK不符合本包：仅同机8093/8094、HTTPS资源与AS；不输出配置内容\n');process.exit(1);}
JS
install -m 0644 /dev/null "$RELEASE/.complete"
if ! getent passwd "$ACCOUNT" >/dev/null;then
 if getent group "$ACCOUNT" >/dev/null;then [[ -f "$ROOT/.account-created" ]] || fail '未知同名组';else install -m 0600 /dev/null "$ROOT/.account-created";groupadd --system "$ACCOUNT";fi
 install -m 0600 /dev/null "$ROOT/.account-created";useradd --system --gid "$ACCOUNT" --no-create-home --home-dir /nonexistent --shell "$(command -v nologin)" "$ACCOUNT"
else [[ -f "$ROOT/.account-created" ]] || fail '未知同名账号';fi
[[ $(id -u "$ACCOUNT") != 0 && -z $(getent group "$ACCOUNT" | cut -d: -f4) ]] || fail '服务账号/组不独立'
install -d -m 0750 -o root -g "$ACCOUNT" "$ETC"
if [[ ! -f "$ETC/http-mcp.json" ]];then install -m 0640 -o root -g "$ACCOUNT" "$CONFIG" "$ETC/http-mcp.json";fi
TEMP=$(mktemp "$ROOT/.unit.XXXXXX");trap 'rm -f -- "$TEMP"' EXIT
cat >"$TEMP" <<UNIT
# Managed FastAPI RAG HTTP MCP schema3
[Unit]
Description=Company Knowledge OAuth MCP Resource
After=network.target fastapi-rag.service
[Service]
User=$ACCOUNT
Group=$ACCOUNT
WorkingDirectory=$ROOT/current
ExecStart=$NODE_BIN $ROOT/current/http-server.mjs $ETC/http-mcp.json
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
MemoryMax=512M
TasksMax=64
LimitCORE=0
[Install]
WantedBy=multi-user.target
UNIT
if [[ -e "$UNIT" ]];then cmp -s "$UNIT" "$TEMP" || fail '已有单元不同，拒绝覆盖';else install -m 0644 "$TEMP" "$UNIT";fi
if ss -H -ltn 'sport = :8094' | grep -q . && ! systemctl is-active --quiet fastapi-rag-mcp.service;then fail '8094被其他进程占用';fi
OLD=
if [[ -L "$ROOT/current" ]];then OLD=$(readlink -f "$ROOT/current");[[ $OLD == "$ROOT/releases/"* ]] || fail '旧发布指向异常';fi
atomic_link(){ local d;d=$(mktemp -d "$ROOT/.link.XXXXXX");ln -s "$1" "$d/value";mv -Tf "$d/value" "$2";rmdir "$d"; }
if command -v restorecon >/dev/null;then restorecon -RF "$ROOT" "$ETC";fi
systemctl daemon-reload;systemctl stop fastapi-rag-mcp.service
atomic_link "$RELEASE" "$ROOT/current"
if [[ -n "$OLD" && $OLD != "$RELEASE" ]];then atomic_link "$OLD" "$ROOT/previous";fi
systemctl start fastapi-rag-mcp.service || true
READY=0
for ((i=0;i<20;i++));do if systemctl is-active --quiet fastapi-rag-mcp.service && curl --noproxy '*' --connect-timeout 2 --max-time 3 --fail --silent http://127.0.0.1:8094/.well-known/oauth-protected-resource/mcp >/dev/null;then READY=1;break;fi;sleep 1;done
if [[ $READY != 1 ]];then systemctl stop fastapi-rag-mcp.service;if [[ -n "$OLD" ]];then atomic_link "$OLD" "$ROOT/current";systemctl start fastapi-rag-mcp.service || true;fi;fail 'MCP未就绪，程序回退/配置保留，检查journal';fi
systemctl enable fastapi-rag-mcp.service
printf '%s\n' 'MCP元数据服务已就绪；仍须企业HTTPS、AS/PKCE与每人OAuth登录验收，不代表已通过检索。'
