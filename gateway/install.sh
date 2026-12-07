#!/usr/bin/env bash
# Ubuntu24.04/RHEL8.10 x86-64：安装/更新双引擎文档级ACL网关v3；与旧v1/8090并行，不管理两引擎/防火墙。
set +x
set -Eeuo pipefail
umask 077
fail() { printf '%s\n' "错误：$*" >&2; exit 1; }
[[ $# -eq 0 ]] || fail '无参数安装脚本；需要同目录完整配套文件'
[[ $(uname -s) == Linux && $(uname -m) == x86_64 && $EUID -eq 0 ]] || fail '请在目标Linux x86-64服务器通过sudo执行'
[[ ${BASH_VERSINFO[0]} -ge 4 ]] || fail '需要Bash4或更高'
SOURCE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
ROOT=/opt/fastapi-rag
ETC=/etc/fastapi-rag
SERVICE=fastapi-rag.service
UNIT=/etc/systemd/system/$SERVICE
ACCOUNT=fastapi-rag

atomic_link() {
  local dir
  dir=$(mktemp -d "$ROOT/.link.XXXXXX")
  ln -s "$1" "$dir/value"
  mv -Tf "$dir/value" "$2"
  rmdir "$dir"
}
PYTHON=python3.12
. /etc/os-release
case "$ID:$VERSION_ID" in
  ubuntu:24.04) OS=ubuntu; BACKEND=systemd;;
  rhel:8.10) OS=rhel; BACKEND=fernet;;
  *) fail '仅支持Ubuntu24.04或RHEL8.10';;
esac
[[ ! -f /proc/sys/crypto/fips_enabled || $(cat /proc/sys/crypto/fips_enabled) != 1 ]] || fail '本包凭据流程未通过FIPS验证；由安全/运维接入获批机制，不关闭FIPS'
for cmd in "$PYTHON" curl flock findmnt systemctl sha256sum install getent ss runuser; do command -v "$cmd" >/dev/null || fail "缺少$cmd；须先完成配套RAGFlow部署"; done
"$PYTHON" -c 'import sys;sys.exit(sys.version_info[:2] != (3,12))' || fail '需要Python3.12'
[[ $(findmnt -n -o FSTYPE --target /run) == tmpfs ]] || fail '/run必须位于tmpfs'
exec 9>/run/lock/fastapi-rag.lock
flock -n 9 || fail '另一个网关安装/管理操作正在运行'
# 先核验全部附件，不执行来源不完整的安装包。摘要用于完整性，不代替可信传输。
"$PYTHON" - "$SOURCE" <<'PY'
import hashlib, pathlib, sys
root=pathlib.Path(sys.argv[1])
lines=(root/'SHA256SUMS').read_text().splitlines()
required={'README.md','VERSION','app.py','auth.py','authority.py','backends.py','gateway_admin.py','gatewayctl.sh','install.sh','policy.py','requirements.in','requirements.lock','settings-template.json','settings.py','test_deploy.py','test_gateway.py','test_http.py','test_setup.py','test_support.py'}
seen=set()
for line in lines:
    digest,name=line.split('  ',1)
    if name not in required or name in seen: raise SystemExit('包清单异常')
    path=root/name
    if path.is_symlink() or not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest()!=digest: raise SystemExit('包摘要不一致')
    seen.add(name)
if seen!=required: raise SystemExit('包文件不完整')
PY
VERSION=$(cat "$SOURCE/VERSION")
[[ $VERSION =~ ^3\.[0-9]+\.[0-9]+$ ]] || fail '版本格式错误'
BUNDLE_HASH=$(sha256sum "$SOURCE/SHA256SUMS" | cut -c1-12)
RELEASE="$ROOT/releases/$VERSION-$BUNDLE_HASH"
if [[ -e "$ROOT" ]]; then
  [[ ! -L "$ROOT" && -f "$ROOT/.managed-v3" && $(stat -c %u "$ROOT") == 0 ]] || fail '安装目录非本脚本管理，拒绝覆盖'
else
  [[ ! -e "$ETC" && ! -e "$UNIT" ]] || fail '发现已有配置/服务，拒绝接管'
  install -d -m 0755 "$ROOT" "$ROOT/releases"
  install -m 0600 /dev/null "$ROOT/.managed-v3"
fi
[[ ! -L "$ETC" && ! -L "$ROOT/releases" ]] || fail '配置/发布目录不能为符号链接'
if [[ -e "$ROOT/gatewayctl.sh" ]]; then
  [[ -f "$ROOT/.ctl.sha256" ]] || fail '缺少管理入口基线'
  (cd "$ROOT"; sha256sum --check --status .ctl.sha256) || fail '管理入口被手工修改，拒绝覆盖'
fi
if [[ -e "$ETC/backend" ]]; then
  [[ $(cat "$ETC/backend") == "$BACKEND" ]] || fail '凭据后端与系统不一致，需单独迁移'
fi
if ss -H -ltn 'sport = :8093' | grep -q . && ! systemctl is-active --quiet "$SERVICE"; then
  fail '8093已被其他进程占用；不停止未知进程'
fi
# 只补充本方案的Python组件，不更新Docker/其他服务，不修改系统Python指向。
if [[ $OS == ubuntu ]]; then
  apt-get update
  apt-get install -y python3.12-venv ca-certificates
  command -v systemd-creds >/dev/null || fail '缺少systemd-creds'
  systemd-creds setup
else
  dnf install -y python3.12-pip ca-certificates
fi
if ! getent passwd "$ACCOUNT" >/dev/null; then
  if getent group "$ACCOUNT" >/dev/null; then
    [[ -f "$ROOT/.account-created" ]] || fail '发现非本脚本建立的同名组，拒绝接管'
  else
    install -m 0600 /dev/null "$ROOT/.account-created"
    groupadd --system "$ACCOUNT"
  fi
  install -m 0600 /dev/null "$ROOT/.account-created"
  useradd --system --gid "$ACCOUNT" --no-create-home --home-dir /nonexistent --shell "$(command -v nologin)" "$ACCOUNT"
else
  [[ -f "$ROOT/.account-created" ]] || fail '账号已存在但不是本脚本建立，拒绝接管'
fi
install -m 0600 /dev/null "$ROOT/.account-created"
[[ $(id -u "$ACCOUNT") != 0 && $(id -gn "$ACCOUNT") == "$ACCOUNT" ]] || fail '专用账号/主组异常'
[[ -z $(getent group "$ACCOUNT" | cut -d: -f4) ]] || fail '专用组存在额外成员，拒绝共享凭据读取权限'
install -d -m 0750 -o root -g "$ACCOUNT" "$ETC"
if [[ ! -e "$ETC/backend" ]]; then printf '%s\n' "$BACKEND" >"$ETC/backend"; chmod 600 "$ETC/backend"; fi
install -d -m 0755 "$RELEASE"
for file in README.md VERSION app.py auth.py authority.py backends.py gateway_admin.py gatewayctl.sh install.sh policy.py requirements.in requirements.lock settings-template.json settings.py test_deploy.py test_gateway.py test_http.py test_setup.py test_support.py SHA256SUMS; do
  if [[ -e "$RELEASE/$file" ]]; then
    cmp --silent "$SOURCE/$file" "$RELEASE/$file" || fail '同一发布目录内容变化，拒绝覆盖'
  else
    install -m 0644 "$SOURCE/$file" "$RELEASE/$file"
  fi
done
# 发布树没有凭据，须让专用服务用户可遍历；私密配置仍由外层umask077保护。
if [[ ! -x "$RELEASE/.venv/bin/python" ]]; then (umask 022; "$PYTHON" -m venv "$RELEASE/.venv"); fi
VENV="$RELEASE/.venv/bin/python"
(umask 022; "$VENV" -m pip install --disable-pip-version-check --no-cache-dir --require-hashes --only-binary=:all: -r "$RELEASE/requirements.lock")
chmod -R a+rX "$RELEASE/.venv"
"$VENV" -m pip check
"$VENV" -c 'import fastapi,httpx,uvicorn,cryptography'
[[ $(cat "$RELEASE/VERSION") == $(PYTHONPATH="$RELEASE" "$VENV" -c 'import app;print(app.VERSION)') ]] || fail '版本标记与程序不一致'
(cd "$RELEASE"; runuser -u "$ACCOUNT" -- env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$RELEASE" "$VENV" -c 'import app,fastapi,httpx,uvicorn,cryptography')
install -m 0644 /dev/null "$RELEASE/.complete"
# 单元文件为固定schema3；不覆盖手工修改或不兼容的未来版本。
UNIT_TEMP=$(mktemp "$ROOT/.unit.XXXXXX")
cleanup() { rm -f -- "$UNIT_TEMP"; }
trap cleanup EXIT
cat >"$UNIT_TEMP" <<'UNIT'
# Managed by fastapi-rag installer, schema3
[Unit]
Description=Company Dual-engine Document ACL Gateway
After=network.target docker.service
[Service]
Type=simple
User=fastapi-rag
Group=fastapi-rag
WorkingDirectory=/opt/fastapi-rag/current
Environment=GATEWAY_CONFIG=/etc/fastapi-rag/settings.json
Environment=PYTHONDONTWRITEBYTECODE=1
Environment=PYTHONUNBUFFERED=1
ExecStart=/opt/fastapi-rag/current/.venv/bin/python -m uvicorn app:app --host 127.0.0.1 --port 8093 --workers 1 --no-access-log --no-proxy-headers --limit-concurrency 32 --timeout-keep-alive 5
Restart=on-failure
RestartSec=5
TimeoutStopSec=45
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictSUIDSGID=true
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
MemoryMax=512M
TasksMax=64
LimitCORE=0
StandardOutput=journal
StandardError=journal
UNIT
if [[ $BACKEND == systemd ]]; then
  printf '%s\n' 'LoadCredentialEncrypted=upstream_keys:/etc/fastapi-rag/upstream-keys.cred' 'Environment=UPSTREAM_KEYS_FILE=%d/upstream_keys' >>"$UNIT_TEMP"
else
  printf '%s\n' 'Environment=UPSTREAM_KEYS_FILE=/run/fastapi-rag-secrets/upstream_keys' >>"$UNIT_TEMP"
fi
printf '%s\n' '[Install]' 'WantedBy=multi-user.target' >>"$UNIT_TEMP"
if [[ -e "$UNIT" ]]; then
  cmp --silent "$UNIT" "$UNIT_TEMP" || fail '既有systemd单元与本包不一致，停机前拒绝覆盖'
else
  install -m 0644 "$UNIT_TEMP" "$UNIT"
fi
if [[ ! -e "$ETC/settings.json" ]]; then
  "$VENV" "$RELEASE/gateway_admin.py" init
fi
"$VENV" "$RELEASE/gateway_admin.py" validate
"$VENV" "$RELEASE/gateway_admin.py" unlock
# root专属凭据/配置保持不变；仅切换程序和隔离依赖。
OLD=
if [[ -L "$ROOT/current" ]]; then
  OLD=$(readlink -f "$ROOT/current")
  [[ $OLD == "$ROOT/releases/"* && -f "$OLD/.complete" ]] || fail '旧版本路径异常'
  if [[ $OLD != "$RELEASE" ]]; then
    atomic_link "$OLD" "$ROOT/previous"
  fi
fi
if [[ $OS == rhel ]]; then restorecon -RF "$ROOT" "$ETC" /run/fastapi-rag-secrets; fi
systemctl daemon-reload
systemctl stop "$SERVICE"
atomic_link "$RELEASE" "$ROOT/current"
systemctl reset-failed "$SERVICE" || true
systemctl start "$SERVICE" || true
READY=0
for ((i=0;i<30;i++)); do
  if systemctl is-active --quiet "$SERVICE" && curl --noproxy '*' --connect-timeout 3 --max-time 5 --fail --silent http://127.0.0.1:8093/healthz | "$PYTHON" -c 'import json,sys;d=json.load(sys.stdin);sys.exit(d.get("status")!="alive" or d.get("version")!=sys.argv[1])' "$VERSION"; then READY=1; break; fi
  sleep 1
done
if [[ $READY != 1 ]]; then
  systemctl stop "$SERVICE"
  if [[ -n "$OLD" && $OLD != "$RELEASE" ]]; then
    atomic_link "$OLD" "$ROOT/current"
    systemctl start "$SERVICE" || true
    fail '新网关启动检查失败，已切回旧程序并尝试启动；请检查status/logs'
  fi
  fail '网关启动失败，配置及现场保留；查看 journalctl -u fastapi-rag.service'
fi
install -m 0750 "$SOURCE/gatewayctl.sh" "$ROOT/gatewayctl.sh"
(cd "$ROOT"; sha256sum gatewayctl.sh >.ctl.sha256)
if [[ $BACKEND == systemd ]]; then
  systemctl enable "$SERVICE"
  printf '%s\n' 'Ubuntu：网关已设置开机启动；RAGFlow未就绪期间检索返回503。'
else
  printf '%s\n' 'RHEL8：未启用自动启动；重启服务器后执行 gatewayctl.sh start 解锁并启动。'
fi
printf '%s\n' "FastAPI网关部署通过：$VERSION-$BUNDLE_HASH http://127.0.0.1:8093" '下一步：本地模式登记实际库/资料并人工批准；企业模式按接口契约对接权威系统；默认无授权。'
