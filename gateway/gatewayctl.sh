#!/usr/bin/env bash
# 只管理v3独立实例，不接管v2/两引擎；无eval，不接受明文凭据参数。
set +x
set -Eeuo pipefail
umask 077
ROOT=/opt/fastapi-rag
SERVICE=fastapi-rag.service
fail(){ printf '%s\n' "错误：$*" >&2;exit 1; }
[[ $(uname -s) == Linux && $EUID -eq 0 && $# -ge 1 ]] || fail '目标Linux使用sudo，指定start/restart/stop/status/logs/health/keys/admin/update/rollback'
ACTION=$1;shift
case "$ACTION" in
 start|restart|stop|status|logs|health|keys|rollback) [[ $# == 0 ]] || fail '参数错误';;
 admin) [[ $# -ge 1 ]] || fail '需要管理子命令';;
 update) [[ $# == 1 ]] || fail '需要新发行gateway目录';;
 *) fail '未知操作';;
esac
exec 9>/run/lock/fastapi-rag.lock;flock -n 9 || fail '另一维护操作正在执行'
CURRENT=$(readlink -f "$ROOT/current")
[[ $CURRENT == "$ROOT/releases/"* && -f "$CURRENT/.complete" ]] || fail '当前发布目录异常'
PYTHON="$CURRENT/.venv/bin/python"
admin(){ "$PYTHON" "$CURRENT/gateway_admin.py" "$@"; }
atomic_link(){ local d;d=$(mktemp -d "$ROOT/.link.XXXXXX");ln -s "$1" "$d/value";mv -Tf "$d/value" "$2";rmdir "$d"; }
health(){ curl --noproxy '*' --connect-timeout 3 --max-time 5 --fail --silent --show-error http://127.0.0.1:8093/healthz;printf '\n'; }
wait_ready(){ for ((i=0;i<30;i++));do if systemctl is-active --quiet "$SERVICE" && health >/dev/null 2>&1;then return;fi;sleep 1;done;fail '未就绪，查看logs，不更改后端数据'; }
case "$ACTION" in
 status) systemctl --no-pager -l status "$SERVICE";;
 logs) journalctl -u "$SERVICE" --no-pager -n 100;;
 health) health;;
 admin) admin "$@";;
 stop)
  systemctl stop "$SERVICE"
  if [[ -e /run/fastapi-rag-secrets/upstream_keys ]];then [[ ! -L /run/fastapi-rag-secrets/upstream_keys ]] || fail '凭据路径异常';rm -- /run/fastapi-rag-secrets/upstream_keys;fi;;
 start|restart) admin validate;admin unlock;systemctl reset-failed "$SERVICE" || true;systemctl "$ACTION" "$SERVICE";wait_ready;;
 keys) systemctl stop "$SERVICE";admin keys || fail '凭据更新未完成，保持停止';admin unlock;systemctl start "$SERVICE";wait_ready;;
 update) BUNDLE=$(realpath -- "$1");[[ -f "$BUNDLE/install.sh" && ! -L "$BUNDLE/install.sh" ]] || fail '不是完整gateway目录';flock -u 9;exec bash "$BUNDLE/install.sh";;
 rollback)
  [[ -L "$ROOT/previous" ]] || fail '没有上一schema3版本'
  PREVIOUS=$(readlink -f "$ROOT/previous");[[ $PREVIOUS == "$ROOT/releases/"* && -f "$PREVIOUS/.complete" ]] || fail '上一发布异常'
  "$PREVIOUS/.venv/bin/python" "$PREVIOUS/gateway_admin.py" validate
  admin unlock;systemctl stop "$SERVICE";atomic_link "$PREVIOUS" "$ROOT/current";atomic_link "$CURRENT" "$ROOT/previous";systemctl start "$SERVICE";wait_ready
  printf '%s\n' '仅回退兼容schema3代码/依赖；权限与凭据不回滚，不启用v2。';;
esac
