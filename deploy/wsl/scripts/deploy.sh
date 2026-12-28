#!/usr/bin/env bash
# SISRC WSL/Docker sandbox deployment entry (ARTEX-Pro scripts/deploy.sh parity).
# Usage: bash deploy/wsl/scripts/deploy.sh config|up|down|doctor|recover
set -euo pipefail

action="${1:-up}"
root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
wsl_dir="$root_dir/deploy/wsl"
env_file="$wsl_dir/.env"
compose_file="$wsl_dir/docker-compose.sandbox.yml"

load_env() {
  if [[ ! -f "$env_file" ]]; then
    echo "缺少 $env_file，请先复制 .env.example 并设置 SISRC_PG_PASSWORD。" >&2
    exit 2
  fi
  # shellcheck disable=SC1090
  set -a; source "$env_file"; set +a
  [[ "${SISRC_PG_PASSWORD:-}" != "CHANGE_ME_STRONG_PASSWORD" ]] || { echo "请修改 SISRC_PG_PASSWORD" >&2; exit 2; }
  [[ "${SISRC_SANDBOX_HOST_DIR:-}" == /* ]] || { echo "SISRC_SANDBOX_HOST_DIR 必须是绝对路径" >&2; exit 2; }
}

compose() { docker compose -f "$compose_file" --env-file "$env_file" "$@"; }

case "$action" in
  config)
    load_env
    bash "$wsl_dir/gen-certs.sh" --check "$SISRC_SANDBOX_HOST_DIR"
    compose config --quiet
    echo "[deploy] 配置与证书校验通过（不输出凭据）"
    ;;
  up)
    load_env
    bash "$wsl_dir/start.sh"
    ;;
  down)
    load_env
    compose down --remove-orphans
    ;;
  doctor)
    load_env
    compose ps
    echo "=== 控制面健康 ==="
    curl -fsS "http://127.0.0.1:${SISRC_HTTP_PORT:-8787}/api/health" >/dev/null && echo "OK" || { echo "控制面未就绪" >&2; exit 1; }
    echo "=== mTLS 证书与令牌 ==="
    bash "$wsl_dir/gen-certs.sh" --check "$SISRC_SANDBOX_HOST_DIR"
    echo "=== Supervisor mTLS 健康 ==="
    docker exec "$(compose ps -q sisrc)" curl -fsS \
      --cacert /run/sisrc/sandbox/supervisor-client-ca.crt \
      --cert /run/sisrc/sandbox/control-plane-client.crt \
      --key /run/sisrc/sandbox/control-plane-client.key \
      https://sandbox-supervisor:8791/health
    echo "=== 活跃 Runner ==="
    docker ps --filter "name=^sisrc-runner-" --format 'table {{.Names}}\t{{.Status}}'
    ;;
  recover)
    load_env
    active=$(docker ps -q --filter "name=^sisrc-runner-" || true)
    if [[ -n "$active" ]]; then
      echo "检测到活动 Runner，请先结束或暂停相关任务再恢复。" >&2
      exit 1
    fi
    compose up -d postgres
    compose up -d --force-recreate sisrc sandbox-egress sandbox-supervisor
    compose ps
    echo "[deploy] 已重建沙箱服务；请执行 doctor 验证 mTLS 就绪"
    ;;
  *)
    echo "用法: $0 config|up|down|doctor|recover" >&2
    exit 2
    ;;
esac
