#!/usr/bin/env bash
set -euo pipefail
root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
env_file="$root_dir/deploy/wsl/.env"
compose_file="$root_dir/deploy/wsl/docker-compose.sandbox.yml"
if [[ -f "$env_file" ]]; then
  # shellcheck disable=SC1090
  set -a; source "$env_file"; set +a
fi
echo "=== Compose 服务 ==="
docker compose -f "$compose_file" --env-file "$env_file" ps
echo "=== 控制面健康 ==="
curl -fsS "http://127.0.0.1:${SISRC_HTTP_PORT:-8787}/api/health" || echo "控制面未就绪"
echo ""
echo "=== 活跃 Runner 容器 ==="
docker ps --filter "name=^sisrc-runner-" --format 'table {{.Names}}\t{{.Status}}\t{{.Image}}'
