#!/usr/bin/env bash
set -euo pipefail
root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
env_file="$root_dir/deploy/wsl/.env"
compose_file="$root_dir/deploy/wsl/docker-compose.sandbox.yml"
if [[ -f "$env_file" ]]; then
  # shellcheck disable=SC1090
  set -a; source "$env_file"; set +a
fi
echo "[stop] 停止 Sandbox Supervisor、egress 与控制面..."
docker compose -f "$compose_file" --env-file "$env_file" down --remove-orphans
echo "[stop] 清理残留 Runner 容器..."
for id in $(docker ps -aq --filter "name=^sisrc-runner-" 2>/dev/null || true); do
  docker rm -f "$id" >/dev/null 2>&1 || true
done
echo "[stop] 完成；PostgreSQL 与数据卷已保留。"
