#!/usr/bin/env bash
# One-click SISRC WSL/Docker sandbox deployment (ARTEX-Pro container layout):
# the control plane, audited egress gateway and Sandbox Supervisor all run as
# hardened Docker containers; every isolated agent run gets a disposable
# non-root / read-only / resource-limited Runner container on sisrc_task_pool.
#
# Run inside WSL from the project directory:
#   bash deploy/wsl/start.sh
set -euo pipefail

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "请在 WSL 的 Linux 终端内运行此脚本（当前不是 Linux）。" >&2
  exit 1
fi
command -v docker >/dev/null 2>&1 || { echo "WSL 内未安装 Docker，请先安装 Docker Engine 或 Docker Desktop WSL 集成。" >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "Docker daemon 不可用，请确认已启动：sudo service docker start" >&2; exit 1; }

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
env_file="$root_dir/deploy/wsl/.env"
compose_file="$root_dir/deploy/wsl/docker-compose.sandbox.yml"
arch="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
case "$arch" in amd64|arm64) ;; *) arch=amd64 ;; esac

if [[ ! -f "$env_file" ]]; then
  cp "$root_dir/deploy/wsl/.env.example" "$env_file"
  echo "[start] 已生成 $env_file，请务必修改 SISRC_PG_PASSWORD 后重新运行。"
  exit 2
fi

ensure_env() {
  local key="$1" value="$2" file="$env_file"
  [[ -n "$value" ]] || return 0
  if grep -q "^${key}=" "$file"; then
    sed -i "s|^${key}=.*|${key}=${value}|" "$file"
  else
    printf '%s=%s\n' "$key" "$value" >> "$file"
  fi
}

# Keep the sandbox deployment paths in sync with this checkout. Everything is
# mounted at the SAME absolute path into the control plane, Supervisor and
# Runner containers, so no path translation is needed anywhere.
host_dir="${SISRC_SANDBOX_HOST_DIR:-/opt/sisrc-sandbox}"
ensure_env SISRC_SANDBOX_HOST_DIR "$host_dir"
ensure_env SISRC_SANDBOX_WORKSPACE_ROOT "$root_dir/data"
ensure_env SISRC_SANDBOX_EGRESS_CA "$root_dir/data/traffic/_ca/mitmproxy-ca-cert.pem"
ensure_env SISRC_SANDBOX_SKILLS_SOURCE "$root_dir/skills"
ensure_env SISRC_JWT_KEY "$root_dir/bin/jwt.key"
ensure_env SISRC_DOCKER_GID "$(stat -c %g /var/run/docker.sock 2>/dev/null || echo 999)"

# shellcheck disable=SC1090
set -a; source "$env_file"; set +a
if [[ "${SISRC_PG_PASSWORD:-}" == "CHANGE_ME_STRONG_PASSWORD" ]]; then
  echo "请先修改 $env_file 中的 SISRC_PG_PASSWORD。" >&2
  exit 2
fi
host_dir="${SISRC_SANDBOX_HOST_DIR:?请在 .env 中设置 SISRC_SANDBOX_HOST_DIR}"
if [[ "$host_dir" != /* ]]; then
  echo "SISRC_SANDBOX_HOST_DIR 必须是 WSL 内的绝对路径。" >&2
  exit 2
fi
if [[ ! -s "${SISRC_JWT_KEY:?}" ]]; then
  echo "缺少 JWT 密钥 $SISRC_JWT_KEY（请先在本机运行过一次 bin/run-sisrc.sh 生成，或从旧部署复制）。" >&2
  exit 2
fi

compose_cmd() {
  if docker compose version >/dev/null 2>&1; then
    docker compose "$@"
  elif command -v docker-compose >/dev/null 2>&1; then
    docker-compose "$@"
  else
    echo "[x] 未找到 docker compose（v2 插件）或 docker-compose（v1）。" >&2
    exit 1
  fi
}

echo "[start] 准备 Linux 二进制（$arch）..."
mkdir -p "$root_dir/dist/$arch"
if command -v go >/dev/null 2>&1; then
  ( cd "$root_dir" && \
    GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go build -tags embedui -trimpath -buildvcs=false \
      -ldflags="-s -w -buildid= -X main.version=0.0.4" -o "dist/$arch/sisrc" ./cmd/sisrc && \
    GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go build -trimpath -buildvcs=false \
      -ldflags="-s -w -buildid=" -o "dist/$arch/sisrc-sandbox" ./cmd/sisrc-sandbox )
else
  [[ -s "$root_dir/dist/$arch/sisrc" && -s "$root_dir/dist/$arch/sisrc-sandbox" ]] || {
    echo "[x] 未找到 Go 且缺少预构建二进制 dist/$arch/{sisrc,sisrc-sandbox}。" >&2
    exit 1
  }
fi
# Stage the host docker CLI for the Supervisor container (static Go binary,
# depends only on libc which the Debian base already provides).
cp "$(command -v docker)" "$root_dir/dist/$arch/docker-cli"
chmod 0755 "$root_dir/dist/$arch/docker-cli"

echo "[start] 生成/校验 mTLS 证书与内部令牌..."
mkdir -p "$host_dir"
bash "$root_dir/deploy/wsl/gen-certs.sh" --ensure "$host_dir"
mkdir -p "$host_dir/snapshots"
# The Supervisor runs as uid 65532 inside its container and must create
# per-run scratch dirs under snapshots-root on the shared host filesystem.
chown -R 65532:65532 "$host_dir/snapshots" 2>/dev/null || true

echo "[start] 允许容器经 sisrc_control 网桥访问宿主机 PostgreSQL (172.30.0.1)..."
pg_conf_dir="$(ls -d /etc/postgresql/*/main 2>/dev/null | head -1 || true)"
if [[ -n "$pg_conf_dir" && -f "$pg_conf_dir/postgresql.conf" ]]; then
  pg_ver="${pg_conf_dir#/etc/postgresql/}"; pg_ver="${pg_ver%%/*}"
  pg_changed=0
  if ! grep -qE "^[[:space:]]*listen_addresses[[:space:]]*=[[:space:]]*'\*'" "$pg_conf_dir/postgresql.conf"; then
    sed -i -E "s|^[#[:space:]]*listen_addresses[[:space:]]*=.*|listen_addresses = '*'|" "$pg_conf_dir/postgresql.conf"
    pg_changed=2
  fi
  if ! grep -q "172.30.0.0/24" "$pg_conf_dir/pg_hba.conf"; then
    printf '\n# SISRC sandbox: control plane container -> host PostgreSQL\nhost    all             all             172.30.0.0/24          scram-sha-256\n' >> "$pg_conf_dir/pg_hba.conf"
    [[ "$pg_changed" -lt 1 ]] && pg_changed=1
  fi
  if [[ "$pg_changed" -eq 2 ]]; then
    echo "[start] 重启 PostgreSQL $pg_ver 以应用 listen_addresses..."
    pg_ctlcluster "$pg_ver" main restart 2>/dev/null || service postgresql restart || true
  elif [[ "$pg_changed" -eq 1 ]]; then
    pg_ctlcluster "$pg_ver" main reload 2>/dev/null || service postgresql reload || true
  fi
else
  echo "[start] [警告] 未找到本地 PostgreSQL 配置目录（/etc/postgresql/*/main），跳过监听调整；"
  echo "        若控制面容器无法连接 172.30.0.1:5432，请自行让 PG 监听该网桥地址。"
fi

echo "[start] 停止旧的原生运行时进程（避免端口/网络冲突）..."
"$root_dir/bin/run-sisrc.sh" --stop >/dev/null 2>&1 || true
for svc in supervisor egress; do
  pf="$host_dir/run/$svc.pid"
  if [[ -f "$pf" ]]; then
    oldpid="$(cat "$pf" 2>/dev/null || true)"
    if [[ -n "$oldpid" ]] && kill -0 "$oldpid" 2>/dev/null; then
      kill "$oldpid" 2>/dev/null || true
      sleep 0.5
      kill -9 "$oldpid" 2>/dev/null || true
    fi
    rm -f "$pf"
  fi
done
pkill -f "dist/.*/sisrc-sandbox -mode=(supervisor|egress)" 2>/dev/null || true
for id in $(docker ps -aq --filter "name=^sisrc-runner-" 2>/dev/null || true); do
  docker rm -f "$id" >/dev/null 2>&1 || true
done
# A hand-created (non-compose) task network can't be reused by compose.
if docker network inspect sisrc_task_pool >/dev/null 2>&1; then
  if ! docker network inspect sisrc_task_pool --format '{{index .Labels "com.docker.compose.network"}}' 2>/dev/null | grep -q .; then
    docker network rm sisrc_task_pool >/dev/null 2>&1 || true
  fi
fi

echo "[start] 选择可达的基础镜像..."
if [[ -z "${SISRC_BASE_IMAGE:-}" ]]; then
  for candidate in \
    "docker.m.daocloud.io/library/debian:bookworm-slim" \
    "docker.1ms.run/library/debian:bookworm-slim" \
    "debian:bookworm-slim"; do
    if timeout 40 docker pull "$candidate" >/dev/null 2>&1; then
      SISRC_BASE_IMAGE="$candidate"
      break
    fi
  done
fi
[[ -n "${SISRC_BASE_IMAGE:-}" ]] || { echo "[x] 无法拉取 Debian 基础镜像，请在 .env 设置 SISRC_BASE_IMAGE。" >&2; exit 1; }
echo "[start] 基础镜像：$SISRC_BASE_IMAGE"
export SISRC_BASE_IMAGE

echo "[start] 构建 Runner 镜像（${SISRC_RUNNER_IMAGE:-sisrc-runner:local}）..."
( cd "$root_dir" && docker build --build-arg "TARGETARCH=$arch" --build-arg "BASE_IMAGE=$SISRC_BASE_IMAGE" \
    -f deploy/wsl/Dockerfile.runner -t "${SISRC_RUNNER_IMAGE:-sisrc-runner:local}" . )

echo "[start] 构建控制面/沙箱运行时镜像（${SISRC_IMAGE:-sisrc:local}）..."
( cd "$root_dir" && docker build --build-arg "TARGETARCH=$arch" --build-arg "BASE_IMAGE=$SISRC_BASE_IMAGE" \
    -f deploy/wsl/Dockerfile.sandbox -t "${SISRC_IMAGE:-sisrc:local}" . )

echo "[start] 启动控制面 / egress / Supervisor（容器化，加固运行时）..."
compose_cmd -f "$compose_file" --env-file "$env_file" up -d --remove-orphans

echo "[start] 等待控制面就绪..."
for i in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:${SISRC_HTTP_PORT:-8787}/api/health" >/dev/null 2>&1; then
    echo "[start] 完成：SISRC 控制面 http://127.0.0.1:${SISRC_HTTP_PORT:-8787}"
    echo "[start] 沙箱策略页：/system/sandbox（健康检查应显示 Supervisor 与规则库就绪）"
    echo "[start] 活跃 Runner 容器：docker ps --filter name=sisrc-runner"
    exit 0
  fi
  sleep 2
done
echo "[start] 控制面未在预期时间内就绪，请执行以下命令排查：" >&2
echo "        docker compose -f $compose_file --env-file $env_file logs --tail=80" >&2
exit 1
