#!/usr/bin/env bash
# Start only the Docker sandbox runtime (Supervisor + egress) for a SISRC
# control plane running directly on the Linux/WSL host (e.g. WSL Kali).
set -euo pipefail

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "请在 Linux / WSL Kali 终端内运行此脚本。" >&2
  exit 1
fi
command -v docker >/dev/null 2>&1 || { echo "未安装 Docker。" >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "Docker daemon 不可用：sudo service docker start" >&2; exit 1; }

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
wsl_dir="$root_dir/deploy/wsl"
env_file="$wsl_dir/.env"
local_env="$wsl_dir/.env.local"
compose_file="$wsl_dir/docker-compose.runtime.yml"
arch="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
case "$arch" in amd64|arm64) ;; *) arch=amd64 ;; esac

if [[ ! -f "$env_file" ]]; then
  cp "$wsl_dir/.env.example" "$env_file"
fi
# 控制面数据目录（任务工作区在 $root_dir/data/tasks 下）：Supervisor/Runner 需要
# 以相同绝对路径看到它，才能把每个 run 的工作区挂进一次性 Runner。
ensure_env() {
  local key="$1" value="$2" file="$env_file"
  if grep -q "^${key}=" "$file"; then
    sed -i "s|^${key}=.*|${key}=${value}|" "$file"
  else
    printf '%s=%s\n' "$key" "$value" >> "$file"
  fi
}
ensure_env SISRC_SANDBOX_WORKSPACE_ROOT "$root_dir/data"
ensure_env SISRC_SANDBOX_EGRESS_CA "$root_dir/data/traffic/_ca/mitmproxy-ca-cert.pem"
# shellcheck disable=SC1090
set -a; source "$env_file"; set +a
host_dir="${SISRC_SANDBOX_HOST_DIR:-/opt/sisrc-sandbox}"
if [[ "$host_dir" != /* ]]; then
  echo "SISRC_SANDBOX_HOST_DIR 必须是绝对路径。" >&2
  exit 2
fi
mkdir -p "$host_dir" "$root_dir/dist/$arch"

if command -v go >/dev/null 2>&1; then
  echo "[local] 交叉编译 Linux 单二进制（$arch）..."
  ( cd "$root_dir" && \
    GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go build -tags embedui -trimpath -buildvcs=false \
      -ldflags="-s -w -buildid= -X main.version=0.0.4" -o "dist/$arch/sisrc" ./cmd/sisrc && \
    GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go build -trimpath -buildvcs=false \
      -ldflags="-s -w -buildid=" -o "dist/$arch/sisrc-sandbox" ./cmd/sisrc-sandbox )
else
  echo "[local] WSL 内未找到 Go，使用仓库已构建的 dist/$arch/sisrc 与 sisrc-sandbox"
  if [[ ! -s "$root_dir/dist/$arch/sisrc" || ! -s "$root_dir/dist/$arch/sisrc-sandbox" ]]; then
    echo "[x] 缺少预构建二进制 dist/$arch/sisrc 或 sisrc-sandbox，请先安装 Go 或从 Windows 侧构建。" >&2
    exit 1
  fi
fi

echo "[local] 生成含 127.0.0.1 SAN 的 mTLS 材料..."
bash "$wsl_dir/gen-certs.sh" --ensure "$host_dir"

echo "[local] 选择 Runner 基础镜像并构建..."
base_image="${SISRC_RUNNER_BASE_IMAGE:-}"
if [[ -z "$base_image" ]]; then
  for candidate in \
    "docker.m.daocloud.io/library/debian:bookworm-slim" \
    "docker.1ms.run/library/debian:bookworm-slim" \
    "debian:bookworm-slim"; do
    if timeout 40 docker pull "$candidate" >/dev/null 2>&1; then
      base_image="$candidate"
      break
    fi
    echo "[local] 拉取失败：$candidate"
  done
fi
if [[ -z "$base_image" ]]; then
  echo "[x] 无法拉取 Debian 基础镜像。请给 Docker 配置可用的 registry-mirrors 或代理，" >&2
  echo "    或显式指定：SISRC_RUNNER_BASE_IMAGE=<可达的 debian:bookworm-slim 镜像> bash deploy/wsl/start-local.sh" >&2
  exit 1
fi
echo "[local] Runner 基础镜像：$base_image"
( cd "$root_dir" && docker build --build-arg "TARGETARCH=$arch" --build-arg "BASE_IMAGE=$base_image" \
    -f deploy/wsl/Dockerfile.runner -t "${SISRC_RUNNER_IMAGE:-sisrc-runner:local}" . )

echo "[local] 启动 Supervisor + egress（宿主机原生进程，Runner 仍为 Docker 容器）..."
mkdir -p "$host_dir/run" "$host_dir/logs" "$host_dir/snapshots"
if ! docker network inspect sisrc_task_pool >/dev/null 2>&1; then
  docker network create --driver bridge --subnet 172.28.0.0/16 sisrc_task_pool >/dev/null
  echo "[local] 已创建 Docker 网络 sisrc_task_pool (172.28.0.0/16)"
fi
sandbox_bin="$root_dir/dist/$arch/sisrc-sandbox"
for svc in supervisor egress; do
  pf="$host_dir/run/$svc.pid"
  if [[ -f "$pf" ]]; then
    oldpid="$(cat "$pf" 2>/dev/null || true)"
    if [[ -n "$oldpid" ]] && kill -0 "$oldpid" 2>/dev/null; then
      kill "$oldpid" 2>/dev/null || true
      sleep 0.5
    fi
    rm -f "$pf"
  fi
done

nohup "$sandbox_bin" -mode=egress -addr=0.0.0.0:8792 \
  -policy-url="http://127.0.0.1:8787/api/internal/sandbox-egress/policy" \
  -report-url="http://127.0.0.1:8787/api/internal/sandbox-egress/report" \
  -token-file="$host_dir/secrets/policy.token" \
  -protected-cidrs="172.30.0.0/24,127.0.0.0/8,169.254.0.0/16,172.28.0.0/16" \
  -tls-cert="$host_dir/certs/egress-policy-client.crt" \
  -tls-key="$host_dir/certs/egress-policy-client.key" \
  -tls-ca="$host_dir/certs/policy-client-ca.crt" \
  >"$host_dir/logs/egress.log" 2>&1 </dev/null &
echo $! > "$host_dir/run/egress.pid"

skills_src="${SISRC_SANDBOX_SKILLS_SOURCE:-$root_dir/skills}"
if [[ ! -d "$skills_src" ]]; then
  skills_src="$root_dir/skills"
fi
nohup "$sandbox_bin" -mode=supervisor -addr=127.0.0.1:8791 \
  -instance="${SISRC_SANDBOX_INSTANCE:-sisrc-local-supervisor}" \
  -docker=docker \
  -runner-image="${SISRC_RUNNER_IMAGE:-sisrc-runner:local}" \
  -task-network-pool=sisrc_task_pool \
  -egress-url="http://172.28.0.1:8792" \
  -certs-dir="$host_dir/certs" \
  -cpus="${SISRC_RUNNER_CPUS:-1.0}" \
  -memory="${SISRC_RUNNER_MEMORY:-1g}" \
  -pids="${SISRC_RUNNER_PIDS:-256}" \
  -runtime="${SISRC_SANDBOX_RUNNER_RUNTIME:-}" \
  -skills-source="$skills_src" \
  -snapshots-root="$host_dir/snapshots" \
  -workspace-root="$root_dir/data" \
  -egress-ca="$root_dir/data/traffic/_ca/mitmproxy-ca-cert.pem" \
  -tls-cert="$host_dir/certs/supervisor-server.crt" \
  -tls-key="$host_dir/certs/supervisor-server.key" \
  -tls-ca="$host_dir/certs/supervisor-client-ca.crt" \
  >"$host_dir/logs/supervisor.log" 2>&1 </dev/null &
echo $! > "$host_dir/run/supervisor.pid"

cat > "$local_env" <<EOF
SISRC_SANDBOX_SUPERVISOR_URL=https://127.0.0.1:8791
SISRC_SANDBOX_SUPERVISOR_TLS_CERT=$host_dir/certs/control-plane-client.crt
SISRC_SANDBOX_SUPERVISOR_TLS_KEY=$host_dir/certs/control-plane-client.key
SISRC_SANDBOX_SUPERVISOR_TLS_CA=$host_dir/certs/supervisor-client-ca.crt
SISRC_SANDBOX_EGRESS_POLICY_TOKEN_FILE=$host_dir/secrets/policy.token
SISRC_SANDBOX_TASK_GATEWAY=172.28.0.1
EOF
chmod 600 "$local_env"

echo "[local] 验证 Supervisor mTLS 就绪..."
for _ in $(seq 1 15); do
  if curl -fsS --cacert "$host_dir/certs/supervisor-client-ca.crt" \
      --cert "$host_dir/certs/control-plane-client.crt" \
      --key "$host_dir/certs/control-plane-client.key" \
      https://127.0.0.1:8791/health >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
curl -fsS \
  --cacert "$host_dir/certs/supervisor-client-ca.crt" \
  --cert "$host_dir/certs/control-plane-client.crt" \
  --key "$host_dir/certs/control-plane-client.key" \
  https://127.0.0.1:8791/health
echo ""
echo "[local] 完成。现在重启宿主机上的 SISRC：bin/run-sisrc.sh --stop && bin/run-sisrc.sh"
echo "[local] 启动脚本会自动读取 $local_env 并启用容器隔离。"
