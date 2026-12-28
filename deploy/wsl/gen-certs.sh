#!/usr/bin/env bash
# Generate/check the mTLS certificate chain and shared internal token for the
# SISRC WSL/Docker sandbox stack. Idempotent: valid materials are preserved;
# invalid/expired materials are rotated into a timestamped backup.
set -euo pipefail

mode=--ensure
if [[ "${1:-}" == --check || "${1:-}" == --ensure || "${1:-}" == --force ]]; then
  mode="$1"
  shift
fi
base_dir="${1:-/opt/sisrc-sandbox}"
if [[ "$base_dir" != /* || "$base_dir" == "/" ]]; then
  echo "用法: $0 [--check|--ensure] <WSL 内绝对路径，例如 /opt/sisrc-sandbox>" >&2
  exit 2
fi
command -v openssl >/dev/null 2>&1 || { echo "缺少 openssl" >&2; exit 1; }

cert_dir="$base_dir/certs"
secret_dir="$base_dir/secrets"
mkdir -p "$cert_dir" "$secret_dir" "$base_dir/shared"

matches_key() {
  local cert=$1 key=$2 cert_public key_public
  cert_public=$(openssl x509 -in "$cert" -pubkey -noout 2>/dev/null \
    | openssl pkey -pubin -outform DER 2>/dev/null \
    | openssl dgst -sha256 2>/dev/null) || return 1
  key_public=$(openssl pkey -in "$key" -pubout -outform DER 2>/dev/null \
    | openssl dgst -sha256 2>/dev/null) || return 1
  [[ "$cert_public" == "$key_public" ]]
}

valid_materials() {
  [[ -s "$cert_dir/internal-ca.crt" && -s "$cert_dir/supervisor-client-ca.crt" && -s "$cert_dir/policy-client-ca.crt" ]] || return 1
  [[ -s "$cert_dir/supervisor-server.crt" && -s "$cert_dir/control-plane-client.crt" && -s "$cert_dir/egress-policy-client.crt" ]] || return 1
  [[ -s "$secret_dir/policy.token" ]] || return 1
  for c in "$cert_dir"/*.crt; do
    openssl x509 -in "$c" -noout -checkend 0 >/dev/null 2>&1 || return 1
  done
  for pair in "supervisor-server:supervisor-client-ca" "control-plane-client:supervisor-client-ca" "egress-policy-client:policy-client-ca"; do
    local name=${pair%%:*} ca=${pair##*:}
    matches_key "$cert_dir/$name.crt" "$cert_dir/$name.key" || return 1
    openssl verify -CAfile "$cert_dir/$ca.crt" "$cert_dir/$name.crt" >/dev/null 2>&1 || return 1
  done
  [[ "$(stat -c '%a' "$secret_dir/policy.token" 2>/dev/null || echo 644)" == "600" ]] || return 1
  return 0
}

if [[ "$mode" != "--force" ]] && valid_materials; then
  echo "[sandbox-certs] 现有证书与令牌有效，保持不变：$base_dir"
  exit 0
fi
if [[ "$mode" == "--check" ]]; then
  echo "[sandbox-certs] 证书或令牌缺失/过期/不匹配，需要执行 --ensure 轮换" >&2
  exit 1
fi

backup_dir="$base_dir/certs-backup-$(date -u +%Y%m%dT%H%M%SZ)"
if [[ -d "$cert_dir" || -d "$secret_dir" ]]; then
  mkdir -p "$backup_dir"
  [[ -d "$cert_dir" ]] && cp -a "$cert_dir" "$backup_dir/certs"
  [[ -d "$secret_dir" ]] && cp -a "$secret_dir" "$backup_dir/secrets"
  echo "[sandbox-certs] 已备份旧材料到 $backup_dir"
  rm -rf "$cert_dir" "$secret_dir"
fi
# Recreate after the backup branch removed old materials (and also covers the
# first run, where the top-level mkdir just made empty dirs that got backed up).
mkdir -p "$cert_dir" "$secret_dir" "$base_dir/shared"

echo "[sandbox-certs] 生成 mTLS 材料：$base_dir"
umask 077

make_ca() {
  local name=$1
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
    -keyout "$cert_dir/$name.key" -out "$cert_dir/$name.crt" \
    -subj "/CN=$name/O=SISRC-Sandbox" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
}

make_leaf() {
  local name=$1 cn=$2 ca=$3 san=$4
  local ext_file
  ext_file=$(mktemp)
  printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=%s\n' "$san" > "$ext_file"
  openssl req -newkey rsa:2048 -nodes -keyout "$cert_dir/$name.key" -out "$cert_dir/$name.csr" \
    -subj "/CN=$cn/O=SISRC-Sandbox" 2>/dev/null
  openssl x509 -req -in "$cert_dir/$name.csr" \
    -CA "$cert_dir/$ca.crt" -CAkey "$cert_dir/$ca.key" -CAcreateserial \
    -out "$cert_dir/$name.crt" -days 825 -extfile "$ext_file" 2>/dev/null
  rm -f "$cert_dir/$name.csr" "$ext_file"
}

make_ca internal-ca
make_ca supervisor-client-ca
make_ca policy-client-ca
make_leaf supervisor-server "sandbox-supervisor" supervisor-client-ca "DNS:sandbox-supervisor,DNS:localhost,IP:172.30.0.4,IP:127.0.0.1"
make_leaf control-plane-client "sisrc-control-plane" supervisor-client-ca "DNS:sisrc-control-plane"
make_leaf policy-server "sisrc" policy-client-ca "DNS:sisrc,IP:172.30.0.3"
make_leaf egress-policy-client "sisrc-sandbox-egress" policy-client-ca "DNS:sisrc-sandbox-egress"

openssl rand -hex 32 > "$secret_dir/policy.token"

chmod 600 "$cert_dir"/*.key "$secret_dir/policy.token"
chmod 644 "$cert_dir"/*.crt
chmod 700 "$cert_dir" "$secret_dir"

if [[ "$(id -u)" -eq 0 ]]; then
  # Best-effort: drvfs/NTFS mounts (e.g. /mnt/e) reject chown, while ext4 host
  # dirs (/opt/sisrc-sandbox) accept it. A failed chown must not abort issuance.
  chown -R 65532:65532 "$cert_dir" "$secret_dir" "$base_dir/shared" 2>/dev/null || true
fi
echo "[sandbox-certs] 完成：证书 $cert_dir，令牌 $secret_dir/policy.token"
