package agent

import (
	"os"
	"path/filepath"
	"sync"
)

// proxyShimPath is a per-user generated BASH_ENV script that wraps curl/wget so
// explicit --noproxy / --no-proxy flags (or an accidental direct client call)
// still go through the recording proxy. Bash sources $BASH_ENV for every
// non-interactive `bash -c` invocation, so every Bash tool command - including
// nested bash calls - picks the functions up.
var (
	proxyShimOnce sync.Once
	proxyShimFile string
)

const proxyShimSource = `# SISRC recording-proxy shim (auto-generated; do not edit)
if [ -n "${SISRC_RECORD_PROXY:-}" ]; then
  curl() {
    local args=() skip=0 a ca=()
    for a in "$@"; do
      if [ "$skip" -eq 1 ]; then skip=0; continue; fi
      case "$a" in
        --noproxy) skip=1 ;;
        --noproxy=*) ;;
        --proxy|--preproxy|-x) skip=1 ;;
        --proxy=*|--preproxy=*) ;;
        -x?*) ;;
        *) args+=("$a") ;;
      esac
    done
    if [ -n "${SISRC_RECORD_CA:-}" ]; then ca=(--cacert "$SISRC_RECORD_CA"); fi
    command curl --proxy "$SISRC_RECORD_PROXY" "${ca[@]}" "${args[@]}"
  }
  wget() {
    local args=() skip=0 a
    for a in "$@"; do
      if [ "$skip" -eq 1 ]; then skip=0; continue; fi
      case "$a" in
        --no-proxy) ;;
        -e|--execute) skip=1 ;;
        --execute=use_proxy=off|--execute=use_proxy=on) ;;
        *) args+=("$a") ;;
      esac
    done
    command wget "${args[@]}"
  }
fi
`

// ensureProxyShim writes the shim once per process and returns its path.
func ensureProxyShim() string {
	proxyShimOnce.Do(func() {
		path := filepath.Join(os.TempDir(), "sisrc-recording-proxy-shim.sh")
		if err := os.WriteFile(path, []byte(proxyShimSource), 0o600); err != nil {
			return
		}
		proxyShimFile = path
	})
	return proxyShimFile
}
