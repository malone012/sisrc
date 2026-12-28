package server

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/dukeimp/sisrc/internal/sandbox"
)

// Container runtime auto-bootstrap: when SISRC runs directly on a Linux/WSL
// host with Docker available (e.g. WSL Kali), it automatically prepares the
// mTLS materials, Runner image and Supervisor/egress containers on demand.
// No manual script invocation is required.

var (
	autoRuntimeMu      sync.Mutex
	autoRuntimeRunning bool
	autoRuntimeReady   bool
	autoRuntimeErr     error
)

// EnsureContainerRuntime brings up the local Docker sandbox runtime if the
// host has Docker and no external Supervisor is configured. It is idempotent
// and safe to call from startup, task creation and health checks.
func (s *Server) EnsureContainerRuntime(ctx context.Context) bool {
	if s == nil || s.m == nil || s.m.pg == nil {
		return false
	}
	if runtime.GOOS != "linux" {
		return false
	}
	cfg := sandboxRuntimeCfg()
	if cfg.SupervisorURL != "" {
		return checkSupervisorReady(ctx, cfg)
	}
	autoRuntimeMu.Lock()
	if autoRuntimeReady {
		autoRuntimeMu.Unlock()
		return true
	}
	if autoRuntimeRunning {
		autoRuntimeMu.Unlock()
		return false
	}
	autoRuntimeRunning = true
	autoRuntimeMu.Unlock()

	defer func() {
		autoRuntimeMu.Lock()
		autoRuntimeRunning = false
		autoRuntimeMu.Unlock()
	}()

	if !sandbox.LocalDockerReady() {
		return false
	}
	// The sandbox runtime is now deployed as the full container stack
	// (deploy/wsl/start.sh: control plane + egress + Supervisor containers,
	// ARTEX-Pro layout). Never spawn a native Supervisor from inside a running
	// control plane: it would race the compose stack for the same ports.
	_ = ctx
	log.Printf("[sandbox-autostart] 检测到本机 Docker，但容器隔离需使用完整容器栈：请在 WSL 内执行 bash deploy/wsl/start.sh")
	return false
}

func goArch() string {
	switch runtime.GOARCH {
	case "arm64":
		return "arm64"
	default:
		return "amd64"
	}
}

func readTokenFileString(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func findSandboxProjectRoot(dataDir string) (string, error) {
	dir := dataDir
	for i := 0; i < 6; i++ {
		candidate := filepath.Join(dir, "deploy", "wsl", "docker-compose.runtime.yml")
		if _, err := os.Stat(candidate); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	if wd, err := os.Getwd(); err == nil {
		if _, err := os.Stat(filepath.Join(wd, "deploy", "wsl", "docker-compose.runtime.yml")); err == nil {
			return wd, nil
		}
	}
	return "", fmt.Errorf("cannot locate deploy/wsl/docker-compose.runtime.yml from data dir %q", dataDir)
}

// StartContainerRuntimeBootstrap launches the idempotent auto-bootstrap in the
// background so startup is never blocked by image builds.
func (s *Server) StartContainerRuntimeBootstrap(ctx context.Context) {
	go s.EnsureContainerRuntime(ctx)
}

func autoRuntimeReadyNow() bool {
	autoRuntimeMu.Lock()
	defer autoRuntimeMu.Unlock()
	return autoRuntimeReady
}

// localComposeCommand prefers the Docker Compose v2 plugin (`docker compose`)
// and falls back to the standalone v1 binary (`docker-compose`) that older
// Debian/Kali packages install.
func localComposeCommand() (string, []string) {
	if err := exec.Command("docker", "compose", "version").Run(); err == nil {
		return "docker", []string{"compose"}
	}
	if path, err := exec.LookPath("docker-compose"); err == nil && path != "" {
		return path, nil
	}
	return "docker", []string{"compose"}
}

// ensureEnvKeys adds KEY=VALUE lines for keys that are missing from a dotenv
// file so upgraded deployments pick up new sandbox settings without clobbering
// user edits. Errors are non-fatal for the caller.
func ensureEnvKeys(path string, kv map[string]string) error {
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines := strings.Split(string(raw), "\n")
	present := map[string]bool{}
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if i := strings.Index(trimmed, "="); i > 0 {
			present[strings.TrimSpace(trimmed[:i])] = true
		}
	}
	changed := false
	for key, value := range kv {
		if value == "" || present[key] {
			continue
		}
		lines = append(lines, key+"="+value)
		changed = true
	}
	if !changed {
		return nil
	}
	content := strings.TrimRight(strings.Join(lines, "\n"), "\n") + "\n"
	return os.WriteFile(path, []byte(content), 0o600)
}

// resolveSandboxHostDir picks the host directory for Supervisor certificates,
// snapshots and skills. Priority: process env > existing deploy/wsl/.env value
// > /opt/sisrc-sandbox (WSL ext4, where chown/permissions behave for Docker).
// It deliberately avoids s.dataDir when that lives on drvfs/NTFS (e.g.
// /mnt/e), where chown fails and Docker bind-mount permissions are awkward.
func resolveSandboxHostDir(dataDir string) string {
	if env := strings.TrimSpace(os.Getenv("SISRC_SANDBOX_HOST_DIR")); env != "" {
		return env
	}
	if root, err := findSandboxProjectRoot(dataDir); err == nil {
		if raw, err := os.ReadFile(filepath.Join(root, "deploy", "wsl", ".env")); err == nil {
			for _, line := range strings.Split(string(raw), "\n") {
				line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
				if strings.HasPrefix(line, "SISRC_SANDBOX_HOST_DIR=") {
					if v := strings.TrimSpace(strings.TrimPrefix(line, "SISRC_SANDBOX_HOST_DIR=")); v != "" {
						return v
					}
				}
			}
		}
	}
	return "/opt/sisrc-sandbox"
}

// overwriteEnvKey sets KEY=VALUE in a dotenv file, replacing an existing line
// or appending when missing. Non-fatal for callers.
func overwriteEnvKey(path, key, value string) error {
	if path == "" || value == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	prefix := key + "="
	replaced := false
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), prefix) {
			lines[i] = prefix + value
			replaced = true
			break
		}
	}
	if !replaced {
		lines = append(lines, prefix+value)
	}
	content := strings.TrimRight(strings.Join(lines, "\n"), "\n") + "\n"
	return os.WriteFile(path, []byte(content), 0o600)
}

// selectRunnerBaseImage returns the first pullable Debian base image: an
// explicit SISRC_RUNNER_BASE_IMAGE, known registry mirrors (Docker Hub is
// unreachable on some networks), then the canonical name. Each probe is bounded
// so a blackholed registry cannot hang bootstrap.
func selectRunnerBaseImage(ctx context.Context) (string, error) {
	if v := strings.TrimSpace(os.Getenv("SISRC_RUNNER_BASE_IMAGE")); v != "" {
		return v, nil
	}
	candidates := []string{
		"docker.m.daocloud.io/library/debian:bookworm-slim",
		"docker.1ms.run/library/debian:bookworm-slim",
		"debian:bookworm-slim",
	}
	var lastErr string
	for _, image := range candidates {
		pctx, cancel := context.WithTimeout(ctx, 45*time.Second)
		cmd := exec.CommandContext(pctx, "docker", "pull", image)
		out, err := cmd.CombinedOutput()
		cancel()
		if err == nil {
			return image, nil
		}
		lastErr = strings.TrimSpace(string(out))
		log.Printf("[sandbox-autostart] pull %s failed: %v %s", image, err, lastErr)
	}
	return "", fmt.Errorf("无法拉取 Debian 基础镜像（请配置 Docker registry-mirrors/代理，或设置 SISRC_RUNNER_BASE_IMAGE）；最后错误: %s", lastErr)
}
