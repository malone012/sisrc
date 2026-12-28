// Package sandbox implements ARTEX-Pro's "sandbox isolation and honeypot
// identification/avoidance" policy layer for SISRC.
//
// Deployment has two modes:
//   - WSL/Docker sandbox stack (deploy/wsl/start.sh): control plane, egress
//     gateway and mTLS Sandbox Supervisor run as hardened containers, and every
//     isolated agent run gets a disposable Runner container on sisrc_task_pool.
//   - native single-binary fallback: no Supervisor is configured, so only the
//     task-scoped egress gate is available and shell commands stay on the host.
//
// In both modes the policy layer provides:
//   - a default-on isolation policy that is frozen per task at creation time;
//   - a readiness gate that rejects isolated tasks when required runtime
//     boundaries are unavailable;
//   - bounded HTTP honeypot clue detection and confidence-based handling;
//   - precise endpoint avoidance rules plus associated intent blocking in one
//     database transaction.
package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/dukeimp/sisrc/internal/honeypotrules"
)

const (
	PolicySettingKey = "sandbox.isolation_policy"

	// Confidence levels returned by the fixed HTTP clue classifier.
	ConfidenceHigh   = "high"
	ConfidenceMedium = "medium"
	ConfidenceLow    = "low"

	// Handling actions matching ARTEX-Pro's confidence-based disposition.
	ActionIsolate = "isolate" // high-confidence fixed clue -> precise avoidance
	ActionReview  = "review"  // medium/low clue -> review only, never auto-avoid

	// Endpoint status labels displayed in task overview.
	StatusIsolated  = "isolated"
	StatusAvoided   = "avoided"
	StatusPending   = "pending"
	StatusDismissed = "dismissed"
)

// Policy is the global "沙箱隔离与蜜罐捕获对抗" configuration. Changing it only
// affects tasks created afterwards; each task snapshots its own policy.
type Policy struct {
	Enabled            bool  `json:"enabled"`
	HoneypotAvoidance  bool  `json:"honeypot_avoidance"`
	RequireHealthCheck bool  `json:"require_health_check"`
	ReadOnlyRootFS     bool  `json:"read_only_rootfs"`
	NonRoot            bool  `json:"non_root"`
	CPU                int   `json:"cpu"`
	MemoryMiB          int   `json:"memory_mib"`
	PidsLimit          int   `json:"pids_limit"`
	EvidenceBytes      int64 `json:"evidence_bytes"`
	EvidenceFiles      int   `json:"evidence_files"`
}

// DefaultPolicy mirrors ARTEX-Pro v0.3.21 defaults: isolation on, 1 logical
// CPU, 1 GiB memory, 256 processes/threads, 2 GiB evidence, 256 files,
// read-only rootfs and non-root Worker Runner.
func DefaultPolicy() Policy {
	return Policy{
		Enabled:            true,
		HoneypotAvoidance:  true,
		RequireHealthCheck: true,
		ReadOnlyRootFS:     true,
		NonRoot:            true,
		CPU:                1,
		MemoryMiB:          1024,
		PidsLimit:          256,
		EvidenceBytes:      2 << 30,
		EvidenceFiles:      256,
	}
}

func (p Policy) Validate() error {
	if p.CPU < 1 || p.CPU > 64 {
		return errors.New("CPU 须在 1–64 之间")
	}
	if p.MemoryMiB < 128 || p.MemoryMiB > 65536 {
		return errors.New("内存须在 128–65536 MiB 之间")
	}
	if p.PidsLimit < 16 || p.PidsLimit > 8192 {
		return errors.New("进程/线程上限须在 16–8192 之间")
	}
	if p.EvidenceBytes < 1<<20 || p.EvidenceBytes > 64<<30 {
		return errors.New("单任务证据总量须在 1 MiB–64 GiB 之间")
	}
	if p.EvidenceFiles < 1 || p.EvidenceFiles > 10000 {
		return errors.New("单任务证据文件数须在 1–10000 之间")
	}
	return nil
}

func (p Policy) JSON() string {
	raw, err := json.Marshal(p)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

func ParsePolicy(raw string) (Policy, error) {
	p := DefaultPolicy()
	if strings.TrimSpace(raw) == "" {
		return p, nil
	}
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return Policy{}, fmt.Errorf("沙箱策略格式错误: %w", err)
	}
	if err := p.Validate(); err != nil {
		return Policy{}, err
	}
	return p, nil
}

// Health reports the readiness of SISRC's isolation boundaries. All checks must
// be true before an isolated task can be created when RequireHealthCheck is on.
type Health struct {
	EgressGate         bool   `json:"egress_gate"`
	HoneypotRules      bool   `json:"honeypot_rules"`
	PassiveObserver    bool   `json:"passive_observer"`
	InterceptEngine    bool   `json:"intercept_engine"`
	DockerAvailable    bool   `json:"docker_available"`
	SupervisorReady    bool   `json:"supervisor_ready"`
	SupervisorRequired bool   `json:"supervisor_required"`
	ContainerIsolation bool   `json:"container_isolation"`
	RuleCount          int    `json:"rule_count"`
	Runtime            string `json:"runtime"`
	ReadOnlyRootFS     bool   `json:"read_only_rootfs"`
	NonRoot            bool   `json:"non_root"`
}

func (h Health) Ready() bool {
	if h.SupervisorRequired && !h.SupervisorReady {
		return false
	}
	return h.EgressGate && h.HoneypotRules && h.PassiveObserver && h.InterceptEngine && h.RuleCount > 0
}

// HealthWithDefaults builds a health snapshot for a given policy.
func HealthWithDefaults(p Policy, observerReady bool) Health {
	return Health{
		EgressGate:      true,
		HoneypotRules:   honeypotrules.Count() > 0,
		PassiveObserver: observerReady,
		InterceptEngine: true,
		SupervisorReady: false, // no container supervisor attached by default
		RuleCount:       honeypotrules.Count(),
		Runtime:         "sisrc-task-egress",
		ReadOnlyRootFS:  p.ReadOnlyRootFS,
		NonRoot:         p.NonRoot,
	}
}

// Endpoint identifies one precise service endpoint (scheme + host + port).
type Endpoint struct {
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Scheme string `json:"scheme"`
}

// Key returns a stable normalized endpoint key.
func (e Endpoint) Key() string {
	return strings.ToLower(e.Scheme) + "://" + net.JoinHostPort(strings.ToLower(strings.TrimSuffix(e.Host, ".")), strconv.Itoa(e.Port))
}

// URL returns the canonical endpoint URL.
func (e Endpoint) URL() string {
	return e.Key()
}

// ParseEndpoint validates and normalizes a target HTTP(S) endpoint. It returns
// an error when a precise URL/domain/IP rule cannot be generated, so callers
// can roll back the whole disposition transaction.
func ParseEndpoint(raw string) (Endpoint, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Endpoint{}, errors.New("端点不能为空")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return Endpoint{}, errors.New("无法生成精确端点规则：无效的 URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return Endpoint{}, errors.New("无法生成精确端点规则：仅支持 http/https")
	}
	host := strings.ToLower(strings.TrimSuffix(strings.Trim(u.Hostname(), "[]"), "."))
	if !validHost(host) {
		return Endpoint{}, errors.New("无法生成精确端点规则：无效主机名或 IP")
	}
	port := 80
	if scheme == "https" {
		port = 443
	}
	if text := u.Port(); text != "" {
		port, err = strconv.Atoi(text)
		if err != nil || port < 1 || port > 65535 {
			return Endpoint{}, errors.New("无法生成精确端点规则：无效端口")
		}
	}
	return Endpoint{Host: host, Port: port, Scheme: scheme}, nil
}

func validHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, char := range label {
			if !(char >= 'a' && char <= 'z') && !(char >= '0' && char <= '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

// ExactRule returns a task_intercept_rules-compatible exact_url rule targeting
// only this scheme+host+port, never an entire unrelated host or subnet.
func ExactRule(e Endpoint) (kind, pattern string, err error) {
	if !validHost(e.Host) || e.Port < 1 || e.Port > 65535 {
		return "", "", errors.New("无法生成精确端点规则")
	}
	scheme := strings.ToLower(e.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", errors.New("无法生成精确端点规则：仅支持 http/https")
	}
	return "exact_url", scheme + "://" + net.JoinHostPort(e.Host, strconv.Itoa(e.Port)), nil
}

// ActionForConfidence implements ARTEX-Pro's confidence-based disposition:
// high-confidence fixed clues auto-avoid the exact endpoint; medium/low clues
// only produce a pending review record. WAF, rate limiting and ordinary errors
// never produce a high-confidence honeypot clue.
func ActionForConfidence(confidence string) string {
	if confidence == ConfidenceHigh {
		return ActionIsolate
	}
	return ActionReview
}

// LocalDockerReady reports whether a local Docker daemon is reachable from the
// current process (e.g. SISRC running directly inside WSL Kali with Docker
// installed). It does not imply a Supervisor is configured; it only advertises
// the container backend to the health view.
func LocalDockerReady() bool {
	if _, err := os.Stat("/var/run/docker.sock"); err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := exec.CommandContext(ctx, "docker", "info", "--format", "{{.ServerVersion}}").Run()
	return err == nil
}
