package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/dukeimp/sisrc/internal/db"
	"github.com/dukeimp/sisrc/internal/honeypotrules"
	"github.com/dukeimp/sisrc/internal/sandbox"
	"github.com/dukeimp/sisrc/internal/sandboxruntime"
)

// SandboxRuntimeConfig connects the control plane to the WSL/Docker runtime.
type SandboxRuntimeConfig struct {
	PolicyToken       string
	SupervisorURL     string
	SupervisorTLSCert string
	SupervisorTLSKey  string
	SupervisorTLSCA   string
}

var (
	sandboxRuntimeMu sync.RWMutex
	sandboxRuntime   SandboxRuntimeConfig
)

// SetSandboxRuntimeConfig installs the WSL/Docker runtime settings.
func SetSandboxRuntimeConfig(cfg SandboxRuntimeConfig) {
	sandboxRuntimeMu.Lock()
	sandboxRuntime = cfg
	sandboxRuntimeMu.Unlock()
}

func sandboxRuntimeCfg() SandboxRuntimeConfig {
	sandboxRuntimeMu.RLock()
	defer sandboxRuntimeMu.RUnlock()
	return sandboxRuntime
}

func sandboxInternalToken() string { return sandboxRuntimeCfg().PolicyToken }

// registerSandboxInternalRoutes exposes the minimal mTLS/token-authenticated
// endpoints consumed by the WSL egress gateway.
func (s *Server) registerSandboxInternalRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/internal/sandbox-egress/policy", s.sandboxEgressPolicy)
	mux.HandleFunc("POST /api/internal/sandbox-egress/report", s.sandboxEgressReport)
}

func (s *Server) sandboxEgressPolicy(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	rows, err := pg.QueryContext(r.Context(), `SELECT DISTINCT pattern FROM task_intercept_rules
WHERE enabled AND action='block' AND kind='exact_url' AND note LIKE '[蜜罐规避]%' ORDER BY pattern`)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取精确规避规则失败: "+err.Error())
		return
	}
	defer rows.Close()
	endpoints := []string{}
	for rows.Next() {
		var pattern string
		if err := rows.Scan(&pattern); err != nil {
			writeErr(w, http.StatusInternalServerError, "读取精确规避规则失败")
			return
		}
		endpoints = append(endpoints, pattern)
	}
	if err := rows.Err(); err != nil {
		writeErr(w, http.StatusInternalServerError, "读取精确规避规则失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"avoided_endpoints": endpoints, "rule_count": honeypotrules.Count()})
}

func (s *Server) sandboxEgressReport(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var payload struct {
		TaskID     int64          `json:"task_id"`
		TargetURL  string         `json:"target_url"`
		Signal     string         `json:"signal"`
		Confidence string         `json:"confidence"`
		RuleID     string         `json:"rule_id"`
		Evidence   map[string]any `json:"evidence"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10)).Decode(&payload); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if payload.TaskID <= 0 {
		writeErr(w, http.StatusBadRequest, "task_id 无效")
		return
	}
	decision, err := pg.ReportSandboxHoneypot(r.Context(), db.SandboxHoneypotReport{
		TaskID: payload.TaskID, TargetURL: payload.TargetURL, Signal: payload.Signal,
		Confidence: payload.Confidence, RuleID: payload.RuleID, Evidence: payload.Evidence,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"decision": decision})
}

// checkSupervisorReady probes the WSL Supervisor's mTLS health endpoint when
// a Supervisor URL is configured.
func checkSupervisorReady(ctx context.Context, cfg SandboxRuntimeConfig) bool {
	if cfg.SupervisorURL == "" {
		return false
	}
	client := &http.Client{Timeout: 4 * time.Second}
	if cfg.SupervisorTLSCA != "" {
		pool := x509.NewCertPool()
		raw, err := os.ReadFile(cfg.SupervisorTLSCA)
		if err != nil || !pool.AppendCertsFromPEM(raw) {
			return false
		}
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
		if cfg.SupervisorTLSCert != "" && cfg.SupervisorTLSKey != "" {
			cert, err := tls.LoadX509KeyPair(cfg.SupervisorTLSCert, cfg.SupervisorTLSKey)
			if err != nil {
				return false
			}
			tlsCfg.Certificates = []tls.Certificate{cert}
		}
		client.Transport = &http.Transport{TLSClientConfig: tlsCfg}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(cfg.SupervisorURL, "/")+"/health", nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var health struct {
		Ready           bool   `json:"ready"`
		ProtocolVersion string `json:"protocol_version"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&health); err != nil {
		return false
	}
	return health.Ready && health.ProtocolVersion == sandboxruntime.ProtocolVersion
}

func sandboxHealthWithRuntime(ctx context.Context, policy sandbox.Policy, observerReady bool) sandbox.Health {
	h := sandbox.HealthWithDefaults(policy, observerReady)
	h.DockerAvailable = cachedLocalDockerReady()
	cfg := sandboxRuntimeCfg()
	if cfg.SupervisorURL != "" {
		h.SupervisorRequired = true
		h.SupervisorReady = checkSupervisorReady(ctx, cfg)
		h.ContainerIsolation = h.SupervisorReady
		h.Runtime = "wsl-docker-runner"
		// In the containerized (ARTEX-Pro style) deployment the control plane
		// itself runs without docker.sock/docker CLI; the Supervisor is the
		// container backend boundary, so report Docker availability from it.
		h.DockerAvailable = h.SupervisorReady
	} else if h.DockerAvailable {
		h.Runtime = "local-docker-available"
	}
	return h
}

var (
	localDockerMu    sync.Mutex
	localDockerAt    time.Time
	localDockerReady bool
)

func cachedLocalDockerReady() bool {
	localDockerMu.Lock()
	defer localDockerMu.Unlock()
	if time.Since(localDockerAt) < 5*time.Second {
		return localDockerReady
	}
	localDockerAt = time.Now()
	localDockerReady = sandbox.LocalDockerReady()
	return localDockerReady
}
