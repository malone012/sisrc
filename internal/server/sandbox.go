package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dukeimp/sisrc/internal/agent"
	"github.com/dukeimp/sisrc/internal/db"
	"github.com/dukeimp/sisrc/internal/honeypotrules"
	"github.com/dukeimp/sisrc/internal/sandbox"
)

// registerSandboxRoutes wires ARTEX-Pro's sandbox isolation and target-side
// honeypot identification/avoidance endpoints, and installs the egress reporter.
func (s *Server) registerSandboxRoutes(mux *http.ServeMux) {
	s.installContainerSandboxProvider()
	if s != nil && s.m != nil && s.m.pg != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		if err := s.m.pg.EnsureSandboxSchema(ctx); err != nil {
			log.Printf("[sandbox] apply PostgreSQL schema: %v", err)
		}
		cancel()
		agent.SetSandboxHoneypotCallback(func(ctx context.Context, report agent.HoneypotSignalReport) error {
			_, err := s.m.pg.ReportSandboxHoneypot(ctx, db.SandboxHoneypotReport{
				TaskID: report.TaskID, IntentID: report.IntentID, TargetURL: report.TargetURL,
				Signal: report.Signal, Confidence: report.Confidence, RuleID: report.RuleID, Evidence: report.Evidence,
			})
			return err
		})
	}
	mux.HandleFunc("GET /api/sandbox/policy", s.sandboxGetPolicy)
	mux.HandleFunc("PUT /api/sandbox/policy", s.sandboxPutPolicy)
	mux.HandleFunc("GET /api/sandbox/status", s.sandboxTaskStatus)
	mux.HandleFunc("GET /api/sandbox/rules", s.sandboxRules)
	mux.HandleFunc("GET /api/sandbox/honeypot/endpoints", s.sandboxListEndpoints)
	mux.HandleFunc("POST /api/sandbox/honeypot/endpoints/review", s.sandboxReviewEndpoint)
	mux.HandleFunc("POST /api/sandbox/honeypot/report", s.sandboxReportClue)
	s.registerSandboxInternalRoutes(mux)
}

func (s *Server) sandboxGlobalPolicy(ctx context.Context) (sandbox.Policy, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return sandbox.DefaultPolicy(), nil
	}
	raw, ok, err := s.m.pg.SandboxPolicySetting(ctx)
	if err != nil {
		return sandbox.Policy{}, err
	}
	if !ok || strings.TrimSpace(raw) == "" {
		return sandbox.DefaultPolicy(), nil
	}
	return sandbox.ParsePolicy(raw)
}

func (s *Server) sandboxHealth(ctx context.Context, policy sandbox.Policy) sandbox.Health {
	observerReady := s != nil && s.honeypotObserver() != nil
	h := sandboxHealthWithRuntime(ctx, policy, observerReady)
	// On a Linux/WSL host with Docker, bootstrap the container isolation
	// runtime automatically on first health check / task creation.
	if h.DockerAvailable && !h.ContainerIsolation && sandboxRuntimeCfg().SupervisorURL == "" {
		s.StartContainerRuntimeBootstrap(context.WithoutCancel(ctx))
	}
	return h
}

func (s *Server) sandboxGetPolicy(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	policy, err := s.sandboxGlobalPolicy(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取沙箱策略失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"policy":     policy,
		"health":     s.sandboxHealth(r.Context(), policy),
		"rule_count": honeypotrules.Count(),
	})
}

func (s *Server) sandboxPutPolicy(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var policy sandbox.Policy
	if err := decode(r, &policy); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if err := policy.Validate(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := pg.SetSandboxPolicySetting(r.Context(), policy.JSON()); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存沙箱策略失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"policy":     policy,
		"health":     s.sandboxHealth(r.Context(), policy),
		"rule_count": honeypotrules.Count(),
	})
}

// resolveCreateTaskSandbox enforces ARTEX-Pro's create-time health gate and
// freezes the effective policy on the task row. Changing the global switch
// never changes existing tasks.
func (s *Server) resolveCreateTaskSandbox(ctx context.Context, requested *bool) (bool, string, error) {
	policy, err := s.sandboxGlobalPolicy(ctx)
	if err != nil {
		return false, "", err
	}
	if !policy.Enabled {
		if requested != nil && *requested {
			return false, "", errors.New("沙箱隔离总开关已关闭，不能为单个任务开启")
		}
		return false, policy.JSON(), nil
	}
	if requested != nil && !*requested {
		return false, policy.JSON(), nil
	}
	if policy.RequireHealthCheck {
		health := s.sandboxHealth(ctx, policy)
		if !health.Ready() {
			return false, "", errors.New("沙箱隔离健康检查未通过，拒绝创建需要隔离的任务；请检查出口闸门、蜜罐规则与被动观测器")
		}
	}
	return true, policy.JSON(), nil
}

type sandboxTaskStatusResponse struct {
	TaskID    string         `json:"task_id"`
	Isolation bool           `json:"isolation"`
	Policy    sandbox.Policy `json:"policy"`
	Summary   map[string]any `json:"summary"`
	RuleCount int            `json:"rule_count"`
}

func (s *Server) sandboxTaskStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, err := parseSandboxTaskID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	policy, enabled, err := pg.TaskSandboxPolicy(r.Context(), taskID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "任务不存在或无法读取沙箱策略")
		return
	}
	summary, err := pg.SandboxHoneypotSummary(r.Context(), taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "统计蜜罐端点失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sandboxTaskStatusResponse{
		TaskID: strconv.FormatInt(taskID, 10), Isolation: enabled, Policy: policy,
		Summary: summary, RuleCount: honeypotrules.Count(),
	})
}

func parseSandboxTaskID(r *http.Request) (int64, error) {
	raw := strings.TrimSpace(r.URL.Query().Get("task_id"))
	if raw == "" {
		return 0, errors.New("task_id 不能为空")
	}
	canonical, ok := canonicalTaskID(raw)
	if !ok {
		return 0, errors.New("task_id 必须是有效的 SISRC 任务 ID")
	}
	id, err := strconv.ParseInt(canonical, 10, 64)
	if err != nil || id <= 0 {
		return 0, errors.New("task_id 必须是有效的 SISRC 任务 ID")
	}
	return id, nil
}

func (s *Server) sandboxRules(w http.ResponseWriter, r *http.Request) {
	rule, matched := honeypotrules.MatchURL(strings.TrimSpace(r.URL.Query().Get("url")))
	writeJSON(w, http.StatusOK, map[string]any{
		"count":   honeypotrules.Count(),
		"matched": matched,
		"rule":    rule,
	})
}

func (s *Server) sandboxListEndpoints(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, err := parseSandboxTaskID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	switch status {
	case "", sandbox.StatusPending, sandbox.StatusIsolated, sandbox.StatusAvoided, sandbox.StatusDismissed:
	default:
		writeErr(w, http.StatusBadRequest, "status 无效")
		return
	}
	items, total, err := pg.ListSandboxHoneypotEndpoints(r.Context(), taskID, status,
		atoiDefault(r.URL.Query().Get("limit"), 50), atoiDefault(r.URL.Query().Get("offset"), 0))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取蜜罐端点失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total})
}

type sandboxEndpointReviewReq struct {
	TaskID      string `json:"task_id"`
	EndpointKey string `json:"endpoint_key"`
	Action      string `json:"action"`
	Note        string `json:"note"`
}

func (s *Server) sandboxReviewEndpoint(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req sandboxEndpointReviewReq
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	taskText, ok := canonicalTaskID(req.TaskID)
	if !ok {
		writeErr(w, http.StatusBadRequest, "task_id 无效")
		return
	}
	id, err := strconv.ParseInt(taskText, 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "task_id 无效")
		return
	}
	key := strings.TrimSpace(req.EndpointKey)
	if key != "" {
		if ep, parseErr := sandbox.ParseEndpoint(key); parseErr == nil {
			key = ep.Key()
		}
	}
	updated, err := pg.ReviewSandboxHoneypotEndpoint(r.Context(), id, key, req.Action, req.Note)
	if errors.Is(err, db.ErrSandboxHoneypotEndpointNotFound) {
		writeErr(w, http.StatusNotFound, "蜜罐端点记录不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if observer := s.honeypotObserver(); observer != nil {
		observer.Invalidate()
	}
	writeJSON(w, http.StatusOK, map[string]any{"endpoint": updated})
}

type sandboxReportClueReq struct {
	TaskID     string         `json:"task_id"`
	IntentID   string         `json:"intent_id,omitempty"`
	TargetURL  string         `json:"target_url"`
	Signal     string         `json:"signal"`
	Confidence string         `json:"confidence"`
	RuleID     string         `json:"rule_id,omitempty"`
	Evidence   map[string]any `json:"evidence,omitempty"`
}

func (s *Server) sandboxReportClue(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req sandboxReportClueReq
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	taskText, ok := canonicalTaskID(req.TaskID)
	if !ok {
		writeErr(w, http.StatusBadRequest, "task_id 无效")
		return
	}
	taskID, err := strconv.ParseInt(taskText, 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "task_id 无效")
		return
	}
	var intentID int64
	if text := strings.TrimSpace(req.IntentID); text != "" {
		intentID, err = strconv.ParseInt(text, 10, 64)
		if err != nil || intentID <= 0 {
			writeErr(w, http.StatusBadRequest, "intent_id 无效")
			return
		}
	}
	if req.Confidence != sandbox.ConfidenceHigh && req.Confidence != sandbox.ConfidenceMedium && req.Confidence != sandbox.ConfidenceLow {
		writeErr(w, http.StatusBadRequest, "confidence 只能是 high / medium / low")
		return
	}
	switch req.Signal {
	case "deception_fingerprint", "interaction_trap", "malicious_file_delivery", "honeypot_rule":
	default:
		writeErr(w, http.StatusBadRequest, "signal 必须是已定义的固定线索")
		return
	}
	decision, err := pg.ReportSandboxHoneypot(r.Context(), db.SandboxHoneypotReport{
		TaskID: taskID, IntentID: intentID, TargetURL: req.TargetURL, Signal: req.Signal,
		Confidence: req.Confidence, RuleID: req.RuleID, Evidence: req.Evidence,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("蜜罐线索处置失败: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"decision": decision})
}
