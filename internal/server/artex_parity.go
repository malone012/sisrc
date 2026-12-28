package server

import (
	"context"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/dukeimp/sisrc/internal/db"
	"github.com/dukeimp/sisrc/internal/sandbox"
)

// ---------------- A1: controlled runtime anomaly & security events ----------------

var (
	reAnomalySecret = regexp.MustCompile(`(?i)(token|secret|password|api[_-]?key|authorization|cookie)(\s*[:=]\s*)(Bearer\s+)?[^\s&"';]+`)
	reAnomalyQuery  = regexp.MustCompile(`https?://[^\s"']+\?[^\s"']+`)
)

func redactSecurityDetail(detail string) string {
	if len(detail) > 2000 {
		detail = detail[:2000]
	}
	detail = reAnomalyQuery.ReplaceAllString(detail, "[REDACTED_URL]")
	detail = reAnomalySecret.ReplaceAllString(detail, "$1$2$3[REDACTED]")
	return detail
}

type securityEventReq struct {
	TaskID   string `json:"task_id"`
	IntentID string `json:"intent_id,omitempty"`
	Category string `json:"category"`
	Severity string `json:"severity,omitempty"`
	Detail   string `json:"detail"`
	Source   string `json:"source,omitempty"`
}

func (s *Server) registerArtexParityRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/security-events", s.listSecurityEvents)
	mux.HandleFunc("POST /api/security-events", s.reportSecurityEvent)
	mux.HandleFunc("GET /api/honeypot/evaluations", s.listHoneypotEvaluations)
	mux.HandleFunc("POST /api/honeypot/evaluations", s.saveHoneypotEvaluation)
	mux.HandleFunc("GET /api/honeypot/feature-snapshots", s.listHoneypotFeatureSnapshots)
	mux.HandleFunc("GET /api/finding-candidates", s.listFindingCandidates)
	mux.HandleFunc("POST /api/finding-candidates", s.createFindingCandidate)
	mux.HandleFunc("POST /api/finding-candidates/{id}/review", s.reviewFindingCandidate)
	mux.HandleFunc("PUT /api/tasks/{id}/token-limit", s.setTaskTokenLimit)
	mux.HandleFunc("GET /api/finding-report-recoveries", s.listFindingReportRecoveries)
	mux.HandleFunc("POST /api/finding-report-recoveries", s.requestFindingReportRecovery)
	mux.HandleFunc("GET /api/tasks/{id}/todolist", s.getPlannerTodoList)
	mux.HandleFunc("PUT /api/tasks/{id}/todolist", s.putPlannerTodoList)
	mux.HandleFunc("GET /api/sandbox/occupancy", s.listSandboxOccupancy)
	mux.HandleFunc("GET /api/sandbox/runtime-config", s.getSandboxRuntimeConfig)
	mux.HandleFunc("PUT /api/sandbox/runtime-config", s.putSandboxRuntimeConfig)
	s.startReportRecoveryWorker(context.Background())
	s.StartContainerRuntimeBootstrap(context.Background())
}

func (s *Server) listSecurityEvents(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, err := parseSandboxTaskID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	items, err := pg.ListTaskSecurityEvents(r.Context(), strconv.FormatInt(taskID, 10), atoiDefault(r.URL.Query().Get("limit"), 50))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取安全事件失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) reportSecurityEvent(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req securityEventReq
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if req.Category == "" || req.TaskID == "" {
		writeErr(w, http.StatusBadRequest, "task_id 与 category 不能为空")
		return
	}
	req.Detail = redactSecurityDetail(req.Detail)
	if req.Severity == "" {
		req.Severity = "info"
	}
	if err := pg.InsertTaskSecurityEvent(r.Context(), db.TaskSecurityEvent{
		TaskID: req.TaskID, IntentID: req.IntentID, Category: req.Category,
		Severity: req.Severity, Detail: req.Detail, Source: req.Source,
	}); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	interrupted := false
	// ARTEX-Pro: controlled runtime anomaly interrupts the task's parallel agents.
	if req.Category == "controlled_runtime_anomaly" || req.Severity == "high" || req.Severity == "critical" {
		if t, ok := s.m.Task(req.TaskID); ok {
			if _, err := s.applyTaskControl(t, "pause"); err == nil {
				interrupted = true
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"recorded": true, "interrupted_agents": interrupted})
}

// ---------------- A2: honeypot LLM evaluation & learning ----------------

type honeypotEvaluationReq struct {
	TaskID           string         `json:"task_id"`
	EndpointKey      string         `json:"endpoint_key"`
	Verdict          string         `json:"verdict"`
	Confidence       float64        `json:"confidence"`
	Reason           string         `json:"reason"`
	EvidenceSnapshot map[string]any `json:"evidence_snapshot,omitempty"`
}

func (s *Server) listHoneypotEvaluations(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, err := parseSandboxTaskID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	items, err := pg.ListHoneypotLLMEvaluations(r.Context(), strconv.FormatInt(taskID, 10), atoiDefault(r.URL.Query().Get("limit"), 50))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取蜜罐评估失败: "+err.Error())
		return
	}
	suspected, confirmed, totalEval := 0, 0, 0
	for _, item := range items {
		totalEval++
		if item.Verdict == "suspected" {
			suspected++
		}
		if item.Verdict == "confirmed_honeypot" {
			confirmed++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items,
		"report_summary": map[string]any{
			"evaluated_candidates": totalEval,
			"suspected":            suspected,
			"confirmed":            confirmed,
			"basis":                "基于目标侧蜜罐 LLM 评估与精确端点处置状态；普通服务观测与 WAF/限流不构成蜜罐标记",
		},
	})
}

func (s *Server) saveHoneypotEvaluation(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req honeypotEvaluationReq
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if err := pg.SaveHoneypotLLMEvaluation(r.Context(), db.HoneypotLLMEvaluation{
		TaskID: req.TaskID, EndpointKey: req.EndpointKey, Verdict: req.Verdict,
		Confidence: req.Confidence, Reason: redactSecurityDetail(req.Reason), EvidenceSnapshot: req.EvidenceSnapshot,
	}); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// Suspected honeypot with sufficient confidence maps to an automatic precise
	// review-only clue; confirmed_honeypot isolates the exact endpoint.
	autoDisposed := false
	if req.Verdict == "confirmed_honeypot" || req.Verdict == "suspected" {
		confidence := sandbox.ConfidenceMedium
		if req.Verdict == "confirmed_honeypot" && req.Confidence >= 0.8 {
			confidence = sandbox.ConfidenceHigh
		}
		if _, err := pg.ReportSandboxHoneypot(r.Context(), db.SandboxHoneypotReport{
			TaskID: sandboxTaskIDInt64(req.TaskID), TargetURL: req.EndpointKey,
			Signal: "honeypot_llm_evaluation:" + req.Verdict, Confidence: confidence,
			Evidence: req.EvidenceSnapshot,
		}); err == nil {
			autoDisposed = true
		}
	}
	// ARTEX-Pro parity: mark associated finding titles with "疑似蜜罐" when an
	// endpoint is evaluated as suspected or confirmed honeypot.
	marked := int64(0)
	if req.Verdict == "suspected" || req.Verdict == "confirmed_honeypot" {
		if id, ok := canonicalTaskID(req.TaskID); ok {
			if res, err := pg.ExecContext(r.Context(), `UPDATE findings SET name='【疑似蜜罐】' || name
WHERE task_id=$1 AND name <> '' AND name NOT LIKE '【疑似蜜罐】%'`, id); err == nil {
				marked, _ = res.RowsAffected()
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"saved": true, "auto_disposed": autoDisposed, "findings_marked": marked})
}

func (s *Server) listHoneypotFeatureSnapshots(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, err := parseSandboxTaskID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	items, err := pg.ListHoneypotFeatureSnapshots(r.Context(), strconv.FormatInt(taskID, 10), atoiDefault(r.URL.Query().Get("limit"), 30))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取特征快照失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func sandboxTaskIDInt64(raw string) int64 {
	canonical, ok := canonicalTaskID(raw)
	if !ok {
		return 0
	}
	id, _ := strconv.ParseInt(canonical, 10, 64)
	return id
}

// ---------------- B10: finding candidates ----------------

func (s *Server) listFindingCandidates(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, err := parseSandboxTaskID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	items, total, err := pg.ListFindingCandidates(r.Context(), strconv.FormatInt(taskID, 10),
		r.URL.Query().Get("status"), atoiDefault(r.URL.Query().Get("limit"), 50), atoiDefault(r.URL.Query().Get("offset"), 0))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total})
}

func (s *Server) createFindingCandidate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req db.FindingCandidate
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	id, err := pg.CreateFindingCandidate(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id})
}

type candidateReviewReq struct {
	Action    string `json:"action"`
	Note      string `json:"note,omitempty"`
	MergeInto int64  `json:"merge_into,omitempty"`
}

func (s *Server) reviewFindingCandidate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "候选 ID 无效")
		return
	}
	var req candidateReviewReq
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	decision, err := pg.ReviewFindingCandidate(r.Context(), id, req.Action, redactSecurityDetail(req.Note), req.MergeInto)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"decision": decision})
}

// ---------------- B11: task cumulative token limit ----------------

func (s *Server) setTaskTokenLimit(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "任务 ID 无效")
		return
	}
	var req struct {
		TokenLimit int `json:"token_limit"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if err := pg.SetTaskTokenLimit(r.Context(), id, req.TokenLimit); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"task_id": strconv.FormatInt(id, 10), "token_limit": req.TokenLimit})
}

// ---------------- B12: finding report recoveries ----------------

func (s *Server) listFindingReportRecoveries(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, err := parseSandboxTaskID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// Auto-detect evidence-version drift / missing reports and enqueue recovery.
	_, _ = pg.ExecContext(r.Context(), `
INSERT INTO finding_report_recoveries(task_id, finding_id, status, reason)
SELECT $1, f.id, 'pending', '证据版本变化或报告缺失，自动请求补齐'
FROM findings f
WHERE f.task_id=$1 AND (f.report='' OR f.evidence_version > COALESCE(f.report_evidence_version,0))
  AND NOT EXISTS (SELECT 1 FROM finding_report_recoveries r WHERE r.finding_id=f.id AND r.status IN ('pending','running'))
ON CONFLICT DO NOTHING`, taskID)
	wakeReportRecovery(s)
	items, err := pg.ListFindingReportRecoveries(r.Context(), strconv.FormatInt(taskID, 10), atoiDefault(r.URL.Query().Get("limit"), 50))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) requestFindingReportRecovery(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		TaskID    string `json:"task_id"`
		FindingID int64  `json:"finding_id"`
		Reason    string `json:"reason,omitempty"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if err := pg.RequestFindingReportRecovery(r.Context(), sandboxTaskIDInt64(req.TaskID), req.FindingID, req.Reason); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	wakeReportRecovery(s)
	writeJSON(w, http.StatusOK, map[string]any{"requested": true})
}

// ---------------- C15: planner shared todolist ----------------

func (s *Server) getPlannerTodoList(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "任务 ID 无效")
		return
	}
	items, err := pg.GetPlannerTodoList(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取待办失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) putPlannerTodoList(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "任务 ID 无效")
		return
	}
	var req struct {
		Items []db.PlannerTodoItem `json:"items"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if err := pg.SetPlannerTodoList(r.Context(), id, req.Items); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": req.Items})
}

// ---------------- A5: sandbox occupancy listing ----------------

func (s *Server) listSandboxOccupancy(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	rows, err := pg.QueryContext(r.Context(), `SELECT id, COALESCE(name,''), description, sandbox_occupied, COALESCE(sandbox_isolation,true), status
FROM tasks WHERE deleted_at IS NULL AND ($1::boolean = false OR sandbox_occupied = true)
ORDER BY id DESC LIMIT 200`, strings.EqualFold(r.URL.Query().Get("occupied"), "true"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取沙箱占用失败")
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id int64
		var name, desc, status string
		var occupied, isolation bool
		if err := rows.Scan(&id, &name, &desc, &occupied, &isolation, &status); err != nil {
			writeErr(w, http.StatusInternalServerError, "读取沙箱占用失败")
			return
		}
		items = append(items, map[string]any{"id": strconv.FormatInt(id, 10), "name": name, "description": desc,
			"sandbox_occupied": occupied, "sandbox_isolation": isolation, "status": status})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// ---------------- A6: hot-apply sandbox runtime config ----------------

type SandboxRuntimeConfigPatch struct {
	Enabled            *bool `json:"enabled,omitempty"`
	HoneypotAvoidance  *bool `json:"honeypot_avoidance,omitempty"`
	RequireHealthCheck *bool `json:"require_health_check,omitempty"`
	CPU                *int  `json:"cpu,omitempty"`
	MemoryMiB          *int  `json:"memory_mib,omitempty"`
	PidsLimit          *int  `json:"pids_limit,omitempty"`
	EvidenceBytes      *int64 `json:"evidence_bytes,omitempty"`
	EvidenceFiles      *int  `json:"evidence_files,omitempty"`
}

var (
	sandboxHotMu     sync.RWMutex
	sandboxHotConfig = sandbox.DefaultPolicy()
)

func currentSandboxHotConfig() sandbox.Policy {
	sandboxHotMu.RLock()
	defer sandboxHotMu.RUnlock()
	return sandboxHotConfig
}

func (s *Server) getSandboxRuntimeConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"policy": currentSandboxHotConfig()})
}

func (s *Server) putSandboxRuntimeConfig(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var patch SandboxRuntimeConfigPatch
	if err := decode(r, &patch); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	policy := currentSandboxHotConfig()
	if patch.Enabled != nil {
		policy.Enabled = *patch.Enabled
	}
	if patch.HoneypotAvoidance != nil {
		policy.HoneypotAvoidance = *patch.HoneypotAvoidance
	}
	if patch.RequireHealthCheck != nil {
		policy.RequireHealthCheck = *patch.RequireHealthCheck
	}
	if patch.CPU != nil {
		policy.CPU = *patch.CPU
	}
	if patch.MemoryMiB != nil {
		policy.MemoryMiB = *patch.MemoryMiB
	}
	if patch.PidsLimit != nil {
		policy.PidsLimit = *patch.PidsLimit
	}
	if patch.EvidenceBytes != nil {
		policy.EvidenceBytes = *patch.EvidenceBytes
	}
	if patch.EvidenceFiles != nil {
		policy.EvidenceFiles = *patch.EvidenceFiles
	}
	if err := policy.Validate(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := pg.SetSandboxPolicySetting(r.Context(), policy.JSON()); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存沙箱热配置失败")
		return
	}
	sandboxHotMu.Lock()
	sandboxHotConfig = policy
	sandboxHotMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"policy": policy, "applied_to_new_runners": true})
}
