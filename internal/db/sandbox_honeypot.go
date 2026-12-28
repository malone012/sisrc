package db

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/dukeimp/sisrc/internal/sandbox"
)

//go:embed sandbox_schema.sql
var sandboxSchemaSQL string

var ErrSandboxHoneypotEndpointNotFound = errors.New("sandbox honeypot endpoint not found")

// SandboxHoneypotEndpoint is one normalized target-side honeypot service
// (scheme + host + port) within a task, with its precise avoidance rule.
type SandboxHoneypotEndpoint struct {
	ID          int64          `json:"id"`
	TaskID      string         `json:"task_id"`
	EndpointKey string         `json:"endpoint_key"`
	Host        string         `json:"host"`
	Port        int            `json:"port"`
	Scheme      string         `json:"scheme"`
	Signal      string         `json:"signal"`
	Confidence  string         `json:"confidence"`
	Status      string         `json:"status"`
	RuleID      string         `json:"rule_id"`
	RuleKind    string         `json:"rule_kind"`
	RulePattern string         `json:"rule_pattern"`
	IntentID    string         `json:"intent_id,omitempty"`
	Evidence    map[string]any `json:"evidence"`
	Note        string         `json:"note"`
	CreatedAt   string         `json:"created_at"`
	UpdatedAt   string         `json:"updated_at"`
}

type SandboxHoneypotReport struct {
	TaskID     int64
	IntentID   int64
	TargetURL  string
	Signal     string
	Confidence string
	RuleID     string
	Evidence   map[string]any
}

type SandboxHoneypotDecision struct {
	Endpoint      sandbox.Endpoint `json:"endpoint"`
	Action        string           `json:"action"`
	Status        string           `json:"status"`
	RuleID        string           `json:"rule_id"`
	RuleKind      string           `json:"rule_kind"`
	RulePattern   string           `json:"rule_pattern"`
	IntentBlocked bool             `json:"intent_blocked"`
}

func (d *DB) EnsureSandboxSchema(ctx context.Context) error {
	if d == nil {
		return errors.New("postgres is unavailable")
	}
	_, err := d.ExecContext(ctx, sandboxSchemaSQL)
	return err
}

func (d *DB) SandboxPolicySetting(ctx context.Context) (string, bool, error) {
	return d.HoneypotSetting(ctx, sandbox.PolicySettingKey)
}

func (d *DB) SetSandboxPolicySetting(ctx context.Context, raw string) error {
	return d.SetHoneypotSetting(ctx, sandbox.PolicySettingKey, raw)
}

// TaskSandboxPolicy reads the policy frozen on the task at creation time.
// The second return value reports whether sandbox isolation is enabled for it.
func (d *DB) TaskSandboxPolicy(ctx context.Context, taskID int64) (sandbox.Policy, bool, error) {
	var enabled bool
	var raw string
	err := d.QueryRowContext(ctx, `SELECT COALESCE(sandbox_isolation,true), COALESCE(sandbox_policy,'{}'::jsonb)::text FROM tasks WHERE id=$1`, taskID).Scan(&enabled, &raw)
	if err != nil {
		return sandbox.Policy{}, false, err
	}
	policy, err := sandbox.ParsePolicy(raw)
	return policy, enabled, err
}

func validHoneypotConfidence(conf string) bool {
	switch conf {
	case sandbox.ConfidenceHigh, sandbox.ConfidenceMedium, sandbox.ConfidenceLow:
		return true
	}
	return false
}

func boundedEvidenceJSON(ev map[string]any) string {
	if len(ev) == 0 {
		return "{}"
	}
	raw, err := json.Marshal(ev)
	if err != nil || len(raw) > 16<<10 {
		return "{}"
	}
	return string(raw)
}

// ReportSandboxHoneypot records a fixed target-side honeypot clue and applies
// ARTEX-Pro's confidence-based disposition in a single PostgreSQL transaction:
// high-confidence fixed clues create a precise endpoint avoidance rule and
// block the associated intent; medium/low clues are review-only. If a precise
// URL/domain/IP rule cannot be generated, the entire transaction rolls back.
func (d *DB) ReportSandboxHoneypot(ctx context.Context, req SandboxHoneypotReport) (*SandboxHoneypotDecision, error) {
	if req.TaskID <= 0 {
		return nil, errors.New("task_id 无效")
	}
	if strings.TrimSpace(req.Signal) == "" {
		return nil, errors.New("蜜罐线索标识不能为空")
	}
	if !validHoneypotConfidence(req.Confidence) {
		return nil, errors.New("蜜罐线索置信度无效")
	}
	ep, err := sandbox.ParseEndpoint(req.TargetURL)
	if err != nil {
		return nil, err
	}
	action := sandbox.ActionForConfidence(req.Confidence)
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var isolationEnabled bool
	var policyRaw string
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(sandbox_isolation,true), COALESCE(sandbox_policy,'{}'::jsonb)::text FROM tasks WHERE id=$1`, req.TaskID).Scan(&isolationEnabled, &policyRaw); err != nil {
		return nil, err
	}
	policy, err := sandbox.ParsePolicy(policyRaw)
	if err != nil {
		return nil, err
	}
	if !isolationEnabled || !policy.HoneypotAvoidance {
		action = sandbox.ActionReview
	}
	status := sandbox.StatusPending
	if action == sandbox.ActionIsolate {
		status = sandbox.StatusAvoided
	}
	evidenceJSON := boundedEvidenceJSON(req.Evidence)

	var endpointID int64
	if err := tx.QueryRowContext(ctx, `
INSERT INTO sandbox_honeypot_endpoints(task_id, endpoint_key, host, port, scheme, signal, confidence, status, rule_id, intent_id, evidence)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,NULLIF($10,0),$11::jsonb)
ON CONFLICT(task_id, endpoint_key) DO UPDATE SET
 signal=EXCLUDED.signal,
 confidence=EXCLUDED.confidence,
 status=CASE WHEN sandbox_honeypot_endpoints.status IN ('isolated','dismissed') THEN sandbox_honeypot_endpoints.status ELSE EXCLUDED.status END,
 rule_id=CASE WHEN EXCLUDED.rule_id<>'' THEN EXCLUDED.rule_id ELSE sandbox_honeypot_endpoints.rule_id END,
 intent_id=COALESCE(EXCLUDED.intent_id, sandbox_honeypot_endpoints.intent_id),
 evidence=EXCLUDED.evidence
RETURNING id`, req.TaskID, ep.Key(), ep.Host, ep.Port, ep.Scheme, req.Signal, req.Confidence, status, req.RuleID, req.IntentID, evidenceJSON).Scan(&endpointID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO sandbox_honeypot_events(task_id, endpoint_key, signal, confidence, action, detail, rule_id, evidence)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb)`, req.TaskID, ep.Key(), req.Signal, req.Confidence, action,
		fmt.Sprintf("目标侧蜜罐固定线索 %s（置信度 %s）", req.Signal, req.Confidence), req.RuleID, evidenceJSON); err != nil {
		return nil, err
	}

	decision := &SandboxHoneypotDecision{Endpoint: ep, Action: action, Status: status, RuleID: req.RuleID}
	if action == sandbox.ActionIsolate {
		kind, pattern, err := sandbox.ExactRule(ep)
		if err != nil {
			return nil, err // rolls back risk registration + event
		}
		if err := insertSandboxAvoidRuleTx(ctx, tx, req.TaskID, kind, pattern, req.Signal, req.RuleID); err != nil {
			return nil, err
		}
		blocked, err := blockSandboxIntentTx(ctx, tx, req.TaskID, req.IntentID, "命中高置信蜜罐线索 "+req.Signal+"；已精确规避端点 "+ep.Key())
		if err != nil {
			return nil, err
		}
		decision.RuleKind, decision.RulePattern, decision.IntentBlocked = kind, pattern, blocked
		decision.Status = sandbox.StatusIsolated
		if _, err := tx.ExecContext(ctx, `
UPDATE sandbox_honeypot_endpoints SET status=$3, rule_kind=$4, rule_pattern=$5 WHERE id=$1 AND task_id=$2`,
			endpointID, req.TaskID, decision.Status, kind, pattern); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return decision, nil
}

func insertSandboxAvoidRuleTx(ctx context.Context, tx *sql.Tx, taskID int64, kind, pattern, signal, ruleID string) error {
	var existing int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM task_intercept_rules WHERE task_id=$1 AND enabled AND action='block' AND kind=$2 AND pattern=$3`,
		taskID, kind, pattern).Scan(&existing); err != nil {
		return err
	}
	if existing > 0 {
		return nil
	}
	note := "[蜜罐规避] 高置信线索 " + signal
	if ruleID != "" {
		note += "（规则 " + ruleID + "）"
	}
	_, err := tx.ExecContext(ctx, `
INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note)
VALUES ($1,true,'block',$2,$3,$4)`, taskID, kind, pattern, note)
	return err
}

func blockSandboxIntentTx(ctx context.Context, tx *sql.Tx, taskID, intentID int64, reason string) (bool, error) {
	if intentID <= 0 {
		return false, nil
	}
	var expID int64
	if err := tx.QueryRowContext(ctx, `SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
		return false, err
	}
	if len([]rune(reason)) > 500 {
		reason = string([]rune(reason)[:500])
	}
	res, err := tx.ExecContext(ctx, `
UPDATE exploration_nodes SET state='blocked', blocked_reason=$3, content_version=content_version+1, completed_at=now()
WHERE exploration_id=$1 AND id=$2 AND kind='intent' AND state IN ('open','queued','running')`, expID, intentID, reason)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func scanSandboxHoneypotEndpoint(sc interface{ Scan(...any) error }) (*SandboxHoneypotEndpoint, error) {
	var e SandboxHoneypotEndpoint
	var taskID, intentID sql.NullInt64
	var evidence []byte
	if err := sc.Scan(&e.ID, &taskID, &e.EndpointKey, &e.Host, &e.Port, &e.Scheme, &e.Signal,
		&e.Confidence, &e.Status, &e.RuleID, &e.RuleKind, &e.RulePattern, &intentID, &evidence,
		&e.Note, &e.CreatedAt, &e.UpdatedAt); err != nil {
		return nil, err
	}
	if taskID.Valid {
		e.TaskID = fmt.Sprintf("%d", taskID.Int64)
	}
	if intentID.Valid {
		e.IntentID = fmt.Sprintf("%d", intentID.Int64)
	}
	e.Evidence = map[string]any{}
	if len(evidence) > 0 {
		_ = json.Unmarshal(evidence, &e.Evidence)
	}
	return &e, nil
}

const sandboxHoneypotEndpointCols = `id, task_id, endpoint_key, host, port, scheme, signal, confidence, status,
rule_id, rule_kind, rule_pattern, intent_id, evidence, note, created_at::text, updated_at::text`

func (d *DB) ListSandboxHoneypotEndpoints(ctx context.Context, taskID int64, status string, limit, offset int) ([]SandboxHoneypotEndpoint, int, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	where := "task_id=$1"
	args := []any{taskID}
	if status != "" {
		where += " AND status=$2"
		args = append(args, status)
	}
	var total int
	if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM sandbox_honeypot_endpoints WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	queryArgs := append(append([]any(nil), args...), limit, offset)
	rows, err := d.QueryContext(ctx, `SELECT `+sandboxHoneypotEndpointCols+` FROM sandbox_honeypot_endpoints WHERE `+where+` ORDER BY id DESC LIMIT $`+fmt.Sprintf("%d", len(args)+1)+` OFFSET $`+fmt.Sprintf("%d", len(args)+2), queryArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []SandboxHoneypotEndpoint{}
	for rows.Next() {
		e, err := scanSandboxHoneypotEndpoint(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *e)
	}
	return out, total, rows.Err()
}

// ReviewSandboxHoneypotEndpoint applies an operator disposition to one exact
// endpoint, without pausing other assets of the same task.
// Actions: isolate (confirm + precise rule), avoid (lift avoidance), dismiss
// (mark as not a honeypot), review (restore to pending review).
func (d *DB) ReviewSandboxHoneypotEndpoint(ctx context.Context, taskID int64, endpointKey, action, note string) (*SandboxHoneypotEndpoint, error) {
	if taskID <= 0 || strings.TrimSpace(endpointKey) == "" {
		return nil, errors.New("task_id 与端点不能为空")
	}
	var status string
	switch action {
	case "isolate":
		status = sandbox.StatusIsolated
	case "avoid":
		status = sandbox.StatusPending
	case "dismiss":
		status = sandbox.StatusDismissed
	case "review":
		status = sandbox.StatusPending
	default:
		return nil, errors.New("处置动作只能是 isolate / avoid / dismiss / review")
	}
	if len([]rune(note)) > 1000 {
		return nil, errors.New("备注不能超过 1000 字符")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	e, err := scanSandboxHoneypotEndpoint(tx.QueryRowContext(ctx, `SELECT `+sandboxHoneypotEndpointCols+` FROM sandbox_honeypot_endpoints WHERE task_id=$1 AND endpoint_key=$2`, taskID, endpointKey))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSandboxHoneypotEndpointNotFound
	}
	if err != nil {
		return nil, err
	}
	if action == "isolate" {
		ep, err := sandbox.ParseEndpoint(endpointKey)
		if err != nil {
			return nil, err
		}
		kind, pattern, err := sandbox.ExactRule(ep)
		if err != nil {
			return nil, err
		}
		if err := insertSandboxAvoidRuleTx(ctx, tx, taskID, kind, pattern, e.Signal, e.RuleID); err != nil {
			return nil, err
		}
		if _, err := blockSandboxIntentTx(ctx, tx, taskID, 0, "操作员确认蜜罐端点 "+endpointKey); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE sandbox_honeypot_endpoints SET rule_kind=$3, rule_pattern=$4 WHERE id=$1 AND task_id=$2`, e.ID, taskID, kind, pattern); err != nil {
			return nil, err
		}
	}
	if action == "avoid" || action == "dismiss" {
		// Lift the precise avoidance rule only; other task assets stay intact.
		if _, err := tx.ExecContext(ctx, `
UPDATE task_intercept_rules SET enabled=false WHERE task_id=$1 AND enabled AND action='block' AND kind='exact_url' AND pattern=$2`,
			taskID, endpointKey); err != nil {
			return nil, err
		}
	}
	updated, err := scanSandboxHoneypotEndpoint(tx.QueryRowContext(ctx, `
UPDATE sandbox_honeypot_endpoints SET status=$3, note=CASE WHEN $4<>'' THEN $4 ELSE note END
WHERE id=$1 AND task_id=$2 RETURNING `+sandboxHoneypotEndpointCols, e.ID, taskID, status, strings.TrimSpace(note)))
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO sandbox_honeypot_events(task_id, endpoint_key, signal, confidence, action, detail, rule_id, evidence)
VALUES ($1,$2,$3,$4,$5,$6,$7,'{}'::jsonb)`, taskID, endpointKey, e.Signal, e.Confidence, action,
		fmt.Sprintf("操作员处置：%s；状态 %s", action, status), e.RuleID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return updated, nil
}

// SandboxHoneypotSummary returns per-task endpoint counts for the overview.
func (d *DB) SandboxHoneypotSummary(ctx context.Context, taskID int64) (map[string]any, error) {
	out := map[string]any{
		"pending": 0, "isolated": 0, "avoided": 0, "dismissed": 0, "total": 0,
	}
	rows, err := d.QueryContext(ctx, `SELECT status, COUNT(*) FROM sandbox_honeypot_endpoints WHERE task_id=$1 GROUP BY status`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var total int
	for rows.Next() {
		var status string
		var count int
		if err := rows.Scan(&status, &count); err != nil {
			return nil, err
		}
		if _, ok := out[status]; ok {
			out[status] = count
		}
		total += count
	}
	out["total"] = total
	return out, rows.Err()
}

// RecordSandboxEgressBlock audits a block caused by an embedded precise rule.
func (d *DB) RecordSandboxEgressBlock(ctx context.Context, taskID, intentID int64, endpointKey, signal, ruleID, detail string) error {
	if taskID <= 0 {
		return nil
	}
	_, err := d.ExecContext(ctx, `
INSERT INTO sandbox_honeypot_events(task_id, endpoint_key, signal, confidence, action, detail, rule_id, evidence)
VALUES ($1,$2,$3,'','rule_block',$4,$5,'{}'::jsonb)`, taskID, endpointKey, signal, detail, ruleID)
	_ = intentID
	return err
}
