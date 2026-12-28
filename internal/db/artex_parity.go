package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ---------------- A1: task security events ----------------

type TaskSecurityEvent struct {
	ID        int64     `json:"id"`
	TaskID    string    `json:"task_id"`
	IntentID  string    `json:"intent_id,omitempty"`
	Category  string    `json:"category"`
	Severity  string    `json:"severity"`
	Detail    string    `json:"detail"`
	Source    string    `json:"source"`
	CreatedAt time.Time `json:"created_at"`
}

func (d *DB) InsertTaskSecurityEvent(ctx context.Context, ev TaskSecurityEvent) error {
	if ev.TaskID == "" || ev.Category == "" {
		return errors.New("task_id 与 category 不能为空")
	}
	taskID, ok := canonicalNumericID(ev.TaskID)
	if !ok {
		return errors.New("task_id 无效")
	}
	var intentID any
	if id, ok := canonicalNumericID(ev.IntentID); ok {
		intentID = id
	}
	_, err := d.ExecContext(ctx, `INSERT INTO task_security_events(task_id, intent_id, category, severity, detail, source)
VALUES ($1,$2,$3,$4,$5,$6)`, taskID, intentID, ev.Category, ev.Severity, ev.Detail, ev.Source)
	return err
}

func (d *DB) ListTaskSecurityEvents(ctx context.Context, taskID string, limit int) ([]TaskSecurityEvent, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	id, ok := canonicalNumericID(taskID)
	if !ok {
		return nil, errors.New("task_id 无效")
	}
	rows, err := d.QueryContext(ctx, `SELECT id, task_id, COALESCE(intent_id,0), category, severity, detail, source, created_at
FROM task_security_events WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, id, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskSecurityEvent{}
	for rows.Next() {
		var e TaskSecurityEvent
		var tid, iid int64
		if err := rows.Scan(&e.ID, &tid, &iid, &e.Category, &e.Severity, &e.Detail, &e.Source, &e.CreatedAt); err != nil {
			return nil, err
		}
		e.TaskID = fmt.Sprintf("%d", tid)
		if iid > 0 {
			e.IntentID = fmt.Sprintf("%d", iid)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func canonicalNumericID(raw string) (int64, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false
	}
	var id int64
	if _, err := fmt.Sscanf(raw, "%d", &id); err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

// ---------------- A2: honeypot LLM evaluation & learning ----------------

type HoneypotLLMEvaluation struct {
	ID               int64          `json:"id"`
	TaskID           string         `json:"task_id"`
	EndpointKey      string         `json:"endpoint_key"`
	Verdict          string         `json:"verdict"`
	Confidence       float64        `json:"confidence"`
	Reason           string         `json:"reason"`
	EvidenceSnapshot map[string]any `json:"evidence_snapshot"`
	CreatedAt        time.Time      `json:"created_at"`
}

func validHoneypotVerdict(v string) bool {
	switch v {
	case "confirmed_honeypot", "suspected", "inconclusive", "needs_verification":
		return true
	}
	return false
}

func (d *DB) SaveHoneypotLLMEvaluation(ctx context.Context, ev HoneypotLLMEvaluation) error {
	taskID, ok := canonicalNumericID(ev.TaskID)
	if !ok || !validHoneypotVerdict(ev.Verdict) || strings.TrimSpace(ev.EndpointKey) == "" {
		return errors.New("任务、端点或评估结论无效")
	}
	raw, _ := json.Marshal(ev.EvidenceSnapshot)
	if len(raw) > 64<<10 {
		raw = []byte("{}")
	}
	_, err := d.ExecContext(ctx, `INSERT INTO honeypot_llm_evaluations(task_id, endpoint_key, verdict, confidence, reason, evidence_snapshot)
VALUES ($1,$2,$3,$4,$5,$6::jsonb)`, taskID, ev.EndpointKey, ev.Verdict, ev.Confidence, ev.Reason, string(raw))
	if err != nil {
		return err
	}
	// Update cross-task judgment learning on auto verdicts (confirmed/suspected/normal).
	if ev.Verdict == "confirmed_honeypot" || ev.Verdict == "suspected" || ev.Verdict == "inconclusive" {
		_, _ = d.ExecContext(ctx, `INSERT INTO honeypot_judgment_learning(endpoint_key, verdict, source_task_id, hits, updated_at)
VALUES ($1,$2,$3,1,now()) ON CONFLICT(endpoint_key) DO UPDATE SET
 verdict=EXCLUDED.verdict, source_task_id=EXCLUDED.source_task_id, hits=honeypot_judgment_learning.hits+1, updated_at=now()`,
			ev.EndpointKey, ev.Verdict, taskID)
	}
	return nil
}

func (d *DB) ListHoneypotLLMEvaluations(ctx context.Context, taskID string, limit int) ([]HoneypotLLMEvaluation, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	id, ok := canonicalNumericID(taskID)
	if !ok {
		return nil, errors.New("task_id 无效")
	}
	rows, err := d.QueryContext(ctx, `SELECT id, task_id, endpoint_key, verdict, confidence, reason, evidence_snapshot, created_at
FROM honeypot_llm_evaluations WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, id, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HoneypotLLMEvaluation{}
	for rows.Next() {
		var e HoneypotLLMEvaluation
		var tid int64
		var raw []byte
		if err := rows.Scan(&e.ID, &tid, &e.EndpointKey, &e.Verdict, &e.Confidence, &e.Reason, &raw, &e.CreatedAt); err != nil {
			return nil, err
		}
		e.TaskID = fmt.Sprintf("%d", tid)
		e.EvidenceSnapshot = map[string]any{}
		_ = json.Unmarshal(raw, &e.EvidenceSnapshot)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (d *DB) LatestHoneypotVerdict(ctx context.Context, taskID, endpointKey string) (string, bool, error) {
	id, ok := canonicalNumericID(taskID)
	if !ok {
		return "", false, nil
	}
	var verdict string
	err := d.QueryRowContext(ctx, `SELECT verdict FROM honeypot_llm_evaluations WHERE task_id=$1 AND endpoint_key=$2 ORDER BY id DESC LIMIT 1`, id, endpointKey).Scan(&verdict)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return verdict, err == nil, err
}

func (d *DB) LookupHoneypotJudgmentLearning(ctx context.Context, endpointKey string) (string, bool, error) {
	var verdict string
	err := d.QueryRowContext(ctx, `SELECT verdict FROM honeypot_judgment_learning WHERE endpoint_key=$1`, endpointKey).Scan(&verdict)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return verdict, err == nil, err
}

func (d *DB) SaveHoneypotFeatureSnapshot(ctx context.Context, taskID, endpointKey string, features map[string]any) error {
	id, ok := canonicalNumericID(taskID)
	if !ok {
		return errors.New("task_id 无效")
	}
	raw, _ := json.Marshal(features)
	_, err := d.ExecContext(ctx, `INSERT INTO honeypot_feature_snapshots(task_id, endpoint_key, features) VALUES ($1,$2,$3::jsonb)`,
		id, endpointKey, string(raw))
	return err
}

func (d *DB) ListHoneypotFeatureSnapshots(ctx context.Context, taskID string, limit int) ([]map[string]any, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	id, ok := canonicalNumericID(taskID)
	if !ok {
		return nil, errors.New("task_id 无效")
	}
	rows, err := d.QueryContext(ctx, `SELECT endpoint_key, features, created_at FROM honeypot_feature_snapshots WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, id, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var key string
		var raw []byte
		var created time.Time
		if err := rows.Scan(&key, &raw, &created); err != nil {
			return nil, err
		}
		var features map[string]any
		_ = json.Unmarshal(raw, &features)
		out = append(out, map[string]any{"endpoint_key": key, "features": features, "created_at": created})
	}
	return out, rows.Err()
}

// ---------------- B10: finding candidates ----------------

type FindingCandidate struct {
	ID         int64          `json:"id"`
	TaskID     string         `json:"task_id"`
	IntentID   string         `json:"intent_id,omitempty"`
	AssetID    int64          `json:"asset_id,omitempty"`
	Title      string         `json:"title"`
	Detail     string         `json:"detail"`
	Severity   string         `json:"severity"`
	Evidence   map[string]any `json:"evidence"`
	Status     string         `json:"status"`
	MergedInto int64          `json:"merged_into,omitempty"`
	ReviewNote string         `json:"review_note"`
	ReviewedAt *time.Time     `json:"reviewed_at,omitempty"`
	CreatedAt  time.Time      `json:"created_at"`
}

type FindingCandidateDecision struct {
	CandidateID int64  `json:"candidate_id"`
	Action      string `json:"action"`
	FindingID   int64  `json:"finding_id,omitempty"`
	MergedInto  int64  `json:"merged_into,omitempty"`
}

func validSeverity(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "high", "medium", "low", "info", "":
		return true
	}
	return false
}

func (d *DB) CreateFindingCandidate(ctx context.Context, c FindingCandidate) (int64, error) {
	taskID, ok := canonicalNumericID(c.TaskID)
	if !ok || strings.TrimSpace(c.Title) == "" || !validSeverity(c.Severity) {
		return 0, errors.New("候选任务、标题或严重级别无效")
	}
	var intentID any
	if id, ok := canonicalNumericID(c.IntentID); ok {
		intentID = id
	}
	raw, _ := json.Marshal(c.Evidence)
	if len(raw) > 256<<10 {
		raw = []byte("{}")
	}
	var id int64
	err := d.QueryRowContext(ctx, `INSERT INTO finding_candidates(task_id, intent_id, asset_id, title, detail, severity, evidence)
VALUES ($1,$2,NULLIF($3,0),$4,$5,$6,$7::jsonb) RETURNING id`,
		taskID, intentID, c.AssetID, c.Title, c.Detail, strings.ToLower(strings.TrimSpace(c.Severity)), string(raw)).Scan(&id)
	return id, err
}

func (d *DB) ListFindingCandidates(ctx context.Context, taskID, status string, limit, offset int) ([]FindingCandidate, int, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	id, ok := canonicalNumericID(taskID)
	if !ok {
		return nil, 0, errors.New("task_id 无效")
	}
	where := "task_id=$1"
	args := []any{id}
	switch status {
	case "", "pending", "accepted", "merged", "rejected":
		if status != "" {
			where += " AND status=$2"
			args = append(args, status)
		}
	default:
		return nil, 0, errors.New("status 无效")
	}
	var total int
	if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM finding_candidates WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	qargs := append(append([]any(nil), args...), limit, offset)
	rows, err := d.QueryContext(ctx, `SELECT id, task_id, COALESCE(intent_id,0), COALESCE(asset_id,0), title, detail,
severity, evidence, status, COALESCE(merged_into,0), review_note, reviewed_at, created_at
FROM finding_candidates WHERE `+where+` ORDER BY id DESC LIMIT $`+fmt.Sprintf("%d", len(args)+1)+` OFFSET $`+fmt.Sprintf("%d", len(args)+2), qargs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []FindingCandidate{}
	for rows.Next() {
		var c FindingCandidate
		var tid, iid int64
		var raw []byte
		if err := rows.Scan(&c.ID, &tid, &iid, &c.AssetID, &c.Title, &c.Detail, &c.Severity,
			&raw, &c.Status, &c.MergedInto, &c.ReviewNote, &c.ReviewedAt, &c.CreatedAt); err != nil {
			return nil, 0, err
		}
		c.TaskID = fmt.Sprintf("%d", tid)
		if iid > 0 {
			c.IntentID = fmt.Sprintf("%d", iid)
		}
		c.Evidence = map[string]any{}
		_ = json.Unmarshal(raw, &c.Evidence)
		out = append(out, c)
	}
	return out, total, rows.Err()
}

// ReviewFindingCandidate implements ARTEX-Pro's single-transaction candidate
// governance: accept creates one formal finding (triggering the Reporter only
// for new findings), merge links to an existing finding, reject records the
// reason. No action writes a formal finding for merge/reject.
func (d *DB) ReviewFindingCandidate(ctx context.Context, candidateID int64, action, note string, mergeInto int64) (*FindingCandidateDecision, error) {
	if candidateID <= 0 {
		return nil, errors.New("候选 ID 无效")
	}
	var decision FindingCandidateDecision
	switch action {
	case "accept", "merge", "reject":
	default:
		return nil, errors.New("动作只能是 accept / merge / reject")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var taskID int64
	var title, detail, severity string
	var evidence []byte
	if err := tx.QueryRowContext(ctx, `SELECT task_id, title, detail, severity, evidence FROM finding_candidates
WHERE id=$1 AND status='pending' FOR UPDATE`, candidateID).Scan(&taskID, &title, &detail, &severity, &evidence); errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("候选不存在或已审核")
	} else if err != nil {
		return nil, err
	}
	decision.CandidateID, decision.Action = candidateID, action
	switch action {
	case "accept":
		res, err := tx.ExecContext(ctx, `INSERT INTO findings(task_id, name, severity, summary, evidence, status)
VALUES ($1,$2,$3,$4,$5,'pending')`, taskID, title, severity, detail, string(evidence))
		if err != nil {
			return nil, err
		}
		id, _ := res.LastInsertId()
		decision.FindingID = id
		if _, err := tx.ExecContext(ctx, `UPDATE finding_candidates SET status='accepted', review_note=$2, reviewed_at=now() WHERE id=$1`, candidateID, note); err != nil {
			return nil, err
		}
	case "merge":
		if mergeInto <= 0 {
			return nil, errors.New("merge 需要指定目标发现 ID")
		}
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings WHERE id=$1 AND task_id=$2`, mergeInto, taskID).Scan(&exists); err != nil || exists == 0 {
			return nil, errors.New("合并目标发现不存在或不属于同一任务")
		}
		decision.MergedInto = mergeInto
		if _, err := tx.ExecContext(ctx, `UPDATE finding_candidates SET status='merged', merged_into=$2, review_note=$3, reviewed_at=now() WHERE id=$1`, candidateID, mergeInto, note); err != nil {
			return nil, err
		}
	case "reject":
		if _, err := tx.ExecContext(ctx, `UPDATE finding_candidates SET status='rejected', review_note=$2, reviewed_at=now() WHERE id=$1`, candidateID, note); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &decision, nil
}

// ---------------- B11: task cumulative token limit ----------------

func (d *DB) SetTaskTokenLimit(ctx context.Context, taskID int64, limit int) error {
	if taskID <= 0 || limit < 0 || limit > 1_000_000_000 {
		return errors.New("Token 上限无效")
	}
	_, err := d.ExecContext(ctx, `UPDATE tasks SET token_limit=$2 WHERE id=$1 AND deleted_at IS NULL`, taskID, limit)
	return err
}

func (d *DB) AddTaskTokenUsage(ctx context.Context, taskID int64, input, output int) (paused bool, limit int, used int64, err error) {
	if taskID <= 0 {
		return false, 0, 0, nil
	}
	err = d.QueryRowContext(ctx, `UPDATE tasks SET token_used=token_used+$2
WHERE id=$1 AND deleted_at IS NULL RETURNING token_limit, token_used`, taskID, input+output).Scan(&limit, &used)
	if errors.Is(err, sql.ErrNoRows) {
		return false, 0, 0, nil
	}
	if err != nil {
		return false, 0, 0, err
	}
	if limit > 0 && used >= int64(limit) {
		_, _ = d.ExecContext(ctx, `UPDATE tasks SET paused=true WHERE id=$1 AND deleted_at IS NULL AND paused=false`, taskID)
		return true, limit, used, nil
	}
	return false, limit, used, nil
}

// ---------------- B12: finding report recoveries ----------------

type FindingReportRecovery struct {
	ID         int64     `json:"id"`
	TaskID     string    `json:"task_id"`
	FindingID  int64     `json:"finding_id"`
	Status     string    `json:"status"`
	Reason     string    `json:"reason"`
	Attempts   int       `json:"attempts"`
	LastError  string    `json:"last_error"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

func (d *DB) RequestFindingReportRecovery(ctx context.Context, taskID, findingID int64, reason string) error {
	if taskID <= 0 || findingID <= 0 {
		return errors.New("task_id 与 finding_id 无效")
	}
	_, err := d.ExecContext(ctx, `INSERT INTO finding_report_recoveries(task_id, finding_id, status, reason)
VALUES ($1,$2,'pending',$3)`, taskID, findingID, reason)
	return err
}

func (d *DB) ListFindingReportRecoveries(ctx context.Context, taskID string, limit int) ([]FindingReportRecovery, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	id, ok := canonicalNumericID(taskID)
	if !ok {
		return nil, errors.New("task_id 无效")
	}
	rows, err := d.QueryContext(ctx, `SELECT id, task_id, finding_id, status, reason, attempts, last_error, created_at, updated_at
FROM finding_report_recoveries WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, id, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingReportRecovery{}
	for rows.Next() {
		var r FindingReportRecovery
		var tid int64
		if err := rows.Scan(&r.ID, &tid, &r.FindingID, &r.Status, &r.Reason, &r.Attempts, &r.LastError, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		r.TaskID = fmt.Sprintf("%d", tid)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) CompleteFindingReportRecovery(ctx context.Context, id int64, status, lastError string) error {
	if status != "done" && status != "failed" {
		return errors.New("恢复状态无效")
	}
	_, err := d.ExecContext(ctx, `UPDATE finding_report_recoveries
SET status=$2, attempts=attempts+1, last_error=$3, updated_at=now() WHERE id=$1`, id, status, lastError)
	return err
}

// ---------------- C15: planner shared todolist ----------------

type PlannerTodoItem struct {
	Step       string `json:"step"`
	State      string `json:"state"` // done | in_progress | pending
	DependsOn  string `json:"depends_on,omitempty"`
	FactResult string `json:"fact_result,omitempty"`
}

func (d *DB) GetPlannerTodoList(ctx context.Context, taskID int64) ([]PlannerTodoItem, error) {
	if taskID <= 0 {
		return nil, nil
	}
	var raw []byte
	err := d.QueryRowContext(ctx, `SELECT items FROM planner_todolists WHERE task_id=$1`, taskID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var items []PlannerTodoItem
	_ = json.Unmarshal(raw, &items)
	return items, nil
}

func (d *DB) SetPlannerTodoList(ctx context.Context, taskID int64, items []PlannerTodoItem) error {
	if taskID <= 0 || len(items) > 100 {
		return errors.New("任务或待办项无效")
	}
	raw, err := json.Marshal(items)
	if err != nil {
		return err
	}
	_, err = d.ExecContext(ctx, `INSERT INTO planner_todolists(task_id, items, updated_at) VALUES ($1,$2::jsonb,now())
ON CONFLICT(task_id) DO UPDATE SET items=EXCLUDED.items, updated_at=now()`, taskID, string(raw))
	return err
}

// ---------------- A5/B14: sandbox occupancy & report pause ----------------

func (d *DB) SetTaskSandboxOccupied(ctx context.Context, taskID int64, occupied bool) error {
	_, err := d.ExecContext(ctx, `UPDATE tasks SET sandbox_occupied=$2 WHERE id=$1 AND deleted_at IS NULL`, taskID, occupied)
	return err
}

func (d *DB) SetTaskReportPaused(ctx context.Context, taskID int64, paused bool) error {
	_, err := d.ExecContext(ctx, `UPDATE tasks SET report_paused=$2 WHERE id=$1 AND deleted_at IS NULL`, taskID, paused)
	return err
}

// ---- AssetStore passthroughs for agent tools ----

func (s *AssetStore) GetPlannerTodoList(taskID int64) ([]PlannerTodoItem, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return nil, nil
	}
	return s.db.GetPlannerTodoList(context.Background(), taskID)
}

func (s *AssetStore) SetPlannerTodoList(taskID int64, items []PlannerTodoItem) error {
	if s == nil || s.db == nil {
		return errors.New("planner todolist store unavailable")
	}
	return s.db.SetPlannerTodoList(context.Background(), taskID, items)
}

func (s *AssetStore) SetTaskSandboxOccupied(taskID int64, occupied bool) error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.SetTaskSandboxOccupied(context.Background(), taskID, occupied)
}

func (s *AssetStore) InsertTaskSecurityEvent(ev TaskSecurityEvent) error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.InsertTaskSecurityEvent(context.Background(), ev)
}

func (s *AssetStore) CreateFindingCandidate(c FindingCandidate) (int64, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("finding candidate store unavailable")
	}
	return s.db.CreateFindingCandidate(context.Background(), c)
}
