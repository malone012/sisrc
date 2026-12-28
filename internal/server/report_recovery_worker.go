package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/llm"
)

const (
	reportRecoveryInterval = 15 * time.Second
	reportRecoveryMaxTries = 5
	reportRecoveryMaxBytes = 256 << 10
)

// reportRecoverySystem is a dedicated reporting prompt used only by the
// background report-recovery worker. It does not modify any agent prompts.
const reportRecoverySystem = `你是 SISRC 的漏洞报告恢复撰写器。根据给定任务的发现信息与证据，输出一份完整的中文 Markdown 漏洞详细报告正文。
要求：
1. 如实描述漏洞名称、类型、严重级别、影响、复现步骤与证据摘要；不得编造未提供的请求、响应或权限。
2. 若证据为空或不足，明确写明"证据不足，需人工复核"，不要虚构结论。
3. 若标题或上下文含「疑似蜜罐」标记，在报告开头明确说明该标记依据，并提示端点归属需复核。
4. 直接输出 Markdown 正文，不要输出 JSON 或额外说明。`

type reportRecoveryWorker struct {
	wake chan struct{}
}

var (
	reportRecoveryMu sync.Mutex
	reportRecovery   = map[*Server]*reportRecoveryWorker{}
)

// startReportRecoveryWorker starts the background Reporter that automatically
// writes missing or stale finding report bodies (ARTEX-Pro B12 parity).
func (s *Server) startReportRecoveryWorker(ctx context.Context) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	reportRecoveryMu.Lock()
	if _, exists := reportRecovery[s]; exists {
		reportRecoveryMu.Unlock()
		return
	}
	w := &reportRecoveryWorker{wake: make(chan struct{}, 1)}
	reportRecovery[s] = w
	reportRecoveryMu.Unlock()

	s.goBackground(func() {
		ticker := time.NewTicker(reportRecoveryInterval)
		defer ticker.Stop()
		s.processPendingReportRecoveries(ctx)
		for {
			select {
			case <-ctx.Done():
				return
			case <-w.wake:
				s.processPendingReportRecoveries(ctx)
			case <-ticker.C:
				s.processPendingReportRecoveries(ctx)
			}
		}
	})
}

func wakeReportRecovery(s *Server) {
	if s == nil {
		return
	}
	reportRecoveryMu.Lock()
	w := reportRecovery[s]
	reportRecoveryMu.Unlock()
	if w != nil {
		select {
		case w.wake <- struct{}{}:
		default:
		}
	}
}

func (s *Server) processPendingReportRecoveries(ctx context.Context) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	rows, err := s.m.pg.QueryContext(ctx, `SELECT id, task_id, finding_id FROM finding_report_recoveries
WHERE status='pending' AND attempts < $1 ORDER BY id LIMIT 10`, reportRecoveryMaxTries)
	if err != nil {
		return
	}
	type job struct {
		id, findingID int64
		taskID        string
	}
	var jobs []job
	for rows.Next() {
		var j job
		if err := rows.Scan(&j.id, &j.taskID, &j.findingID); err == nil {
			jobs = append(jobs, j)
		}
	}
	rows.Close()
	for _, j := range jobs {
		if err := s.recoverOneFindingReport(ctx, j.id, j.taskID, j.findingID); err != nil {
			log.Printf("[report-recovery] job %d finding %d: %v", j.id, j.findingID, err)
		}
	}
}

func (s *Server) recoverOneFindingReport(ctx context.Context, recoveryID int64, taskID string, findingID int64) error {
	pg := s.m.pg
	if _, err := pg.ExecContext(ctx, `UPDATE finding_report_recoveries SET status='running', attempts=attempts+1, updated_at=now() WHERE id=$1 AND status='pending'`, recoveryID); err != nil {
		return err
	}
	finish := func(status, lastErr string) {
		_, _ = pg.ExecContext(ctx, `UPDATE finding_report_recoveries SET status=$2, last_error=$3, updated_at=now() WHERE id=$1`, recoveryID, status, lastErr)
	}
	var (
		name, vulnClass, severity, summary, evidence, report, taskDesc, taskGoal, mode string
		evidenceVersion, reportVersion                                               int64
	)
	err := pg.QueryRowContext(ctx, `SELECT f.name, f.vulnclass, f.severity, f.summary, f.evidence, f.report,
COALESCE(f.evidence_version,0), COALESCE(f.report_evidence_version,0),
COALESCE(t.description,''), COALESCE(t.goal,''), COALESCE(t.mode,'src')
FROM findings f LEFT JOIN tasks t ON t.id=f.task_id WHERE f.id=$1`, findingID).
		Scan(&name, &vulnClass, &severity, &summary, &evidence, &report,
			&evidenceVersion, &reportVersion, &taskDesc, &taskGoal, &mode)
	if err != nil {
		finish("failed", "读取发现或任务失败: "+err.Error())
		return err
	}
	if report != "" && evidenceVersion > 0 && reportVersion >= evidenceVersion {
		finish("done", "")
		return nil
	}
	verdict, _, _ := pg.LatestHoneypotVerdict(ctx, taskID, "")
	input := map[string]string{
		"task_description":                  taskDesc,
		"task_goal":                         taskGoal,
		"scenario":                          mode,
		"finding_name":                      name,
		"vulnerability_class":               vulnClass,
		"severity":                          severity,
		"summary":                           summary,
		"evidence":                          evidence,
		"existing_detailed_report":          report,
		"existing_detailed_report_is_stale": strconv.FormatBool(report != "" && reportVersion < evidenceVersion),
		"target_honeypot_verdict":           verdict,
	}
	raw, _ := json.Marshal(input)
	runtime := &taskLLMRuntime{s: s, taskID: taskID, agentKey: "reporter"}
	respCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	message, _, _, llmErr := runtime.Complete(respCtx, llm.CompletionRequest{
		System: []string{reportRecoverySystem},
		Messages: []llm.Message{llm.UserText(string(raw))},
		MaxTokens: 4096,
		Thinking:  "disabled",
	})
	cancel()
	body := ""
	if llmErr == nil {
		body = strings.TrimSpace(message.Text())
	}
	if body == "" {
		body = deterministicRecoveryReport(input)
		if llmErr != nil {
			log.Printf("[report-recovery] LLM unavailable for finding %d, wrote deterministic report: %v", findingID, llmErr)
		}
	}
	if len(body) > reportRecoveryMaxBytes {
		body = body[:reportRecoveryMaxBytes]
	}
	// Version-checked single-transaction write: if evidence changed while the
	// report was generated, do not overwrite; leave the row pending for retry.
	tx, err := pg.BeginTx(ctx, nil)
	if err != nil {
		finish("failed", err.Error())
		return err
	}
	defer tx.Rollback()
	var currentVersion int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(evidence_version,0) FROM findings WHERE id=$1`, findingID).Scan(&currentVersion); err != nil {
		finish("failed", err.Error())
		return err
	}
	if currentVersion > evidenceVersion {
		_, _ = tx.ExecContext(ctx, `UPDATE finding_report_recoveries SET status='pending', last_error='证据版本已变化，等待重试', updated_at=now() WHERE id=$1`, recoveryID)
		return tx.Commit()
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET report=$2, report_evidence_version=$3 WHERE id=$1`, findingID, body, currentVersion); err != nil {
		finish("failed", err.Error())
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE finding_report_recoveries SET status='done', last_error='', updated_at=now() WHERE id=$1`, recoveryID); err != nil {
		return err
	}
	return tx.Commit()
}

func deterministicRecoveryReport(input map[string]string) string {
	var b strings.Builder
	b.WriteString("# 漏洞详细报告（自动补齐）\n\n")
	b.WriteString(fmt.Sprintf("- **漏洞名称**：%s\n", orFallback(input["finding_name"], "未命名")))
	b.WriteString(fmt.Sprintf("- **漏洞类型**：%s\n", orFallback(input["vulnerability_class"], "未分类")))
	b.WriteString(fmt.Sprintf("- **严重级别**：%s\n", orFallback(input["severity"], "未定级")))
	b.WriteString(fmt.Sprintf("- **测试场景**：%s\n", orFallback(input["scenario"], "src")))
	if verdict := input["target_honeypot_verdict"]; verdict != "" {
		b.WriteString(fmt.Sprintf("- **蜜罐标记依据**：疑似蜜罐（评估 %s，端点归属需复核）\n", verdict))
	}
	b.WriteString("\n## 概述\n\n")
	b.WriteString(orFallback(input["summary"], "暂无摘要，需人工复核。"))
	b.WriteString("\n\n## 证据\n\n")
	if evidence := strings.TrimSpace(input["evidence"]); evidence != "" {
		b.WriteString(evidence)
		b.WriteString("\n")
	} else {
		b.WriteString("证据不足，需人工复核。\n")
	}
	b.WriteString("\n> 本报告由后台恢复器在证据版本变化时自动生成；如上游证据更新将再次补齐。\n")
	return b.String()
}

func orFallback(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return strings.TrimSpace(value)
}
