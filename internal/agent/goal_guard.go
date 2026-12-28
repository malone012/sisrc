package agent

import (
	"fmt"
)

// GoalCompletionStore is the subset of db.ExplorationStore needed to guard
// task completion. *db.ExplorationStore satisfies it.
type GoalCompletionStore interface {
	CountFindings() (int, error)
	CountOpenIntents() (int, error)
	CountRunningIntents() (int, error)
}

// GoalCompletionBlocker returns a non-empty reason when an exploration must not
// declare all goals met or finish the task. Two hard invariants prevent a single
// fact from ending a run prematurely:
//  1. at least one confirmed finding must be recorded (findings_total > 0);
//  2. no open or running intents may remain (frontier must be drained).
//
// A nil store means no exploration graph is attached (e.g. isolated unit tests)
// and skips the check.
func GoalCompletionBlocker(store GoalCompletionStore) (string, error) {
	if store == nil {
		return "", nil
	}
	findings, err := store.CountFindings()
	if err != nil {
		return "", err
	}
	if findings == 0 {
		return "findings_total=0：本任务尚未登记任何已确认漏洞，禁止用事实节点证明目标达成或结束任务；请先通过 report_finding 落库确认漏洞，或继续派发意图挖掘", nil
	}
	open, err := store.CountOpenIntents()
	if err != nil {
		return "", err
	}
	running, err := store.CountRunningIntents()
	if err != nil {
		return "", err
	}
	if open > 0 || running > 0 {
		return fmt.Sprintf("仍有 %d 条待执行、%d 条在跑意图，禁止判定全部目标达成或结束任务；请等待队列执行完毕", open, running), nil
	}
	return "", nil
}
