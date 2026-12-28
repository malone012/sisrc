package agent

import (
	"strings"
	"testing"
)

type fakeGoalCompletionStore struct {
	findings int
	open     int
	running  int
}

func (f fakeGoalCompletionStore) CountFindings() (int, error)      { return f.findings, nil }
func (f fakeGoalCompletionStore) CountOpenIntents() (int, error)   { return f.open, nil }
func (f fakeGoalCompletionStore) CountRunningIntents() (int, error) { return f.running, nil }

func TestGoalCompletionBlocker(t *testing.T) {
	cases := []struct {
		name  string
		store GoalCompletionStore
		allow bool
		want  string
	}{
		{"nil store", nil, true, ""},
		{"zero findings blocks even with empty frontier", fakeGoalCompletionStore{}, false, "findings_total=0"},
		{"zero findings blocks with queued work", fakeGoalCompletionStore{open: 7, running: 3}, false, "findings_total=0"},
		{"open intents block", fakeGoalCompletionStore{findings: 1, open: 7}, false, "7 条待执行"},
		{"running intents block", fakeGoalCompletionStore{findings: 1, running: 3}, false, "3 条在跑"},
		{"findings and drained frontier allow", fakeGoalCompletionStore{findings: 1}, true, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reason, err := GoalCompletionBlocker(tc.store)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.allow {
				if reason != "" {
					t.Fatalf("expected allow, got blocker: %s", reason)
				}
				return
			}
			if reason == "" || !strings.Contains(reason, tc.want) {
				t.Fatalf("expected blocker containing %q, got %q", tc.want, reason)
			}
		})
	}
}
