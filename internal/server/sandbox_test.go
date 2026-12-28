package server

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dukeimp/sisrc/internal/sandbox"
)

func TestParseSandboxTaskID(t *testing.T) {
	r := httptest.NewRequest("GET", "/api/sandbox/status?task_id=42", nil)
	id, err := parseSandboxTaskID(r)
	if err != nil || id != 42 {
		t.Fatalf("expected 42, got %d %v", id, err)
	}
	for _, raw := range []string{"", "abc", "0", "-1"} {
		r := httptest.NewRequest("GET", "/api/sandbox/status?task_id="+raw, nil)
		if _, err := parseSandboxTaskID(r); err == nil {
			t.Errorf("task_id=%q should be rejected", raw)
		}
	}
}

func TestResolveCreateTaskSandboxWithoutPG(t *testing.T) {
	s := &Server{}
	// Default policy has isolation on and requires the health gate; when the
	// passive observer is unavailable, isolated task creation must be refused.
	if _, _, err := s.resolveCreateTaskSandbox(context.Background(), nil); err == nil {
		t.Fatal("expected health gate to reject isolated task creation without PostgreSQL")
	}
	off := false
	isolation, raw, err := s.resolveCreateTaskSandbox(context.Background(), &off)
	if err != nil || isolation {
		t.Fatalf("explicit opt-out should succeed: isolation=%v err=%v", isolation, err)
	}
	policy, err := sandbox.ParsePolicy(raw)
	if err != nil || policy.CPU != 1 || policy.MemoryMiB != 1024 {
		t.Fatalf("unexpected frozen policy: %+v %v", policy, err)
	}
	if !strings.Contains(raw, "honeypot_avoidance") {
		t.Fatalf("frozen policy should include honeypot_avoidance: %s", raw)
	}
}
