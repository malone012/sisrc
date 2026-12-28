package sandboxruntime

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExecRunnerSendsCapabilityAndDecodes(t *testing.T) {
	var gotToken string
	var got ExecRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotToken = r.Header.Get(RunnerTokenHeader)
		_ = json.NewDecoder(r.Body).Decode(&got)
		_ = json.NewEncoder(w).Encode(ExecResponse{Stdout: "hello\n", ExitCode: 0})
	}))
	defer srv.Close()
	out, err := ExecRunner(context.Background(), srv.URL, "cap-token", ExecRequest{
		Command: "/bin/sh", Args: []string{"-c", "echo hello"}, Workdir: "/work", TimeoutMS: 5000,
	})
	if err != nil || out.Stdout != "hello\n" || out.ExitCode != 0 {
		t.Fatalf("unexpected exec result: %+v err=%v", out, err)
	}
	if gotToken != "cap-token" {
		t.Fatalf("expected capability header, got %q", gotToken)
	}
	if got.Command != "/bin/sh" || len(got.Args) != 2 || got.Args[0] != "-c" || got.Workdir != "/work" {
		t.Fatalf("unexpected forwarded request: %+v", got)
	}
}

func TestSupervisorCreateRunnerRejectsWorkspaceOutsideRoot(t *testing.T) {
	sup := &Supervisor{Cfg: SupervisorConfig{WorkspaceRoot: "/data/tasks", RunnerImage: "img", TaskNetworkPool: "pool", EgressURL: "http://172.28.0.2:8792", CPUs: 1, Pids: 64}}
	cases := []string{"/etc/passwd", "/data/tasks/../etc", "relative/path", "/data/tasks2/x"}
	for _, ws := range cases {
		body, _ := json.Marshal(map[string]any{"task_id": 1, "intent_id": 2, "workspace": ws})
		req := httptest.NewRequest(http.MethodPost, "/runners", strings.NewReader(string(body)))
		w := httptest.NewRecorder()
		sup.createRunner(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("workspace %q should be rejected with 400, got %d", ws, w.Code)
		}
	}
}
