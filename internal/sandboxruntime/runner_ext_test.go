package sandboxruntime

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRunnerExecWorkdirAndEnvRestrictions(t *testing.T) {
	r := &Runner{Token: "tok", WorkRoots: []string{"/tmp", "/work/ws"}}
	call := func(req ExecRequest) *httptest.ResponseRecorder {
		body, _ := json.Marshal(req)
		hreq := httptest.NewRequest(http.MethodPost, "/exec", bytes.NewReader(body))
		hreq.Header.Set(RunnerTokenHeader, r.Token)
		w := httptest.NewRecorder()
		r.Handler().ServeHTTP(w, hreq)
		return w
	}
	if w := call(ExecRequest{Command: "echo", Args: []string{"hi"}, Workdir: "/etc"}); w.Code != http.StatusForbidden {
		t.Fatalf("workdir outside roots should be forbidden, got %d", w.Code)
	}
	if w := call(ExecRequest{Command: "echo", Args: []string{"hi"}, Workdir: "/work/ws/../etc"}); w.Code != http.StatusBadRequest && w.Code != http.StatusForbidden {
		t.Fatalf("dirty traversal workdir should be rejected, got %d", w.Code)
	}
	if w := call(ExecRequest{Command: "echo", Args: []string{"hi"}, Env: map[string]string{"BAD KEY": "x"}}); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid env key should be 400, got %d", w.Code)
	}
	if w := call(ExecRequest{Command: "echo", Args: []string{"ok"}, Workdir: "/tmp", Env: map[string]string{"SISRC_X": "1"}}); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "ok") {
		t.Fatalf("allowed exec failed: %d %s", w.Code, w.Body.String())
	}
}
