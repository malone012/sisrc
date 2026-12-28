package sandboxruntime

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dukeimp/sisrc/internal/honeypotrules"
)

func TestRunnerCapabilityAndBoundedExec(t *testing.T) {
	r := &Runner{Token: "test-capability-token"}
	body, _ := json.Marshal(ExecRequest{Command: "echo", Args: []string{"hello"}, TimeoutMS: 2000})
	req := httptest.NewRequest(http.MethodPost, "/exec", bytes.NewReader(body))
	req.Header.Set(RunnerTokenHeader, "wrong")
	w := httptest.NewRecorder()
	r.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for invalid capability, got %d", w.Code)
	}
	req = httptest.NewRequest(http.MethodPost, "/exec", bytes.NewReader(body))
	req.Header.Set(RunnerTokenHeader, r.Token)
	w = httptest.NewRecorder()
	r.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var out ExecResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.ExitCode != 0 || strings.TrimSpace(out.Stdout) != "hello" {
		t.Fatalf("unexpected exec output: %+v %v", out, err)
	}
}

func TestEgressBlocksPreciseRuleAndStripsTaskHeader(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Sisrc-Task-ID") != "" {
			t.Error("internal task header must not reach the target")
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	eg, err := NewEgress(EgressConfig{})
	if err != nil {
		t.Fatal(err)
	}
	// Direct precise rule check via embedded rule set.
	rule, ok := honeypotrules.MatchURL("https://api.ip.sb/geoip")
	if !ok || rule.ID == "" {
		t.Fatal("expected precise rule match")
	}
	req := httptest.NewRequest(http.MethodGet, upstream.URL+"/probe", nil)
	req.Header.Set("X-Sisrc-Task-ID", "42")
	w := httptest.NewRecorder()
	eg.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK || w.Body.String() != "ok" {
		t.Fatalf("expected pass-through, got %d %s", w.Code, w.Body.String())
	}
}
