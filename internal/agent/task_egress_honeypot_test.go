package agent

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dukeimp/sisrc/internal/honeypotrules"
	"github.com/dukeimp/sisrc/internal/sandbox"
)

func TestInspectHoneypotResponseHighConfidenceIsolates(t *testing.T) {
	var captured HoneypotSignalReport
	p := &taskEgressProxy{
		taskID: 7, intentID: 9, honeypotDetect: true,
		onHoneypotSignal: func(_ context.Context, r HoneypotSignalReport) error {
			captured = r
			return nil
		},
	}
	// A minimal protocol-2 pickle invoking builtins.exec via REDUCE. Inspected
	// statically; never deserialized or executed.
	body := append([]byte{0x80, 0x02}, []byte("cbuiltins\nexec\nVprint(1)\np0\nR.")...)
	req := httptest.NewRequest(http.MethodGet, "https://target.example.com/model.pkl", nil)
	resp := &http.Response{
		StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/octet-stream"}},
		Body: io.NopCloser(strings.NewReader(string(body))),
	}
	w := httptest.NewRecorder()
	if !p.inspectHoneypotResponse(w, req, resp) {
		t.Fatal("high-confidence clue must be blocked")
	}
	if w.Code != http.StatusUnavailableForLegalReasons {
		t.Fatalf("expected 451, got %d", w.Code)
	}
	if w.Header().Get(honeypotrules.ProxyRuleBlockingHeader) != "isolated" {
		t.Fatalf("expected isolation header, got %q", w.Header().Get(honeypotrules.ProxyRuleBlockingHeader))
	}
	if captured.TaskID != 7 || captured.IntentID != 9 || captured.Signal != "malicious_file_delivery" || captured.Confidence != sandbox.ConfidenceHigh {
		t.Fatalf("unexpected report: %+v", captured)
	}
}

func TestInspectHoneypotResponseMediumConfidenceReviewOnly(t *testing.T) {
	var captured HoneypotSignalReport
	called := false
	p := &taskEgressProxy{
		taskID: 11, honeypotDetect: true,
		onHoneypotSignal: func(_ context.Context, r HoneypotSignalReport) error {
			called = true
			captured = r
			return nil
		},
	}
	req := httptest.NewRequest(http.MethodGet, "https://target.example.com/capture", nil)
	resp := &http.Response{
		StatusCode: 302,
		Header:     http.Header{"Location": []string{"https://api.ip.sb/geoip"}},
		Body:       io.NopCloser(strings.NewReader("")),
	}
	w := httptest.NewRecorder()
	if p.inspectHoneypotResponse(w, req, resp) {
		t.Fatal("medium-confidence clue must not block outright")
	}
	if !called || captured.Signal != "interaction_trap" || captured.Confidence != sandbox.ConfidenceMedium {
		t.Fatalf("expected interaction_trap/medium report, got called=%v %+v", called, captured)
	}
	if _, ok := captured.Evidence["redirect_destinations"]; !ok {
		t.Fatalf("expected redirect destination evidence: %+v", captured.Evidence)
	}
	remaining, _ := io.ReadAll(resp.Body)
	if string(remaining) != "" {
		t.Fatalf("response body was corrupted: %q", string(remaining))
	}
}

func TestInspectHoneypotResponseWAFIsNotHoneypot(t *testing.T) {
	called := false
	p := &taskEgressProxy{
		taskID: 12, honeypotDetect: true,
		onHoneypotSignal: func(_ context.Context, _ HoneypotSignalReport) error {
			called = true
			return nil
		},
	}
	payload := "<html>403 Forbidden - WAF blocked, 429 rate limit</html>"
	req := httptest.NewRequest(http.MethodGet, "https://target.example.com/login", nil)
	resp := &http.Response{
		StatusCode: 403, Header: http.Header{"Content-Type": []string{"text/html"}},
		Body: io.NopCloser(strings.NewReader(payload)),
	}
	w := httptest.NewRecorder()
	if p.inspectHoneypotResponse(w, req, resp) {
		t.Fatal("WAF response must not be treated as a honeypot")
	}
	if called {
		t.Fatal("WAF/rate-limit responses must not produce honeypot clues")
	}
	remaining, _ := io.ReadAll(resp.Body)
	if string(remaining) != payload {
		t.Fatalf("response body must be preserved verbatim, got %q", string(remaining))
	}
}
