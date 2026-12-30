package server

import (
	"errors"
	"testing"
)

// TestIsLLMUnavailableError pins the classification of provider failures that
// will not recover by retrying the same profile. These must advance the task's
// profile chain so the task stops with an actionable message instead of
// spinning in "running" forever.
func TestIsLLMUnavailableError(t *testing.T) {
	t.Parallel()
	positive := []string{
		`openai: status 401: {"error": {"code": 16,"message": "Forbidden"}}`,
		`openai: status 401: invalid api key`,
		`openai: status 403: forbidden`,
		`openai: status 403: permission denied`,
		`unauthorized`,
		`Unauthorized: invalid credentials`,
		`authentication_error`,
		`invalid_api_key`,
	}
	for _, message := range positive {
		if !isLLMUnavailableError(errors.New(message)) {
			t.Errorf("expected unavailable classification for %q", message)
		}
	}

	// Transient or unrelated failures must NOT be treated as a dead provider:
	// they either recover on retry or are handled by the existing paths.
	negative := []string{
		`HTTP status 429: rate limit exceeded`,
		`HTTP status 429: rpm exhausted`,
		`HTTP status 402: token plan entitlement exhausted`,
		`HTTP status 500: internal server error`,
		`HTTP status 503: service unavailable`,
		`dial tcp: network is unreachable`,
		`context deadline exceeded`,
		`openai: status 400: invalid request parameter`,
		``,
	}
	for _, message := range negative {
		if isLLMUnavailableError(errors.New(message)) {
			t.Errorf("unexpected unavailable classification for %q", message)
		}
	}
	if isLLMUnavailableError(nil) {
		t.Error("nil error must not be classified as unavailable")
	}
}

// TestLLMFailureKind verifies the pause reason the operator ends up seeing.
// The two reasons carry different remediation advice, so they must stay
// distinguishable: a quota error means "top up", an auth error means "fix the
// key or the endpoint".
func TestLLMFailureKind(t *testing.T) {
	t.Parallel()
	cases := []struct {
		message string
		want    string
	}{
		{`openai: status 402: {"message":"token plan entitlement exhausted"}`, "quota_exhausted"},
		{`openai: code=insufficient_quota status=429`, "quota_exhausted"},
		{`openai: status 401: {"error": {"code": 16,"message": "Forbidden"}}`, "llm_unavailable"},
		{`openai: status 403: forbidden`, "llm_unavailable"},
		{`HTTP status 429: rate limit exceeded`, ""},
		{`HTTP status 500: internal server error`, ""},
		{`dial tcp: network is unreachable`, ""},
	}
	for _, c := range cases {
		if got := llmFailureKind(errors.New(c.message)); got != c.want {
			t.Errorf("llmFailureKind(%q) = %q, want %q", c.message, got, c.want)
		}
	}
	if got := llmFailureKind(nil); got != "" {
		t.Errorf("llmFailureKind(nil) = %q, want empty", got)
	}
}

// TestQuotaClassificationUnchanged guards the existing contract: a 401 with a
// quota-looking body must stay a non-quota error, and rate limits must not be
// mistaken for exhausted quota. The new "unavailable" classification is a
// separate concept and must not weaken these rules.
func TestQuotaClassificationUnchanged(t *testing.T) {
	t.Parallel()
	if isQuotaExhaustedError(errors.New(`HTTP status 401: invalid api key`)) {
		t.Error("401 must not be classified as quota exhaustion")
	}
	if isQuotaExhaustedError(errors.New(`HTTP status 429: quota exceeded for quota metric GenerateRequestsPerMinutePerProjectPerBaseModel`)) {
		t.Error("transient rate limit must not be classified as quota exhaustion")
	}
	if !isQuotaExhaustedError(errors.New(`HTTP status 402 Payment Required`)) {
		t.Error("402 must still be classified as quota exhaustion")
	}
}
