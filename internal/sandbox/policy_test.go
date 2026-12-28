package sandbox

import "testing"

func TestDefaultPolicyAndValidation(t *testing.T) {
	p := DefaultPolicy()
	if !p.Enabled || !p.HoneypotAvoidance || !p.ReadOnlyRootFS || !p.NonRoot {
		t.Fatal("default isolation policy must be enabled with hardened runner defaults")
	}
	if p.CPU != 1 || p.MemoryMiB != 1024 || p.PidsLimit != 256 || p.EvidenceFiles != 256 || p.EvidenceBytes != 2<<30 {
		t.Fatalf("unexpected default resource limits: %+v", p)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("default policy should be valid: %v", err)
	}
	parsed, err := ParsePolicy(p.JSON())
	if err != nil || parsed != p {
		t.Fatalf("round-trip failed: %+v %v", parsed, err)
	}
	bad := p
	bad.CPU = 0
	if err := bad.Validate(); err == nil {
		t.Fatal("invalid CPU should be rejected")
	}
}

func TestParseEndpointAndExactRule(t *testing.T) {
	cases := []struct {
		raw     string
		key     string
		pattern string
	}{
		{"https://Target.Example.COM:8443/admin", "https://target.example.com:8443", "https://target.example.com:8443"},
		{"http://192.0.2.10", "http://192.0.2.10:80", "http://192.0.2.10:80"},
		{"https://[2001:db8::1]/x", "https://[2001:db8::1]:443", "https://[2001:db8::1]:443"},
	}
	for _, tc := range cases {
		ep, err := ParseEndpoint(tc.raw)
		if err != nil {
			t.Fatalf("ParseEndpoint(%q): %v", tc.raw, err)
		}
		if ep.Key() != tc.key {
			t.Errorf("Key(%q) = %s, want %s", tc.raw, ep.Key(), tc.key)
		}
		kind, pattern, err := ExactRule(ep)
		if err != nil || kind != "exact_url" || pattern != tc.pattern {
			t.Errorf("ExactRule(%q) = %s/%s %v, want exact_url/%s", tc.raw, kind, pattern, err, tc.pattern)
		}
	}
	for _, raw := range []string{"", "ftp://example.com", "http://", "https://example.com:99999", "not-a-url"} {
		if _, err := ParseEndpoint(raw); err == nil {
			t.Errorf("ParseEndpoint(%q) should fail", raw)
		}
	}
}

func TestActionForConfidence(t *testing.T) {
	if ActionForConfidence(ConfidenceHigh) != ActionIsolate {
		t.Fatal("high confidence must auto-isolate")
	}
	for _, c := range []string{ConfidenceMedium, ConfidenceLow, "waf", ""} {
		if ActionForConfidence(c) != ActionReview {
			t.Fatalf("confidence %q must be review-only", c)
		}
	}
	if !HealthWithDefaults(DefaultPolicy(), true).Ready() {
		t.Fatal("default health snapshot must be ready")
	}
}
