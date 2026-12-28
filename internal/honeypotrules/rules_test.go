package honeypotrules

import "testing"

func TestInitAndLookup(t *testing.T) {
	if Count() < 100 {
		t.Fatalf("expected full embedded rule set, got %d", Count())
	}
	rule, ok := Lookup("h6_cnrstar_domain_url_6")
	if !ok || rule.Type != 4 || rule.Reason == "" {
		t.Fatalf("unexpected lookup result: %+v %v", rule, ok)
	}
	if _, ok := Lookup("nonexistent_rule"); ok {
		t.Fatal("unknown rule should not resolve")
	}
}

func TestMatchURLAndHost(t *testing.T) {
	cases := []struct {
		url      string
		wantID   string
		wantHost string
	}{
		{"https://api.ip.sb/geoip", "h6_cnrstar_domain_url_6", "api.ip.sb"},
		{"https://sub.weibo.com/path", "h34_cnrstar_domain_url_34", "sub.weibo.com"},
		{"https://example.com/a?x=1&callback=alert", "h110_heimdallr_js_url_1", ""},
		{"https://example.com/w-logo-blue.png?ver=1", "h129_heimdallr_js_url_20", ""},
	}
	for _, tc := range cases {
		rule, ok := MatchURL(tc.url)
		if !ok || rule.ID != tc.wantID {
			t.Errorf("MatchURL(%q) = %+v %v, want %s", tc.url, rule, ok, tc.wantID)
		}
		if tc.wantHost != "" {
			hostRule, ok := MatchHost(tc.wantHost)
			if !ok || hostRule.ID != tc.wantID {
				t.Errorf("MatchHost(%q) = %+v %v, want %s", tc.wantHost, hostRule, ok, tc.wantID)
			}
		}
	}
	if _, ok := MatchURL("https://internal.example.test/login"); ok {
		t.Fatal("ordinary authorized host should not match a honeypot rule")
	}
	if _, ok := MatchHost(""); ok {
		t.Fatal("empty host should not match")
	}
	if _, ok := MatchURL("://bad-url"); ok {
		t.Fatal("invalid URL should not match")
	}
}
