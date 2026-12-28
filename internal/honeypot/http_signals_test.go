package honeypot

import (
	"net/http"
	"strings"
	"testing"
)

func TestBoundedHoneypotEvidence(t *testing.T) {
	headers := http.Header{}
	headers.Set("Content-Type", "text/html")
	headers.Set("X-Honeypot", "1")
	body := make([]byte, HoneypotBodyScanLimit+10)
	for i := range body {
		body[i] = 'a'
	}
	evidence := BoundedHoneypotEvidence(200, headers, body)
	if !evidence.BodyTruncated || len(evidence.Body) != HoneypotBodyScanLimit {
		t.Fatalf("expected bounded body, got %d truncated=%v", len(evidence.Body), evidence.BodyTruncated)
	}
	if !ValidHoneypotEvidence(evidence) {
		t.Fatal("bounded evidence should pass validation")
	}
	if ValidHoneypotEvidence(&HoneypotEvidence{Status: 99}) {
		t.Fatal("invalid status should fail validation")
	}
}

func TestDetectHTTPHoneypotSignalsForURL(t *testing.T) {
	cases := []struct {
		name     string
		url      string
		headers  http.Header
		body     []byte
		wantSig  string
		wantConf string
	}{
		{
			name: "deception fingerprint lure", url: "https://target.example.com/",
			headers: http.Header{"Content-Type": []string{"text/html"}},
			body:    []byte("<html>load pickle.load('/tmp/a.pkl')</html>"),
			wantSig: "deception_fingerprint", wantConf: "low",
		},
		{
			name: "interaction trap redirect", url: "https://target.example.com/capture",
			headers: http.Header{"Location": []string{"https://api.ip.sb/geoip"}},
			wantSig: "interaction_trap", wantConf: "medium",
		},
		{
			name: "ordinary WAF is not a honeypot", url: "https://target.example.com/login",
			headers: http.Header{"Content-Type": []string{"text/html"}},
			body:    []byte("<html>403 Forbidden - WAF blocked</html>"),
		},
		{
			name: "rate limit is not a honeypot", url: "https://target.example.com/api",
			headers: http.Header{"Content-Type": []string{"application/json"}},
			body:    []byte(`{"error":"429 rate limit exceeded"}`),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			signals := DetectHTTPHoneypotSignalsForURL(tc.url, tc.headers, tc.body)
			if tc.wantSig == "" {
				if len(signals) != 0 {
					t.Fatalf("expected no signal, got %+v", signals)
				}
				return
			}
			if len(signals) != 1 || signals[0].Signal != tc.wantSig || signals[0].Confidence != tc.wantConf {
				t.Fatalf("got %+v, want %s/%s", signals, tc.wantSig, tc.wantConf)
			}
		})
	}
}

func TestPublicCollectionRedirectDestinations(t *testing.T) {
	dests := PublicCollectionRedirectDestinations("https://target.example.com/x", []string{"https://api.ip.sb/geoip"})
	if len(dests) != 1 || dests[0].Host != "api.ip.sb" || dests[0].Port != 443 {
		t.Fatalf("unexpected destinations: %+v", dests)
	}
	if !PublicServiceCollectionDestination("sub.api.ip.sb") {
		t.Fatal("subdomain of collection authority should match")
	}
	if PublicServiceCollectionDestination("target.example.com") {
		t.Fatal("ordinary target host should not match")
	}
	if !IsPrivateOrReservedAddress("100.64.0.1") || !IsPrivateOrReservedAddress("127.0.0.1") {
		t.Fatal("CGNAT and loopback should be treated as reserved")
	}
	if IsPrivateOrReservedAddress("8.8.8.8") {
		t.Fatal("public address should not be reserved")
	}
}

func TestPickleMaliciousDeliveryStaticOnly(t *testing.T) {
	// A minimal protocol-2 pickle invoking builtins.exec via REDUCE, inspected
	// statically without unpickling or executing.
	var body []byte
	body = append(body, 0x80, 0x02)
	body = append(body, []byte("cbuiltins\nexec\n")...)
	body = append(body, []byte("Vprint(1)\np0\nR.")...)
	if !strings.Contains(string(body), "builtins") {
		t.Fatal("fixture missing builtins")
	}
	signals := DetectHTTPHoneypotSignalsForURL("https://target.example.com/model.pkl", http.Header{}, body)
	if len(signals) == 0 || signals[0].Signal != "malicious_file_delivery" || signals[0].Confidence != "high" {
		t.Fatalf("expected high-confidence malicious_file_delivery, got %+v", signals)
	}
}
