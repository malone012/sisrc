package sandboxruntime

import (
	"net/http"
	"testing"
)

func TestSupportedProbeProtocolsAndTemplates(t *testing.T) {
	protocols := SupportedApplicationProbeProtocols()
	if len(protocols) != 18 {
		t.Fatalf("expected 18 protocols, got %d", len(protocols))
	}
	for _, p := range protocols {
		if !validProbeProtocol(p) {
			t.Errorf("protocol %q should be valid", p)
		}
	}
	// Banner/TLS/HTTP/smtp/ftp/ssh/telnet use read-only banner or handshake paths.
	for _, p := range []string{"redis", "memcached", "postgresql", "kafka", "amqp", "mqtt", "ldap", "mssql", "dns", "mongodb", "rdp", "smb"} {
		if payload, ok := applicationProbeTemplate(p); !ok || len(payload) == 0 {
			t.Errorf("missing read-only probe template for %q", p)
		}
	}
	if res := ProbeTCP(t.Context(), ProbeRequest{Host: "127.0.0.1", Port: 6379, Protocol: "unknown"}); res.Error == "" {
		t.Fatal("unsupported protocol should fail")
	}
}

func TestStripInternalHeaders(t *testing.T) {
	h := http.Header{}
	h.Set("X-Sisrc-Task-ID", "42")
	h.Set("X-Sandbox-Egress-Rule-Blocking", "isolated")
	h.Set("X-Artex-Egress-Capability", "cap")
	h.Set("Content-Type", "text/plain")
	StripInternalHeaders(h)
	if len(h) != 1 || h.Get("Content-Type") != "text/plain" {
		t.Fatalf("unexpected headers after stripping: %v", h)
	}
}
