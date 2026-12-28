package sandboxruntime

import "net/http"

// internalHeaders are platform-internal markers that must be stripped before
// any request or response crosses the task egress boundary, so target-side
// defenses cannot fingerprint the platform from header signatures.
var internalHeaders = []string{
	"X-Sisrc-Task-ID",
	"X-Sisrc-Runner-Token",
	"X-Sandbox-Egress-Rule-Blocking",
	"X-Sandbox-Honeypot-Detection",
	"X-Sandbox-Egress-Isolated",
	"X-Artex-Egress-Capability",
	"X-Artex-TCP-Connect-Only",
	"X-Artex-TCP-Connect-Status",
	"Proxy-Authorization",
}

// StripInternalHeaders removes platform-internal headers from an HTTP header map.
func StripInternalHeaders(h http.Header) {
	for _, name := range internalHeaders {
		h.Del(name)
	}
}
