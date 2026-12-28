package honeypot

// HoneypotEvidence carries a bounded HTTP response snapshot when a fixed runner
// rule finds a honeypot clue. It is never deserialized or executed.
type HoneypotEvidence struct {
	Status           int                 `json:"status"`
	Headers          map[string][]string `json:"headers"`
	HeadersTruncated bool                `json:"headers_truncated,omitempty"`
	Body             []byte              `json:"body"`
	BodyTruncated    bool                `json:"body_truncated"`
}
