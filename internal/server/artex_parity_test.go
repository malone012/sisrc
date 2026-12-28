package server

import (
	"strings"
	"testing"

	"github.com/dukeimp/sisrc/internal/db"
)

func TestRedactSecurityDetail(t *testing.T) {
	in := "GET https://target.example.com/api?token=abc123&secret=xyz HTTP/1.1 Authorization: Bearer supersecret"
	out := redactSecurityDetail(in)
	if strings.Contains(out, "abc123") || strings.Contains(out, "supersecret") || strings.Contains(out, "token=xyz") {
		t.Fatalf("detail not fully redacted: %s", out)
	}
	if !strings.Contains(out, "[REDACTED_URL]") || !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("expected redaction markers: %s", out)
	}
}

func TestArchiveFormatVersionSix(t *testing.T) {
	if db.TaskArchiveFormatVersion != 6 {
		t.Fatalf("expected archive format 6, got %d", db.TaskArchiveFormatVersion)
	}
	for _, v := range []int{1, 2, 3, 4, 5, 6} {
		if !db.IsTaskArchiveFormatSupported(v) {
			t.Fatalf("format %d should be restorable", v)
		}
	}
}
