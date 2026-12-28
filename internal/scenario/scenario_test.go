package scenario

import "testing"

func TestParseAndStrict(t *testing.T) {
	cases := map[string]Mode{
		"":            ModeSRC,
		"src":         ModeSRC,
		" PENTEST ":   ModePentest,
		"web-pentest": ModePentest,
		"内网":          ModeIntranet,
		"sast":        ModeAudit,
		"high-risk":   ModeHighRisk,
		"miniprogram": ModeMobile,
		"AI应用":        ModeAI,
		"unknown":     ModeSRC,
	}
	for in, want := range cases {
		if got := Parse(in); got != want {
			t.Fatalf("Parse(%q)=%q, want %q", in, got, want)
		}
	}
	if m, ok := ParseStrict("unknown"); ok || m != ModeSRC {
		t.Fatalf("ParseStrict unknown = (%q,%v), want src,false", m, ok)
	}
	if m, ok := ParseStrict("audit"); !ok || m != ModeAudit {
		t.Fatalf("ParseStrict audit = (%q,%v)", m, ok)
	}
}

func TestResolve(t *testing.T) {
	if got := Resolve("src", "测试 Android App 的接口"); got != ModeMobile {
		t.Fatalf("src + mobile goal resolved to %q", got)
	}
	if got := Resolve("audit", "测试 Android App 的源码"); got != ModeAudit {
		t.Fatalf("explicit audit should not be overridden, got %q", got)
	}
	if got := Resolve("", "https://example.com"); got != ModeSRC {
		t.Fatalf("empty mode resolved to %q", got)
	}
}

func TestNamesAndLabels(t *testing.T) {
	if len(All()) != 7 {
		t.Fatalf("expected 7 scenarios, got %d", len(All()))
	}
	for _, m := range All() {
		if !m.Valid() {
			t.Fatalf("mode %q should be valid", m)
		}
		if m.Label() == "" || m.Desc() == "" {
			t.Fatalf("mode %q missing label/desc", m)
		}
	}
	if ModeMobile.KeepsMobileTools() != true || ModeSRC.KeepsMobileTools() {
		t.Fatal("KeepsMobileTools mismatch")
	}
}
