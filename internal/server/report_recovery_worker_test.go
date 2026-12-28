package server

import (
	"strings"
	"testing"
)

func TestDeterministicRecoveryReport(t *testing.T) {
	body := deterministicRecoveryReport(map[string]string{
		"finding_name":           "SQL 注入",
		"vulnerability_class":    "sqli",
		"severity":               "high",
		"scenario":               "pentest",
		"summary":                "登录接口存在注入",
		"evidence":               "POST /login id=1' OR '1'='1",
		"target_honeypot_verdict": "suspected",
	})
	for _, want := range []string{"SQL 注入", "sqli", "high", "pentest", "登录接口存在注入", "POST /login", "疑似蜜罐"} {
		if !strings.Contains(body, want) {
			t.Fatalf("report missing %q: %s", want, body)
		}
	}
	empty := deterministicRecoveryReport(map[string]string{})
	if !strings.Contains(empty, "证据不足，需人工复核") {
		t.Fatalf("empty evidence should state insufficient evidence: %s", empty)
	}
}
