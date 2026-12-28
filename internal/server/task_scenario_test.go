package server

import (
	"testing"

	"github.com/dukeimp/sisrc/internal/scenario"
)

func TestTaskScenarioResolve(t *testing.T) {
	if got := taskScenario(nil); got != scenario.ModeSRC {
		t.Fatalf("nil task scenario = %q, want src", got)
	}
	if got := taskScenario(&Task{Mode: "src", Goal: "测试 Android App 的接口"}); got != scenario.ModeMobile {
		t.Fatalf("src + mobile goal = %q, want mobile", got)
	}
	if got := taskScenario(&Task{Mode: "audit", Description: "源码审计", Goal: "Android App 源码"}); got != scenario.ModeAudit {
		t.Fatalf("explicit audit = %q, want audit", got)
	}
	if got := taskScenario(&Task{Mode: "highrisk", Goal: "拿权限"}); got != scenario.ModeHighRisk {
		t.Fatalf("explicit highrisk = %q", got)
	}
}
