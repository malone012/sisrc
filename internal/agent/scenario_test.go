package agent

import (
	"context"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/dukeimp/sisrc/internal/scenario"
)

func toolNames(tools []actool.CoreTool) map[string]bool {
	out := make(map[string]bool, len(tools))
	for _, tool := range tools {
		out[tool.Name()] = true
	}
	return out
}

func TestScenarioFromContext(t *testing.T) {
	ctx := context.Background()
	if got := ScenarioFrom(ctx); got != scenario.ModeSRC {
		t.Fatalf("default scenario = %q, want src", got)
	}
	ctx = WithScenario(ctx, scenario.ModeAudit)
	if got := ScenarioFrom(ctx); got != scenario.ModeAudit {
		t.Fatalf("injected scenario = %q, want audit", got)
	}
}

func TestDropScenarioToolsByMode(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	all := append(ts.WorkerTools(), ts.wafw00fProbe())
	if !toolNames(all)["detect_wafw00f"] {
		t.Fatal("baseline worker tools should include detect_wafw00f")
	}

	ts.SetScenario(scenario.ModeSRC)
	if !toolNames(ts.DropScenarioTools(all))["detect_wafw00f"] {
		t.Fatal("src should keep detect_wafw00f")
	}

	ts.SetScenario(scenario.ModeAudit)
	audit := toolNames(ts.DropScenarioTools(all))
	if audit["detect_wafw00f"] {
		t.Fatal("audit should drop detect_wafw00f")
	}
	for _, common := range []string{"report_finding", "record_fact", "list_findings", "list_assets"} {
		if !audit[common] {
			t.Fatalf("audit should keep common tool %q", common)
		}
	}
}

func TestWorkerDefaultToolsByMode(t *testing.T) {
	src := toolNames(workerDefaultTools(scenario.ModeSRC))
	for _, excluded := range []string{"MultiEdit", "Glob", "Grep"} {
		if src[excluded] {
			t.Fatalf("src worker should not expose %q", excluded)
		}
	}
	audit := toolNames(workerDefaultTools(scenario.ModeAudit))
	for _, included := range []string{"MultiEdit", "Glob", "Grep", "Read", "Edit", "Bash"} {
		if !audit[included] {
			t.Fatalf("audit worker should expose %q", included)
		}
	}
	if toolNames(workerDefaultTools(scenario.ModePentest))["Glob"] {
		t.Fatal("pentest should keep the trimmed default tool set")
	}
}
