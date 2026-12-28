package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/dukeimp/sisrc/internal/sandboxruntime"
)

// TestSandboxRunnerE2E exercises the full container-isolated Bash path against
// a real Sandbox Supervisor: factory -> disposable Runner -> host helper ->
// Runner /exec -> container stdout, then Runner removal. Skipped unless
// SISRC_E2E_SANDBOX=1 (it needs a live Supervisor + Docker + runner image).
func TestSandboxRunnerE2E(t *testing.T) {
	if os.Getenv("SISRC_E2E_SANDBOX") != "1" {
		t.Skip("set SISRC_E2E_SANDBOX=1 with a live sandbox runtime to run")
	}
	hostDir := strings.TrimSpace(os.Getenv("SISRC_E2E_HOST_DIR"))
	if hostDir == "" {
		hostDir = "/opt/sisrc-sandbox"
	}
	ws := strings.TrimSpace(os.Getenv("SISRC_E2E_WORKSPACE"))
	if ws == "" {
		t.Fatal("SISRC_E2E_WORKSPACE is required")
	}
	client, err := sandboxruntime.NewSupervisorClient("https://127.0.0.1:8791",
		hostDir+"/certs/control-plane-client.crt", hostDir+"/certs/control-plane-client.key",
		hostDir+"/certs/supervisor-client-ca.crt")
	if err != nil {
		t.Fatalf("supervisor client: %v", err)
	}
	SetContainerRunnerFactory(func(ctx context.Context, taskID, intentID int64, workspace string) (ContainerRunnerHandle, error) {
		h, err := client.CreateRunner(ctx, taskID, intentID, workspace)
		if err != nil {
			return ContainerRunnerHandle{}, err
		}
		return ContainerRunnerHandle{Enabled: true, Endpoint: h.Endpoint, Token: h.Token, Release: func() {
			dctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_ = client.DeleteRunner(dctx, h.Name)
		}}, nil
	})
	defer SetContainerRunnerFactory(nil)

	host := &fakeCoreTool{name: "Bash"}
	tool := newSandboxBashTool(host)
	ctx, closeRun := WithContainerSandboxRun(context.Background(), 7, 0)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: 7})
	defer closeRun()
	in, _ := json.Marshal(map[string]any{"command": "id; pwd; echo sandbox-ok"})
	res, callErr := tool.Call(ctx, in, &actool.ToolContext{WorkingDir: ws})
	if callErr != nil {
		t.Fatalf("call error: %v", callErr)
	}
	out := res.Flatten()
	fmt.Println("E2E OUTPUT:", out)
	if res.IsError || !strings.Contains(out, "uid=65532") || !strings.Contains(out, "sandbox-ok") || !strings.Contains(out, ws) {
		t.Fatalf("unexpected sandbox result (isError=%v): %s", res.IsError, out)
	}
	if host.calls != 0 {
		t.Fatalf("host Bash must not run in isolated mode, calls=%d", host.calls)
	}
}
