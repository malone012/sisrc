package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type fakeCoreTool struct {
	name  string
	calls int
	reply string
}

func (f *fakeCoreTool) Name() string                           { return f.name }
func (f *fakeCoreTool) Description() string                    { return f.name }
func (f *fakeCoreTool) Prompt() string                         { return "" }
func (f *fakeCoreTool) InputSchema() map[string]any            { return map[string]any{"type": "object"} }
func (f *fakeCoreTool) IsReadOnly(json.RawMessage) bool        { return false }
func (f *fakeCoreTool) IsConcurrencySafe(json.RawMessage) bool { return false }
func (f *fakeCoreTool) CheckPermissions(context.Context, json.RawMessage, permission.Context) permission.Decision {
	return permission.Allowed()
}
func (f *fakeCoreTool) Call(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
	f.calls++
	return actool.Text(f.reply), nil
}

func TestContainerEgressProxyURLRewritesLoopback(t *testing.T) {
	t.Setenv("SISRC_SANDBOX_TASK_GATEWAY", "172.28.0.1")
	if got := containerEgressProxyURL("http://127.0.0.1:45503"); got != "http://172.28.0.1:45503" {
		t.Fatalf("loopback proxy should map to task gateway, got %q", got)
	}
	if got := containerEgressProxyURL("http://10.0.0.5:8080"); got != "http://10.0.0.5:8080" {
		t.Fatalf("non-loopback proxy must stay unchanged, got %q", got)
	}
	if got := containerEgressProxyURL(""); got != "" {
		t.Fatalf("empty proxy should stay empty, got %q", got)
	}
}

func TestContainerBashFallsBackWhenTaskNotIsolated(t *testing.T) {
	SetContainerRunnerFactory(func(context.Context, int64, int64, string) (ContainerRunnerHandle, error) {
		return ContainerRunnerHandle{Enabled: false}, nil
	})
	defer SetContainerRunnerFactory(nil)
	host := &fakeCoreTool{name: "Bash", reply: "host-used"}
	wrapped := newSandboxBashTool(host)
	ctx, closeRun := WithContainerSandboxRun(context.Background(), 7, 3)
	defer closeRun()
	res, err := wrapped.Call(ctx, json.RawMessage(`{"command":"echo hi"}`), &actool.ToolContext{WorkingDir: t.TempDir()})
	if err != nil || !strings.Contains(res.Flatten(), "host-used") || host.calls != 1 {
		t.Fatalf("expected host fallback, got %q calls=%d err=%v", res.Flatten(), host.calls, err)
	}
}

func TestContainerBashFailsClosedOnRunnerError(t *testing.T) {
	SetContainerRunnerFactory(func(context.Context, int64, int64, string) (ContainerRunnerHandle, error) {
		return ContainerRunnerHandle{}, errors.New("supervisor down")
	})
	defer SetContainerRunnerFactory(nil)
	host := &fakeCoreTool{name: "Bash", reply: "host-used"}
	wrapped := newSandboxBashTool(host)
	ctx, closeRun := WithContainerSandboxRun(context.Background(), 7, 3)
	defer closeRun()
	res, _ := wrapped.Call(ctx, json.RawMessage(`{"command":"echo hi"}`), &actool.ToolContext{WorkingDir: t.TempDir()})
	if host.calls != 0 || !res.IsError || !strings.Contains(res.Flatten(), "容器隔离") {
		t.Fatalf("isolated run must fail closed, host calls=%d res=%q", host.calls, res.Flatten())
	}
}

func TestHostOnlyToolBlockedWhenRunnerEnabled(t *testing.T) {
	SetContainerRunnerFactory(func(context.Context, int64, int64, string) (ContainerRunnerHandle, error) {
		return ContainerRunnerHandle{Enabled: true, Endpoint: "http://172.28.0.9:8797", Token: "t", Release: func() {}}, nil
	})
	defer SetContainerRunnerFactory(nil)
	host := &fakeCoreTool{name: "shell_open", reply: "host-shell"}
	guarded := &hostOnlyGuardedTool{host: host}
	ctx, closeRun := WithContainerSandboxRun(context.Background(), 7, 3)
	defer closeRun()
	res, _ := guarded.Call(ctx, json.RawMessage(`{}`), &actool.ToolContext{WorkingDir: t.TempDir()})
	if host.calls != 0 || !res.IsError {
		t.Fatalf("host-only tool must be refused in isolated run, calls=%d res=%q", host.calls, res.Flatten())
	}
}
