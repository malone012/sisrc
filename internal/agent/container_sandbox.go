package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// Container isolation execution path (ARTEX-Pro parity).
//
// When the control plane configures a Sandbox Supervisor, every isolated task's
// agent run lazily creates one disposable Runner container (non-root, read-only
// rootfs, CPU/memory/pids limits, isolated task network). Bash commands are
// forwarded to that Runner; the host only spawns a tiny `sisrc sandbox-exec`
// helper so the SDK background-task manager keeps working. File tools keep
// operating on the host run directory, which the Runner bind-mounts at the same
// absolute path. If Runner creation fails, shell commands fail closed (never
// fall back to the host).

// ContainerRunnerHandle is what the control plane's factory returns for one run.
type ContainerRunnerHandle struct {
	Enabled  bool
	Endpoint string
	Token    string
	Release  func()
}

// ContainerRunnerFactory creates a Runner for (task, intent) bound to workspace.
// Enabled=false means the task is not sandbox-isolated or no container runtime
// is configured, so the host tool stays in use.
type ContainerRunnerFactory func(ctx context.Context, taskID, intentID int64, workspace string) (ContainerRunnerHandle, error)

var (
	containerFactoryMu sync.RWMutex
	containerFactory   ContainerRunnerFactory
)

// SetContainerRunnerFactory installs the control-plane factory. Passing nil
// disables container-isolated Bash rewriting.
func SetContainerRunnerFactory(f ContainerRunnerFactory) {
	containerFactoryMu.Lock()
	containerFactory = f
	containerFactoryMu.Unlock()
}

func containerRunnerFactory() ContainerRunnerFactory {
	containerFactoryMu.RLock()
	defer containerFactoryMu.RUnlock()
	return containerFactory
}

// containerSandboxReady reports whether the container path is configured at all.
func containerSandboxReady() bool { return containerRunnerFactory() != nil }

type containerSandboxRunKey struct{}

type containerSandboxRun struct {
	mu       sync.Mutex
	taskID   int64
	intentID int64
	handle   *ContainerRunnerHandle
	closed   bool
}

// WithContainerSandboxRun binds a per-run container session to ctx and returns
// a cleanup func that releases the Runner container.
func WithContainerSandboxRun(ctx context.Context, taskID, intentID int64) (context.Context, func()) {
	st := &containerSandboxRun{taskID: taskID, intentID: intentID}
	return context.WithValue(ctx, containerSandboxRunKey{}, st), st.Close
}

func containerSandboxRunFrom(ctx context.Context) *containerSandboxRun {
	st, _ := ctx.Value(containerSandboxRunKey{}).(*containerSandboxRun)
	return st
}

func (s *containerSandboxRun) runner(ctx context.Context, workspace string) (*ContainerRunnerHandle, error) {
	f := containerRunnerFactory()
	if f == nil {
		return &ContainerRunnerHandle{}, nil
	}
	ws := strings.TrimSpace(workspace)
	if ws == "" {
		return nil, errors.New("工作目录为空，无法绑定 Runner 容器")
	}
	abs, err := filepath.Abs(ws)
	if err != nil {
		return nil, fmt.Errorf("解析工作目录失败: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handle != nil {
		return s.handle, nil
	}
	if s.closed {
		return nil, errors.New("本次运行已结束")
	}
	h, err := f(ctx, s.taskID, s.intentID, abs)
	if err != nil {
		return nil, err
	}
	s.handle = &h
	if h.Enabled {
		log.Printf("[sandbox-runner] task %d intent %d: runner ready at %s for %s", s.taskID, s.intentID, h.Endpoint, abs)
	}
	return s.handle, nil
}

// Close releases the Runner container created for this run (if any).
func (s *containerSandboxRun) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	h := s.handle
	s.mu.Unlock()
	if h != nil && h.Enabled && h.Release != nil {
		h.Release()
	}
}

// adaptContainerSandboxBaseTools swaps Bash for the Runner-backed variant. It
// runs BEFORE the server's ToolResolve layer so metering/DB decoration wraps the
// sandbox tool (calls inside the container are still metered/audited).
func adaptContainerSandboxBaseTools(tools []actool.CoreTool) []actool.CoreTool {
	if !containerSandboxReady() {
		return tools
	}
	out := make([]actool.CoreTool, 0, len(tools))
	for _, t := range tools {
		if t.Name() == "Bash" {
			out = append(out, newSandboxBashTool(t))
			continue
		}
		out = append(out, t)
	}
	return out
}

// adaptContainerSandboxHostOnlyTools guards tools that would spawn host-side
// processes (interactive shell, Monitor). It runs after ToolResolve because
// shell_* tools are appended there. Non-isolated runs keep using the original
// host implementations.
func adaptContainerSandboxHostOnlyTools(tools []actool.CoreTool) []actool.CoreTool {
	if !containerSandboxReady() {
		return tools
	}
	out := make([]actool.CoreTool, 0, len(tools))
	for _, t := range tools {
		switch t.Name() {
		case "shell_open", "shell_send", "shell_read", "shell_close", "shell_list", "Monitor":
			if _, ok := t.(*hostOnlyGuardedTool); !ok {
				out = append(out, &hostOnlyGuardedTool{host: t})
				continue
			}
		}
		out = append(out, t)
	}
	return out
}

func containerExecTimeoutMS() int { return 30 * 60 * 1000 }

// containerEgressProxyURL rewrites a loopback task-scoped egress proxy URL to
// the Docker task-network gateway so commands inside the Runner reach the same
// audited/recording proxy the host tools use.
func containerEgressProxyURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return ""
	}
	host := u.Hostname()
	if host == "127.0.0.1" || host == "localhost" || host == "::1" {
		gateway := strings.TrimSpace(os.Getenv("SISRC_SANDBOX_TASK_GATEWAY"))
		if gateway == "" {
			gateway = "172.28.0.1"
		}
		u.Host = gateway + ":" + u.Port()
	}
	return u.String()
}

func sandboxHelperEnv(handle *ContainerRunnerHandle, command, workspace string, ri RunInfo) []string {
	env := []string{
		"SISRC_SANDBOX_RUNNER_ENDPOINT=" + handle.Endpoint,
		"SISRC_SANDBOX_RUNNER_TOKEN=" + handle.Token,
		"SISRC_SANDBOX_COMMAND=" + command,
		"SISRC_SANDBOX_WORKDIR=" + workspace,
		"SISRC_SANDBOX_TIMEOUT_MS=" + strconv.Itoa(containerExecTimeoutMS()),
	}
	if ri.NetworkRestricted {
		if proxy := containerEgressProxyURL(ri.EgressProxy); proxy != "" {
			env = append(env, "SISRC_SANDBOX_PROXY_URL="+proxy)
		}
	}
	if strings.TrimSpace(ri.EgressCACert) != "" {
		env = append(env, "SISRC_SANDBOX_CA_FILE=/run/sisrc/egress-ca.pem")
	}
	return env
}

func newSandboxBashTool(host actool.CoreTool) actool.CoreTool {
	desc := host.Description() + "\n\n【容器隔离】命令在一次性 Runner 容器内执行（非 root、只读根文件系统、资源受限），工作目录与宿主机共享；不支持交互式输入，标准输入不可用；run_in_background 由宿主机任务包装器转发，最长单次执行 30 分钟。"
	props := map[string]any{
		"command":    map[string]any{"type": "string", "description": "The shell command to execute inside the isolated runner container."},
		"timeout_ms": map[string]any{"type": "integer", "description": "Timeout in ms (default 120000, max 600000)."},
	}
	if !actool.BackgroundTasksDisabled() {
		props["run_in_background"] = map[string]any{
			"type":        "boolean",
			"description": "Run in the background and return immediately; read its output later with TaskOutput or Read, and you are notified when it completes.",
		}
	}
	return actool.Build(actool.Spec{
		Name:        "Bash",
		Description: desc,
		Prompt:      host.Prompt(),
		Schema: map[string]any{
			"type":       "object",
			"properties": props,
			"required":   []any{"command"},
		},
		Permissions: func(_ context.Context, in json.RawMessage, _ permission.Context) permission.Decision {
			var parsed struct {
				Command string `json:"command"`
			}
			_ = json.Unmarshal(in, &parsed)
			return permission.AskUser("run shell command in isolated sandbox: " + parsed.Command)
		},
		Run: func(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return runSandboxBash(ctx, input, tc, host)
		},
	})
}

func runSandboxBash(ctx context.Context, input json.RawMessage, tc *actool.ToolContext, host actool.CoreTool) (actool.Result, error) {
	var in struct {
		Command         string `json:"command"`
		TimeoutMS       int    `json:"timeout_ms"`
		RunInBackground bool   `json:"run_in_background"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Result{}, err
	}
	if strings.TrimSpace(in.Command) == "" {
		return actool.Errorf("Error: command is required"), nil
	}
	st := containerSandboxRunFrom(ctx)
	if st == nil {
		return host.Call(ctx, input, tc)
	}
	workspace := ""
	if tc != nil {
		workspace = tc.WorkingDir
	}
	ri := RunInfoFrom(ctx)
	handle, err := st.runner(ctx, workspace)
	if err != nil {
		return actool.Errorf("【容器隔离】无法启动 Runner 容器，命令未执行：" + err.Error()), nil
	}
	if handle == nil || !handle.Enabled {
		return host.Call(ctx, input, tc)
	}
	if tc != nil {
		workspace = tc.WorkingDir
	}
	abs, err := filepath.Abs(workspace)
	if err != nil {
		return actool.Errorf("【容器隔离】工作目录无效：" + err.Error()), nil
	}
	workspace = abs
	exe := strings.TrimSpace(os.Getenv("SISRC_SANDBOX_EXEC_HELPER"))
	if exe == "" {
		exe, err = os.Executable()
		if err != nil {
			return actool.Errorf("【容器隔离】无法定位 sisrc 可执行文件：" + err.Error()), nil
		}
	}
	helperEnv := sandboxHelperEnv(handle, in.Command, workspace, ri)
	timeout := 120 * time.Second
	if in.TimeoutMS > 0 {
		timeout = time.Duration(in.TimeoutMS) * time.Millisecond
		if timeout > 600*time.Second {
			timeout = 600 * time.Second
		}
	}
	helperCmd := shellQuoteArg(exe) + " sandbox-exec"
	if tc != nil && tc.Tasks != nil && !actool.BackgroundTasksDisabled() {
		return runSandboxBashManaged(ctx, tc, helperCmd, workspace, helperEnv, in.Command, timeout, in.RunInBackground)
	}
	return runSandboxBashSync(ctx, helperCmd, workspace, helperEnv, timeout)
}

func runSandboxBashManaged(ctx context.Context, tc *actool.ToolContext, helperCmd, workspace string, env []string, command string, timeout time.Duration, explicitBG bool) (actool.Result, error) {
	spec := actool.SpawnSpec{Command: helperCmd, Kind: actool.KindBash, WorkingDir: workspace, Description: shortBashLabel(command), Env: env}
	if explicitBG {
		t, err := tc.Tasks.Spawn(spec)
		if err != nil {
			return actool.Errorf("Error: failed to start sandboxed background command: " + err.Error()), nil
		}
		tc.Tasks.Background(t.ID)
		return actool.Text(fmt.Sprintf("Running in background in isolated container as %s. Output file: %s\nUse TaskOutput{task_id:%q} or Read to read its output; you are notified when it completes.", t.ID, t.OutputPath, t.ID)), nil
	}
	t, finished, output, err := tc.Tasks.RunForeground(ctx, spec, timeout)
	if err != nil {
		if t != nil {
			tc.Tasks.Forget(t.ID)
		}
		return actool.Errorf("Error: " + err.Error()), nil
	}
	if finished {
		info, _ := tc.Tasks.Get(t.ID)
		tc.Tasks.Forget(t.ID)
		if info.Status == actool.TaskFailed {
			if strings.TrimSpace(output) == "" {
				output = "(no output)"
			}
			return actool.Errorf(fmt.Sprintf("%s\n\n[exit code %d]", actool.Capture(tc, output), info.ExitCode)), nil
		}
		if strings.TrimSpace(output) == "" {
			output = "(command produced no output)"
		}
		return actool.Text(actool.Capture(tc, output)), nil
	}
	if autoBackgroundAllowedSandbox(command) {
		tc.Tasks.Background(t.ID)
		return actool.Text(fmt.Sprintf("Command still running after %s; moved to background as %s. Output file: %s\nUse TaskOutput{task_id:%q} to read it; you are notified when it completes.", timeout, t.ID, t.OutputPath, t.ID)), nil
	}
	out, _ := tc.Tasks.Output(t.ID, 0)
	tc.Tasks.Kill(t.ID)
	tc.Tasks.Forget(t.ID)
	return actool.Errorf(actool.Capture(tc, out) + fmt.Sprintf("\n\n[command timed out after %s]", timeout)), nil
}

func runSandboxBashSync(ctx context.Context, helperCmd, workspace string, env []string, timeout time.Duration) (actool.Result, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, "sh", "-c", helperCmd)
	cmd.Dir = workspace
	cmd.Env = append(os.Environ(), env...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	out := buf.String()
	if cctx.Err() == context.DeadlineExceeded {
		return actool.Errorf(out + fmt.Sprintf("\n\n[command timed out after %s]", timeout)), nil
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			if out == "" {
				out = "(no output)"
			}
			return actool.Errorf(fmt.Sprintf("%s\n\n[exit code %d]", out, ee.ExitCode())), nil
		}
		return actool.Errorf(fmt.Sprintf("%s\n\n[failed to run: %v]", out, err)), nil
	}
	if strings.TrimSpace(out) == "" {
		out = "(command produced no output)"
	}
	return actool.Text(out), nil
}

func autoBackgroundAllowedSandbox(command string) bool {
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return false
	}
	return fields[0] != "sleep"
}

func shortBashLabel(command string) string {
	text := strings.Join(strings.Fields(command), " ")
	if len(text) > 80 {
		return text[:80] + "…"
	}
	return text
}

func shellQuoteArg(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// hostOnlyGuardedTool lets host-process tools (interactive shell, Monitor) stay
// in the tool list for non-isolated tasks but refuses them inside isolated runs
// so no host shell can be opened outside the container.
type hostOnlyGuardedTool struct{ host actool.CoreTool }

func (t *hostOnlyGuardedTool) Name() string                       { return t.host.Name() }
func (t *hostOnlyGuardedTool) Description() string                { return t.host.Description() }
func (t *hostOnlyGuardedTool) Prompt() string                     { return t.host.Prompt() }
func (t *hostOnlyGuardedTool) InputSchema() map[string]any        { return t.host.InputSchema() }
func (t *hostOnlyGuardedTool) IsReadOnly(in json.RawMessage) bool { return t.host.IsReadOnly(in) }
func (t *hostOnlyGuardedTool) IsConcurrencySafe(in json.RawMessage) bool {
	return t.host.IsConcurrencySafe(in)
}
func (t *hostOnlyGuardedTool) CheckPermissions(ctx context.Context, in json.RawMessage, pc permission.Context) permission.Decision {
	return t.host.CheckPermissions(ctx, in, pc)
}

func (t *hostOnlyGuardedTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	st := containerSandboxRunFrom(ctx)
	if st != nil {
		workspace := ""
		if tc != nil {
			workspace = tc.WorkingDir
		}
		handle, err := st.runner(ctx, workspace)
		if err != nil {
			return actool.Errorf("【容器隔离】无法启动 Runner 容器，操作未执行：" + err.Error()), nil
		}
		if handle != nil && handle.Enabled {
			return actool.Errorf("【容器隔离】任务已在一次性 Runner 容器中执行，工具 " + t.host.Name() + " 会在宿主机开进程，已禁用。请改用 Bash（容器内执行，支持 run_in_background 与 TaskOutput/TaskStop）。"), nil
		}
	}
	return t.host.Call(ctx, in, tc)
}
