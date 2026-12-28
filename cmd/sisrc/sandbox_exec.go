package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/dukeimp/sisrc/internal/sandboxruntime"
)

// sandbox-exec is the tiny host-side launcher the container-isolated Bash tool
// spawns. The target shell command itself never runs on the host: this process
// forwards it to the disposable Runner container over the capability-token HTTP
// contract and mirrors stdout/stderr/exit code. Running it through the SDK task
// manager keeps TaskOutput/TaskStop/timeout-auto-background working unchanged,
// and killing this process cancels the HTTP request, which makes the Runner kill
// the container-side command.
func runSandboxExec() int {
	endpoint := strings.TrimSpace(os.Getenv("SISRC_SANDBOX_RUNNER_ENDPOINT"))
	token := strings.TrimSpace(os.Getenv("SISRC_SANDBOX_RUNNER_TOKEN"))
	command := os.Getenv("SISRC_SANDBOX_COMMAND")
	workdir := strings.TrimSpace(os.Getenv("SISRC_SANDBOX_WORKDIR"))
	timeoutMS, _ := strconv.Atoi(strings.TrimSpace(os.Getenv("SISRC_SANDBOX_TIMEOUT_MS")))
	if timeoutMS <= 0 {
		timeoutMS = 30 * 60 * 1000
	}
	if endpoint == "" || token == "" {
		fmt.Fprintln(os.Stderr, "sandbox-exec: runner endpoint/token missing")
		return 125
	}
	if strings.TrimSpace(command) == "" {
		fmt.Fprintln(os.Stderr, "sandbox-exec: command is empty")
		return 125
	}
	req := sandboxruntime.ExecRequest{
		Command: "/bin/sh", Args: []string{"-c", command},
		Workdir: workdir, TimeoutMS: timeoutMS,
	}
	env := map[string]string{}
	if proxy := strings.TrimSpace(os.Getenv("SISRC_SANDBOX_PROXY_URL")); proxy != "" {
		for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"} {
			env[k] = proxy
		}
		env["NO_PROXY"] = "127.0.0.1,localhost"
		env["no_proxy"] = "127.0.0.1,localhost"
		env["NODE_USE_ENV_PROXY"] = "1"
	}
	if ca := strings.TrimSpace(os.Getenv("SISRC_SANDBOX_CA_FILE")); ca != "" {
		env["SISRC_RECORD_CA"] = ca
		for _, k := range []string{"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS"} {
			env[k] = ca
		}
	}
	if len(env) > 0 {
		req.Env = env
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMS)*time.Millisecond+20*time.Second)
	defer cancel()
	var out sandboxruntime.ExecResponse
	var err error
	for attempt := 0; attempt < 6; attempt++ {
		out, err = sandboxruntime.ExecRunner(ctx, endpoint, token, req)
		if err == nil || errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
			break
		}
		// The Supervisor returns as soon as `docker run -d` does; the Runner HTTP
		// listener can need a moment to come up on a fresh container.
		if !strings.Contains(err.Error(), "connection refused") && !strings.Contains(err.Error(), "no such host") && attempt > 0 {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(300 * time.Millisecond):
		}
	}
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			fmt.Fprintf(os.Stderr, "sandbox-exec: runner call timed out after %s\n", time.Duration(timeoutMS)*time.Millisecond)
			return 124
		}
		fmt.Fprintf(os.Stderr, "sandbox-exec: %v\n", err)
		return 125
	}
	if out.Stdout != "" {
		_, _ = os.Stdout.WriteString(out.Stdout)
	}
	if out.Stderr != "" {
		_, _ = os.Stderr.WriteString(out.Stderr)
	}
	if out.Error != "" {
		fmt.Fprintf(os.Stderr, "\nsandbox-exec: %s\n", out.Error)
	}
	if out.ExitCode != 0 {
		return out.ExitCode
	}
	return 0
}
