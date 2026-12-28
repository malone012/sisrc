package sandboxruntime

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const RunnerTokenHeader = "X-Sisrc-Runner-Token"

// Runner serves bounded command execution inside a disposable, non-root,
// read-only-rootfs task container. It holds no control-plane, database, LLM or
// JWT credentials.
type Runner struct {
	Token string
	Addr  string
	// WorkRoots bounds the directories a command may run in. Empty means the
	// default {"/tmp"}. The Supervisor adds the per-run workspace and /skills.
	WorkRoots []string
}

// ExecRequest is the bounded command-execution contract between the control
// plane and a Runner container. Command/Args are executed without a host shell;
// the control plane passes Command="/bin/sh", Args=["-c", script] for shell
// commands, Workdir selects the cwd (must sit under one of Runner.WorkRoots).
// Env holds extra KEY=VALUE overrides layered on the container environment.
type ExecRequest struct {
	Command   string            `json:"command"`
	Args      []string          `json:"args"`
	Workdir   string            `json:"workdir,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
	TimeoutMS int               `json:"timeout_ms"`
}

// ExecResponse is the bounded result returned by POST /exec.
type ExecResponse struct {
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	ExitCode int    `json:"exit_code"`
	Error    string `json:"error,omitempty"`
}

const (
	maxRunnerOutput        = 64 << 10
	maxRunnerTimeoutMS     = 30 * 60 * 1000
	defaultRunnerTimeoutMS = 120 * 1000
	maxRunnerEnvEntries    = 32
	maxRunnerEnvValueLen   = 4096
)

var validRunnerEnvKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

func (r *Runner) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, req *http.Request) {
		if !r.authorized(req) {
			http.Error(w, "invalid runner capability", http.StatusUnauthorized)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ready": true, "protocol_version": ProtocolVersion,
			"non_root": os.Getuid() != 0,
		})
	})
	mux.HandleFunc("POST /exec", r.exec)
	mux.HandleFunc("POST /probe", r.probe)
	return mux
}

func (r *Runner) authorized(req *http.Request) bool {
	if r.Token == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(req.Header.Get(RunnerTokenHeader)), []byte(r.Token)) == 1
}

func (r *Runner) exec(w http.ResponseWriter, req *http.Request) {
	if !r.authorized(req) {
		http.Error(w, "invalid runner capability", http.StatusUnauthorized)
		return
	}
	var in ExecRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, req.Body, 64<<10)).Decode(&in); err != nil {
		http.Error(w, "invalid exec request", http.StatusBadRequest)
		return
	}
	command := strings.TrimSpace(in.Command)
	if command == "" || strings.ContainsRune(command, 0) || len(in.Args) > 128 {
		http.Error(w, "invalid command", http.StatusBadRequest)
		return
	}
	for _, a := range in.Args {
		if strings.ContainsRune(a, 0) || len(a) > 128<<10 {
			http.Error(w, "invalid argument", http.StatusBadRequest)
			return
		}
	}
	workdir := strings.TrimSpace(in.Workdir)
	if workdir == "" {
		workdir = "/tmp"
	}
	if !path.IsAbs(workdir) || strings.ContainsRune(workdir, 0) {
		http.Error(w, "invalid workdir", http.StatusBadRequest)
		return
	}
	workdir = path.Clean(workdir)
	if !r.workdirAllowed(workdir) {
		http.Error(w, "workdir outside allowed roots", http.StatusForbidden)
		return
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(workdir); err != nil || !fi.IsDir() {
			http.Error(w, "workdir not found", http.StatusBadRequest)
			return
		}
	}
	if len(in.Env) > maxRunnerEnvEntries {
		http.Error(w, "too many env entries", http.StatusBadRequest)
		return
	}
	for k, v := range in.Env {
		if !validRunnerEnvKey.MatchString(k) || strings.ContainsRune(v, 0) || len(v) > maxRunnerEnvValueLen {
			http.Error(w, "invalid env entry", http.StatusBadRequest)
			return
		}
	}
	timeout := time.Duration(in.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = time.Duration(defaultRunnerTimeoutMS) * time.Millisecond
	}
	if timeout > time.Duration(maxRunnerTimeoutMS)*time.Millisecond {
		timeout = time.Duration(maxRunnerTimeoutMS) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(req.Context(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, command, in.Args...)
	cmd.Dir = workdir
	if len(in.Env) > 0 {
		env := os.Environ()
		for k, v := range in.Env {
			env = append(env, k+"="+v)
		}
		cmd.Env = env
	}
	var stdout, stderr boundedBuffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	out := ExecResponse{Stdout: stdout.String(), Stderr: stderr.String()}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			out.ExitCode = exitErr.ExitCode()
		} else if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			out.Error = "execution timeout"
			out.ExitCode = 124
		} else {
			out.Error = err.Error()
			out.ExitCode = 126
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// workdirAllowed reports whether workdir sits under one of the configured roots.
func (r *Runner) workdirAllowed(workdir string) bool {
	roots := r.WorkRoots
	if len(roots) == 0 {
		roots = []string{"/tmp"}
	}
	for _, root := range roots {
		root = strings.TrimSpace(root)
		if root == "" || !path.IsAbs(root) {
			continue
		}
		root = path.Clean(root)
		if workdir == root || strings.HasPrefix(workdir, root+"/") {
			return true
		}
	}
	return false
}

type boundedBuffer struct {
	data []byte
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	remaining := maxRunnerOutput - len(b.data)
	if remaining <= 0 {
		return len(p), nil
	}
	if len(p) > remaining {
		p = p[:remaining]
	}
	b.data = append(b.data, p...)
	return len(p), nil
}

func (b *boundedBuffer) String() string { return string(b.data) }

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (r *Runner) probe(w http.ResponseWriter, req *http.Request) {
	if !r.authorized(req) {
		http.Error(w, "invalid runner capability", http.StatusUnauthorized)
		return
	}
	var in ProbeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, req.Body, 8<<10)).Decode(&in); err != nil {
		http.Error(w, "invalid probe request", http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, ProbeTCP(req.Context(), in))
}
