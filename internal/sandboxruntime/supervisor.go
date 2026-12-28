package sandboxruntime

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	validRunnerName = regexp.MustCompile(`^sisrc-runner-[a-f0-9]{16}$`)
	validAddress    = regexp.MustCompile(`^[A-Za-z0-9._:/-]+$`)
	validRuntime    = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
)

// SupervisorConfig binds one Supervisor instance to its Docker daemon,
// egress gateway and resource profile.
type SupervisorConfig struct {
	Addr            string
	Instance        string
	DockerBin       string
	RunnerImage     string
	TaskNetworkPool string
	EgressURL       string
	CertsDir        string
	CPUs            float64
	Memory          string
	Pids            int
	TLSCert         string
	TLSKey          string
	TLSClientCA     string
	// A3 gVisor optional runtime (e.g. "runsc"); empty uses Docker default.
	Runtime string
	// A4 task-level scratch and read-only skills snapshot host paths.
	SkillsSource  string
	SnapshotsRoot string
	// WorkspaceRoot bounds which host directories a Runner may bind-mount as its
	// writable working directory (the control-plane run/task work dir).
	WorkspaceRoot string
	// EgressCA optionally bind-mounts the recording proxy CA bundle at
	// /run/sisrc/sandbox/mitm-ca.pem so HTTPS through the recording proxy works.
	EgressCA string
}

// Supervisor manages disposable Runner containers via the Docker daemon socket.
type Supervisor struct {
	Cfg     SupervisorConfig
	tls     *http.Server
	mu      sync.Mutex
	runners map[string]runnerRecord
}

type runnerRecord struct {
	Name        string `json:"name"`
	ContainerID string `json:"container_id"`
	TaskID      int64  `json:"task_id"`
	IntentID    int64  `json:"intent_id"`
	Endpoint    string `json:"endpoint"`
	CreatedAt   string `json:"created_at"`
}

type createRunnerReq struct {
	TaskID    int64  `json:"task_id"`
	IntentID  int64  `json:"intent_id"`
	Workspace string `json:"workspace,omitempty"`
}

func NewSupervisor(cfg SupervisorConfig) (*Supervisor, error) {
	if cfg.DockerBin == "" {
		cfg.DockerBin = "docker"
	}
	if cfg.RunnerImage == "" || cfg.TaskNetworkPool == "" || cfg.EgressURL == "" {
		return nil, errors.New("runner image, task network pool and egress URL are required")
	}
	if cfg.CPUs <= 0 || cfg.CPUs > 64 || cfg.Pids < 16 || cfg.Pids > 8192 {
		return nil, errors.New("invalid runner resource limits")
	}
	if !validAddress.MatchString(cfg.EgressURL) || !validAddress.MatchString(cfg.TaskNetworkPool) {
		return nil, errors.New("invalid egress URL or task network pool")
	}
	if cfg.Runtime != "" && !validRuntime.MatchString(cfg.Runtime) {
		return nil, errors.New("invalid container runtime name")
	}
	tlsCfg, err := LoadServerTLS(cfg.TLSCert, cfg.TLSKey, cfg.TLSClientCA)
	if err != nil {
		return nil, err
	}
	s := &Supervisor{Cfg: cfg, runners: map[string]runnerRecord{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.health)
	mux.HandleFunc("POST /runners", s.createRunner)
	mux.HandleFunc("GET /runners", s.listRunners)
	mux.HandleFunc("DELETE /runners/{name}", s.deleteRunner)
	s.tls = &http.Server{
		Addr:              cfg.Addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         tlsCfg,
	}
	return s, nil
}

func (s *Supervisor) Serve() error                    { return s.tls.ListenAndServeTLS("", "") }
func (s *Supervisor) Close(ctx context.Context) error { return s.tls.Shutdown(ctx) }

func (s *Supervisor) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ready":                     true,
		"protocol_version":          ProtocolVersion,
		"instance":                  s.Cfg.Instance,
		"non_root_required":         true,
		"read_only_root_required":   true,
		"root_filesystem_read_only": true,
		"workspace_ready":           true,
		"runner_image":              s.Cfg.RunnerImage,
		"runtime":                   s.Cfg.Runtime,
	})
}

func (s *Supervisor) createRunner(w http.ResponseWriter, r *http.Request) {
	var in createRunnerReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&in); err != nil {
		http.Error(w, "invalid runner request", http.StatusBadRequest)
		return
	}
	var randBytes [8]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		http.Error(w, "cannot generate runner identity", http.StatusInternalServerError)
		return
	}
	name := "sisrc-runner-" + hex.EncodeToString(randBytes[:])
	workspace := strings.TrimSpace(in.Workspace)
	if workspace != "" {
		clean := path.Clean(workspace)
		if !path.IsAbs(workspace) || clean != workspace || strings.Contains(workspace, "..") {
			http.Error(w, "invalid workspace path", http.StatusBadRequest)
			return
		}
		if s.Cfg.WorkspaceRoot != "" {
			root := path.Clean(s.Cfg.WorkspaceRoot)
			if workspace != root && !strings.HasPrefix(workspace, root+"/") {
				http.Error(w, "workspace outside allowed root", http.StatusBadRequest)
				return
			}
		}
		if fi, err := os.Stat(workspace); err != nil || !fi.IsDir() {
			http.Error(w, "workspace does not exist", http.StatusBadRequest)
			return
		}
	}
	var tokenBytes [32]byte
	if _, err := rand.Read(tokenBytes[:]); err != nil {
		http.Error(w, "cannot generate runner capability", http.StatusInternalServerError)
		return
	}
	token := hex.EncodeToString(tokenBytes[:])
	args := []string{"run", "-d", "--name", name}
	if s.Cfg.Runtime != "" {
		args = append(args, "--runtime", s.Cfg.Runtime)
	}
	args = append(args,
		"--read-only",
		"--user", "65532:65532",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges:true",
		"--cpus", strconv.FormatFloat(s.Cfg.CPUs, 'f', 2, 64),
		"--memory", s.Cfg.Memory,
		"--pids-limit", strconv.Itoa(s.Cfg.Pids),
		"--network", s.Cfg.TaskNetworkPool,
		"--tmpfs", "/tmp:rw,nosuid,nodev,mode=1777,size=64m",
		"-e", "SISRC_EGRESS_URL="+s.Cfg.EgressURL,
		"-e", "HTTP_PROXY="+s.Cfg.EgressURL,
		"-e", "HTTPS_PROXY="+s.Cfg.EgressURL,
		"-e", "http_proxy="+s.Cfg.EgressURL,
		"-e", "https_proxy="+s.Cfg.EgressURL,
		"-e", "NO_PROXY=127.0.0.1,localhost",
		"-e", "SISRC_TASK_ID="+strconv.FormatInt(in.TaskID, 10),
		"-v", s.Cfg.CertsDir+":/run/sisrc/sandbox:ro",
	)
	if s.Cfg.SnapshotsRoot != "" {
		scratch := filepath.Join(s.Cfg.SnapshotsRoot, name, "scratch")
		if err := os.MkdirAll(scratch, 0o700); err != nil {
			http.Error(w, "create runner scratch failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		args = append(args, "-v", scratch+":/work:rw")
	}
	if s.Cfg.SkillsSource != "" {
		args = append(args, "-v", s.Cfg.SkillsSource+":/skills:ro")
	}
	workRoots := "/tmp:/skills"
	if workspace != "" {
		args = append(args, "-v", workspace+":"+workspace+":rw")
		workRoots += ":" + workspace
	}
	args = append(args, "-e", "SISRC_RUNNER_WORK_ROOTS="+workRoots)
	if s.Cfg.EgressCA != "" {
		if fi, err := os.Stat(s.Cfg.EgressCA); err == nil && !fi.IsDir() {
			// Keep this OUTSIDE /run/sisrc/sandbox (which is a read-only bind mount
			// of certs-dir): a nested file mount under a read-only mount cannot get
			// its mountpoint created when the rootfs is --read-only.
			args = append(args, "-v", s.Cfg.EgressCA+":/run/sisrc/egress-ca.pem:ro")
		}
	}
	// The Runner image already declares an ENTRYPOINT; passing a command would
	// APPEND to it and duplicate -mode/-addr so Go's flag parser stops at the
	// first positional arg and -token is ignored. Pin the entrypoint explicitly.
	args = append(args, "--entrypoint", "/app/sisrc-sandbox", s.Cfg.RunnerImage,
		"-mode=runner", "-addr", ":8797", "-token", token,
	)
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, s.Cfg.DockerBin, args...).CombinedOutput()
	if err != nil {
		http.Error(w, "create runner container failed: "+strings.TrimSpace(string(out)), http.StatusBadGateway)
		return
	}
	if s.Cfg.Runtime != "" {
		inspect, err := exec.CommandContext(ctx, s.Cfg.DockerBin, "inspect", "--format", "{{.HostConfig.Runtime}}", name).Output()
		if err != nil || strings.TrimSpace(string(inspect)) != s.Cfg.Runtime {
			_, _ = exec.CommandContext(ctx, s.Cfg.DockerBin, "rm", "-f", name).CombinedOutput()
			http.Error(w, "runner runtime mismatch: expected "+s.Cfg.Runtime, http.StatusBadGateway)
			return
		}
	}
	containerID := strings.TrimSpace(string(out))
	// docker run -d can create the container and still leave it in `created`
	// state when an OCI mount/init step fails. Verify it is actually running so
	// the control plane never receives a dead endpoint.
	stateOut, stateErr := exec.CommandContext(ctx, s.Cfg.DockerBin, "inspect", "-f",
		"{{.State.Running}}|{{.State.Error}}", name).Output()
	if stateErr != nil || !strings.HasPrefix(strings.TrimSpace(string(stateOut)), "true|") {
		_, _ = exec.CommandContext(ctx, s.Cfg.DockerBin, "rm", "-f", name).CombinedOutput()
		http.Error(w, "runner container failed to start: "+strings.TrimSpace(string(stateOut)), http.StatusBadGateway)
		return
	}
	endpoint := "http://" + name + ":8797"
	if ipOut, ipErr := exec.CommandContext(ctx, s.Cfg.DockerBin, "inspect", "-f",
		"{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name).Output(); ipErr == nil {
		if ip := strings.TrimSpace(string(ipOut)); ip != "" && !strings.ContainsAny(ip, " \n") {
			endpoint = "http://" + ip + ":8797"
		}
	}
	rec := runnerRecord{
		Name: name, ContainerID: containerID, TaskID: in.TaskID, IntentID: in.IntentID,
		Endpoint: endpoint, CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	s.mu.Lock()
	s.runners[name] = rec
	s.mu.Unlock()
	writeJSON(w, http.StatusCreated, map[string]any{
		"runner": rec, "capability_token": token,
	})
}

func (s *Supervisor) listRunners(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	out := make([]runnerRecord, 0, len(s.runners))
	for _, rec := range s.runners {
		out = append(out, rec)
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"runners": out})
}

func (s *Supervisor) deleteRunner(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !validRunnerName.MatchString(name) {
		http.Error(w, "invalid runner name", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, s.Cfg.DockerBin, "rm", "-f", name).CombinedOutput()
	if err != nil {
		http.Error(w, "remove runner container failed: "+strings.TrimSpace(string(out)), http.StatusBadGateway)
		return
	}
	s.mu.Lock()
	delete(s.runners, name)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"removed": name})
}
