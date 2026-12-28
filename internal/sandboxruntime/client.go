package sandboxruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// RunnerHandle is the Supervisor's view of one disposable Runner container.
type RunnerHandle struct {
	Name      string `json:"name"`
	Container string `json:"container_id"`
	TaskID    int64  `json:"task_id"`
	IntentID  int64  `json:"intent_id"`
	Endpoint  string `json:"endpoint"`
	Token     string `json:"-"`
}

// SupervisorClient talks to the mTLS Sandbox Supervisor to create and remove
// per-run Runner containers.
type SupervisorClient struct {
	base string
	http *http.Client
}

// NewSupervisorClient builds a strict mTLS client for the Supervisor URL.
func NewSupervisorClient(baseURL, certFile, keyFile, caFile string) (*SupervisorClient, error) {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		return nil, errors.New("sandbox supervisor URL is empty")
	}
	tlsCfg, err := LoadClientTLS(certFile, keyFile, caFile, "")
	if err != nil {
		return nil, err
	}
	return &SupervisorClient{
		base: base,
		http: &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg}},
	}, nil
}

// CreateRunner asks the Supervisor to start one disposable Runner container
// for the given task/intent, optionally bind-mounting workspace as its cwd.
func (c *SupervisorClient) CreateRunner(ctx context.Context, taskID, intentID int64, workspace string) (RunnerHandle, error) {
	body, _ := json.Marshal(map[string]any{"task_id": taskID, "intent_id": intentID, "workspace": workspace})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/runners", bytes.NewReader(body))
	if err != nil {
		return RunnerHandle{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return RunnerHandle{}, fmt.Errorf("supervisor create runner: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusCreated {
		return RunnerHandle{}, fmt.Errorf("supervisor create runner: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out struct {
		Runner RunnerHandle `json:"runner"`
		Token  string       `json:"capability_token"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return RunnerHandle{}, fmt.Errorf("decode runner: %w", err)
	}
	out.Runner.Token = out.Token
	if out.Runner.Endpoint == "" || out.Runner.Token == "" {
		return RunnerHandle{}, errors.New("supervisor returned an incomplete runner handle")
	}
	return out.Runner, nil
}

// DeleteRunner removes a Runner container. Missing runners are treated as done.
func (c *SupervisorClient) DeleteRunner(ctx context.Context, name string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.base+"/runners/"+name, nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNotFound {
		return nil
	}
	return fmt.Errorf("supervisor delete runner: HTTP %d", resp.StatusCode)
}

// ExecRunner sends one bounded exec request to a Runner endpoint and decodes
// its result. It never uses an HTTP proxy from the environment.
func ExecRunner(ctx context.Context, endpoint, token string, in ExecRequest) (ExecResponse, error) {
	if strings.TrimSpace(endpoint) == "" || strings.TrimSpace(token) == "" {
		return ExecResponse{}, errors.New("runner endpoint/token missing")
	}
	body, err := json.Marshal(in)
	if err != nil {
		return ExecResponse{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(endpoint, "/")+"/exec", bytes.NewReader(body))
	if err != nil {
		return ExecResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(RunnerTokenHeader, token)
	client := &http.Client{Transport: &http.Transport{Proxy: nil}}
	resp, err := client.Do(req)
	if err != nil {
		return ExecResponse{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	if resp.StatusCode != http.StatusOK {
		return ExecResponse{}, fmt.Errorf("runner exec HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out ExecResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return ExecResponse{}, fmt.Errorf("decode runner exec: %w", err)
	}
	if out.Error != "" && out.ExitCode == 0 {
		out.ExitCode = 126
	}
	return out, nil
}
