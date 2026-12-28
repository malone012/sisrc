package server

import (
	"context"
	"fmt"
	"log"
	"os"
	"sync"
	"time"

	"github.com/dukeimp/sisrc/internal/agent"
	"github.com/dukeimp/sisrc/internal/sandboxruntime"
)

// installContainerSandboxProvider wires the Agent layer's container runner
// factory to the mTLS Sandbox Supervisor. For tasks whose frozen policy has
// sandbox_isolation=true it starts a disposable Runner container per run; other
// tasks (or deployments without a Supervisor) keep the host Bash tool.
//
// Failure policy: when container isolation is configured and the task is
// isolated, any Supervisor/Runner error is returned to the tool call so shell
// commands fail closed instead of silently executing on the host.
func (s *Server) installContainerSandboxProvider() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	pg := s.m.pg
	var mu sync.Mutex
	active := map[int64]int{}

	agent.SetContainerRunnerFactory(func(ctx context.Context, taskID, intentID int64, workspace string) (agent.ContainerRunnerHandle, error) {
		if taskID <= 0 {
			return agent.ContainerRunnerHandle{}, nil
		}
		cfg := sandboxRuntimeCfg()
		if cfg.SupervisorURL == "" {
			// No Supervisor configured: this deployment only has the native
			// task-scoped egress gate, so keep the host Bash tool.
			return agent.ContainerRunnerHandle{}, nil
		}
		_, isolation, err := pg.TaskSandboxPolicy(ctx, taskID)
		if err != nil {
			return agent.ContainerRunnerHandle{}, fmt.Errorf("读取任务沙箱策略失败: %w", err)
		}
		if !isolation {
			return agent.ContainerRunnerHandle{}, nil
		}
		if workspace == "" {
			return agent.ContainerRunnerHandle{}, fmt.Errorf("Runner 工作目录为空")
		}
		// The Runner runs as uid 65532; on drvfs mounts (WSL /mnt/*) the default
		// permission view is already permissive, but make sure the run dir allows
		// the non-root user to create files in the worst case.
		if err := os.Chmod(workspace, 0o777); err != nil {
			log.Printf("[sandbox-runner] task %d: chmod workspace %s: %v", taskID, workspace, err)
		}
		client, err := sandboxruntime.NewSupervisorClient(cfg.SupervisorURL, cfg.SupervisorTLSCert, cfg.SupervisorTLSKey, cfg.SupervisorTLSCA)
		if err != nil {
			return agent.ContainerRunnerHandle{}, fmt.Errorf("初始化 Supervisor 客户端失败: %w", err)
		}
		handle, err := client.CreateRunner(ctx, taskID, intentID, workspace)
		if err != nil {
			return agent.ContainerRunnerHandle{}, err
		}
		mu.Lock()
		active[taskID]++
		mu.Unlock()
		_ = pg.SetTaskSandboxOccupied(context.Background(), taskID, true)
		log.Printf("[sandbox-runner] task %d intent %d: runner %s (%s) started for %s", taskID, intentID, handle.Name, handle.Endpoint, workspace)

		release := func() {
			delCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := client.DeleteRunner(delCtx, handle.Name); err != nil {
				log.Printf("[sandbox-runner] task %d: delete runner %s: %v", taskID, handle.Name, err)
			} else {
				log.Printf("[sandbox-runner] task %d: runner %s removed", taskID, handle.Name)
			}
			mu.Lock()
			active[taskID]--
			left := active[taskID]
			if left <= 0 {
				delete(active, taskID)
			}
			mu.Unlock()
			if left <= 0 {
				_ = pg.SetTaskSandboxOccupied(context.Background(), taskID, false)
			}
		}
		return agent.ContainerRunnerHandle{
			Enabled: true, Endpoint: handle.Endpoint, Token: handle.Token, Release: release,
		}, nil
	})
}
