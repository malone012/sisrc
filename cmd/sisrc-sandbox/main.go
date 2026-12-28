// Command sisrc-sandbox is the WSL/Docker container isolation runtime for SISRC.
// It runs in one of three modes: supervisor, egress, or runner.
package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/dukeimp/sisrc/internal/sandboxruntime"
)

func main() {
	mode := flag.String("mode", "", "runtime mode: supervisor | egress | runner")
	addr := flag.String("addr", "", "HTTP listen address")

	// supervisor
	instance := flag.String("instance", "sisrc-supervisor", "supervisor instance name")
	dockerBin := flag.String("docker", "docker", "Docker CLI path")
	runnerImage := flag.String("runner-image", "", "Runner container image")
	taskNetworkPool := flag.String("task-network-pool", "", "Docker network for task Runners")
	egressURL := flag.String("egress-url", "", "egress proxy URL passed to Runners")
	certsDir := flag.String("certs-dir", "", "host certs directory mounted read-only into Runners")
	cpus := flag.Float64("cpus", 1.0, "Runner CPU limit")
	memory := flag.String("memory", "1g", "Runner memory limit")
	pids := flag.Int("pids", 256, "Runner process/thread limit")
	runtimeName := flag.String("runtime", os.Getenv("SISRC_SANDBOX_RUNNER_RUNTIME"), "optional Docker runtime (e.g. runsc)")
	skillsSource := flag.String("skills-source", "", "read-only skills snapshot source directory")
	snapshotsRoot := flag.String("snapshots-root", "", "host root for task scratch snapshots")
	workspaceRoot := flag.String("workspace-root", "", "host root allowed for Runner workspace bind mounts")
	egressCA := flag.String("egress-ca", "", "host path of the recording proxy CA bundle mounted into Runners")

	// egress
	policyURL := flag.String("policy-url", "", "control-plane avoided-endpoint policy URL")
	reportURL := flag.String("report-url", "", "control-plane honeypot clue report URL")
	tokenFile := flag.String("token-file", "", "file containing the internal policy token")
	protectedCIDRs := flag.String("protected-cidrs", "", "comma-separated protected CIDRs")

	// shared mTLS
	tlsCert := flag.String("tls-cert", "", "mTLS server/client certificate")
	tlsKey := flag.String("tls-key", "", "mTLS server/client key")
	tlsCA := flag.String("tls-ca", "", "mTLS CA bundle")
	runnerToken := flag.String("token", os.Getenv("SISRC_RUNNER_TOKEN"), "runner capability token")
	flag.Parse()

	var server *http.Server
	switch *mode {
	case "supervisor":
		sup, err := sandboxruntime.NewSupervisor(sandboxruntime.SupervisorConfig{
			Addr: *addr, Instance: *instance, DockerBin: *dockerBin, RunnerImage: *runnerImage,
			TaskNetworkPool: *taskNetworkPool, EgressURL: *egressURL, CertsDir: *certsDir,
			CPUs: *cpus, Memory: *memory, Pids: *pids,
			Runtime: *runtimeName, SkillsSource: *skillsSource, SnapshotsRoot: *snapshotsRoot,
			WorkspaceRoot: *workspaceRoot, EgressCA: *egressCA,
			TLSCert: *tlsCert, TLSKey: *tlsKey, TLSClientCA: *tlsCA,
		})
		if err != nil {
			log.Fatalf("[supervisor] init: %v", err)
		}
		// Supervisor exposes its own mTLS listener.
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		go func() {
			<-ctx.Done()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = sup.Close(shutdownCtx)
		}()
		log.Printf("[supervisor] listening on %s (instance=%s runner_image=%s)", *addr, *instance, *runnerImage)
		if err := sup.Serve(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[supervisor] serve: %v", err)
		}
		return
	case "egress":
		var protected []string
		for _, cidr := range strings.Split(*protectedCIDRs, ",") {
			if text := strings.TrimSpace(cidr); text != "" {
				protected = append(protected, text)
			}
		}
		eg, err := sandboxruntime.NewEgress(sandboxruntime.EgressConfig{
			Addr: *addr, PolicyURL: *policyURL, ReportURL: *reportURL, TokenFile: *tokenFile,
			Protected: protected, TLSCert: *tlsCert, TLSKey: *tlsKey, TLSClientCA: *tlsCA,
		})
		if err != nil {
			log.Fatalf("[egress] init: %v", err)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		eg.StartPolicySync(ctx)
		server = &http.Server{Addr: *addr, Handler: eg.Handler(), ReadHeaderTimeout: 10 * time.Second}
	case "runner":
		if *runnerToken == "" {
			log.Fatal("[runner] -token is required")
		}
		var roots []string
		for _, root := range strings.Split(os.Getenv("SISRC_RUNNER_WORK_ROOTS"), ":") {
			if text := strings.TrimSpace(root); text != "" {
				roots = append(roots, text)
			}
		}
		runner := &sandboxruntime.Runner{Token: *runnerToken, Addr: *addr, WorkRoots: roots}
		server = &http.Server{Addr: *addr, Handler: runner.Handler(), ReadHeaderTimeout: 10 * time.Second}
	default:
		log.Fatal("usage: sisrc-sandbox -mode=supervisor|egress|runner")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()
	log.Printf("[%s] listening on %s", *mode, *addr)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("[%s] serve: %v", *mode, err)
	}
}
