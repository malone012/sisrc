package agent

import "sync"

var (
	sandboxHoneypotCallbackMu sync.RWMutex
	sandboxHoneypotCallback   HoneypotSignalCallback
)

// SetSandboxHoneypotCallback installs the process-wide disposition callback
// used by the task-scoped egress gate. The server registers its PostgreSQL
// transaction handler at feature registration time.
func SetSandboxHoneypotCallback(cb HoneypotSignalCallback) {
	sandboxHoneypotCallbackMu.Lock()
	sandboxHoneypotCallback = cb
	sandboxHoneypotCallbackMu.Unlock()
}

func sandboxHoneypotReporter() HoneypotSignalCallback {
	sandboxHoneypotCallbackMu.RLock()
	defer sandboxHoneypotCallbackMu.RUnlock()
	return sandboxHoneypotCallback
}

var (
	sandboxEgressUpstreamMu sync.RWMutex
	sandboxEgressUpstream   string
)

// SetSandboxEgressUpstream installs the Docker egress gateway URL once the
// container runtime is ready. Task-scoped egress proxies then route traffic
// through the isolated egress container instead of the host proxy.
func SetSandboxEgressUpstream(url string) {
	sandboxEgressUpstreamMu.Lock()
	sandboxEgressUpstream = url
	sandboxEgressUpstreamMu.Unlock()
}

func sandboxEgressUpstreamURL() string {
	sandboxEgressUpstreamMu.RLock()
	defer sandboxEgressUpstreamMu.RUnlock()
	return sandboxEgressUpstream
}
