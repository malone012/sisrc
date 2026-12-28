package server

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestFindSandboxProjectRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		// deploy/wsl/docker-compose.runtime.yml is created for Linux/WSL hosts.
		root, err := findSandboxProjectRoot(filepath.Join("..", "..", "data"))
		if err == nil && root != "" {
			t.Logf("resolved project root: %s", root)
		}
		return
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Dir(wd) // internal/server -> project root is two levels up
	root = filepath.Dir(root)
	got, err := findSandboxProjectRoot(filepath.Join(root, "data"))
	if err != nil || got != root {
		t.Fatalf("findSandboxProjectRoot(%q) = %q, %v; want %q", filepath.Join(root, "data"), got, err, root)
	}
}

func TestAutoRuntimeNotReadyByDefault(t *testing.T) {
	if autoRuntimeReadyNow() {
		t.Fatal("auto runtime should not be marked ready before bootstrap")
	}
}
