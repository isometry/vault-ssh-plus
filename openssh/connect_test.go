//go:build !windows

package openssh

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A signal sent to vssh alone (not the whole process group) must stop ssh.
func TestConnectForwardsSignals(t *testing.T) {
	dir := t.TempDir()
	script := "#!/bin/sh\nexec sleep 30\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))

	go func() {
		time.Sleep(500 * time.Millisecond)
		_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
	}()

	done := make(chan error, 1)
	go func() { done <- (&Client{}).Connect(false) }()

	select {
	case err := <-done:
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("err = %v, want ExitError from the interrupted ssh", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ssh still running 10s after SIGINT: signal was not forwarded")
	}
}
