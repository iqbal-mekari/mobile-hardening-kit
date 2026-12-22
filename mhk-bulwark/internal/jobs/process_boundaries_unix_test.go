//go:build unix

package jobs

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A private helper mode lets the test exercise real process-group cleanup without
// signalling any process other than descendants created by this test.
func TestProcessBoundaryHelper(t *testing.T) {
	mode := os.Getenv("MHK_PROCESS_BOUNDARY_HELPER")
	if mode == "" {
		return
	}
	if mode == "flood" {
		chunk := []byte(strings.Repeat("x", 4096))
		for {
			_, _ = os.Stdout.Write(chunk)
			_, _ = os.Stderr.Write(chunk)
		}
	}
	if mode == "capture" {
		chunk := []byte(strings.Repeat("capture-data-", 1024))
		for i := 0; i < 128; i++ {
			if _, err := os.Stdout.Write(chunk); err != nil {
				os.Exit(93)
			}
		}
		os.Exit(0)
	}

	if mode == "grandchild" {
		pidFile := os.Getenv("MHK_PROCESS_BOUNDARY_PID_FILE")
		if err := os.WriteFile(pidFile, []byte(strconv.Itoa(os.Getpid())), 0600); err != nil {
			os.Exit(91)
		}
		for {
			time.Sleep(time.Hour)
		}
	}
	if mode == "leader" {
		exe, err := os.Executable()
		if err != nil {
			os.Exit(92)
		}
		cmd := exec.Command(exe, "-test.run=^TestProcessBoundaryHelper$")
		cmd.Env = append(os.Environ(), "MHK_PROCESS_BOUNDARY_HELPER=grandchild")
		if err := cmd.Start(); err != nil {
			os.Exit(93)
		}
		// Publish only after the grandchild is started. The parent test cancels
		// RunProcess after reading this handshake.
		for i := 0; i < 500; i++ {
			if _, err := os.Stat(os.Getenv("MHK_PROCESS_BOUNDARY_PID_FILE")); err == nil {
				break
			}
			time.Sleep(time.Millisecond * 2)
		}
		os.Exit(0)
	}
}

func TestRunProcessCancellationKillsOwnedGrandchild(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	pidFile := filepath.Join(root, "grandchild.pid")
	spec := ProcessSpec{Executable: exe, Args: []string{"-test.run=^TestProcessBoundaryHelper$"}, Dir: root, Home: root, TempDir: root, Timeout: 5 * time.Second, TermGrace: 20 * time.Millisecond, MaxOutputBytes: 1024, Env: map[string]string{"MHK_PROCESS_BOUNDARY_HELPER": "leader", "MHK_PROCESS_BOUNDARY_PID_FILE": pidFile}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, runErr := RunProcess(ctx, spec); done <- runErr }()
	deadline := time.Now().Add(3 * time.Second)
	var pid int
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(pidFile); err == nil {
			pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
			if pid > 0 {
				break
			}
		}
		time.Sleep(time.Millisecond * 5)
	}
	if pid <= 0 {
		t.Fatal("owned grandchild did not publish its PID")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("RunProcess error = %v, want cancellation", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("RunProcess did not return after cancellation")
	}
	if err := syscall.Kill(pid, 0); err == nil || !errors.Is(err, syscall.ESRCH) {
		// A killed orphan may briefly remain a zombie on some Unix systems;
		// boundedly wait for the kernel to reap it before declaring a leak.
		until := time.Now().Add(time.Second)
		for time.Now().Before(until) {
			if e := syscall.Kill(pid, 0); errors.Is(e, syscall.ESRCH) {
				return
			}
			time.Sleep(time.Millisecond * 10)
		}
		t.Fatalf("owned grandchild pid %d remains signalable after cleanup (initial error %v)", pid, err)
	}
}

func TestRunProcessCapturesFastLargeOutputBeforeReturning(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	spec := ProcessSpec{
		Executable: exe, Args: []string{"-test.run=^TestProcessBoundaryHelper$"},
		Dir: root, Home: root, TempDir: root, Timeout: 5 * time.Second,
		MaxOutputBytes: 2 << 20,
		Env:            map[string]string{"MHK_PROCESS_BOUNDARY_HELPER": "capture"},
	}
	result, err := RunProcess(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Repeat("capture-data-", 1024*128)
	if result.ExitCode != 0 || string(result.Stdout) != want {
		t.Fatalf("captured output length=%d exit=%d, want length=%d and complete output", len(result.Stdout), result.ExitCode, len(want))
	}
}
func TestRunProcessFloodsBothPipesWithinBound(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	spec := ProcessSpec{
		Executable: exe, Args: []string{"-test.run=^TestProcessBoundaryHelper$"},
		Dir: root, Home: root, TempDir: root, Timeout: 5 * time.Second,
		TermGrace: 20 * time.Millisecond, MaxOutputBytes: 16 * 1024,
		Env: map[string]string{"MHK_PROCESS_BOUNDARY_HELPER": "flood"},
	}
	result, err := RunProcess(context.Background(), spec)
	if !errors.Is(err, ErrOutputLimit) {
		t.Fatalf("RunProcess error = %v, want output limit", err)
	}
	if int64(len(result.Stdout)+len(result.Stderr)) > spec.MaxOutputBytes {
		t.Fatalf("captured %d bytes above configured limit %d", len(result.Stdout)+len(result.Stderr), spec.MaxOutputBytes)
	}
}

func TestRunProcessCancellationWhileStartCallInFlight(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	spec := ProcessSpec{
		Executable: exe, Args: []string{"-test.run=^TestProcessBoundaryHelper$"},
		Dir: root, Home: root, TempDir: root, TermGrace: 20 * time.Millisecond,
		MaxOutputBytes: 1024,
		Env:            map[string]string{"MHK_PROCESS_BOUNDARY_HELPER": "grandchild"},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	startReturned := make(chan struct{})
	releaseStart := make(chan struct{})
	runDone := make(chan error, 1)
	var cmd *exec.Cmd
	go func() {
		_, runErr := runProcess(ctx, spec, func(c *exec.Cmd) error {
			cmd = c
			if err := c.Start(); err != nil {
				return err
			}
			close(startReturned)
			<-releaseStart
			return nil
		})
		runDone <- runErr
	}()

	released := false
	defer func() {
		if !released {
			close(releaseStart)
			if cmd != nil && cmd.Process != nil {
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			}
		}
	}()
	select {
	case <-startReturned:
	case <-time.After(3 * time.Second):
		t.Fatal("real command did not start")
	}
	pid := cmd.Process.Pid
	if err := syscall.Kill(-pid, 0); err != nil {
		t.Fatalf("process group %d does not exist before cancellation: %v", pid, err)
	}
	cancel()
	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatalf("context error before releasing Start return = %v, want context.Canceled", ctx.Err())
	}
	close(releaseStart)
	released = true
	select {
	case err := <-runDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("RunProcess error = %v, want context.Canceled", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("RunProcess did not return after cancellation")
	}
	if cmd.ProcessState == nil {
		t.Fatal("direct child was not waited")
	}
	deadline := time.Now().Add(time.Second)
	for {
		err := syscall.Kill(-pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("owned process group %d still exists after cleanup: %v", pid, err)
		}
		time.Sleep(time.Millisecond * 10)
	}
}
