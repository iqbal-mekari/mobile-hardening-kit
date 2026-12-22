package engines

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/jobs"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/toolchain"
)

// TestOwnedBudgetHelper is run as a real process by the tests below.
func TestOwnedBudgetHelper(t *testing.T) {
	if os.Getenv("MHK_OWNED_BUDGET_CHILD") == "1" {
		for {
			time.Sleep(time.Second)
		}
	}
	if os.Getenv("MHK_OWNED_BUDGET_HELPER") != "1" {
		return
	}
	root := os.Getenv("MHK_OWNED_BUDGET_ROOT")
	marker := os.Getenv("MHK_OWNED_BUDGET_MARKER")
	size, err := strconv.ParseInt(os.Getenv("MHK_OWNED_BUDGET_SIZE"), 10, 64)
	if err != nil {
		os.Exit(90)
	}
	if size > 0 {
		f, err := os.Create(filepath.Join(root, "sparse-over-budget.bin"))
		if err != nil {
			os.Exit(91)
		}
		if err = f.Truncate(size); err == nil {
			err = f.Close()
		} else {
			_ = f.Close()
		}
		if err != nil {
			os.Exit(92)
		}
	}
	exe, err := os.Executable()
	if err != nil {
		os.Exit(93)
	}
	child := exec.Command(exe, "-test.run=^TestOwnedBudgetHelper$")
	child.Env = append(os.Environ(), "MHK_OWNED_BUDGET_CHILD=1")
	if err := child.Start(); err != nil {
		os.Exit(94)
	}
	pgid, err := syscall.Getpgid(os.Getpid())
	if err != nil {
		os.Exit(95)
	}
	if err := os.WriteFile(marker, []byte(fmt.Sprintf("%d %d", os.Getpid(), pgid)), 0600); err != nil {
		os.Exit(96)
	}

	for {
		time.Sleep(time.Second)
	}
}

func TestInvokeMonitorsAllOwnedRootsAndReapsProcess(t *testing.T) {
	for _, tc := range []struct {
		name       string
		root       string
		helperSize int64
	}{
		{name: "home", root: "home", helperSize: maxOutputBytes + 1},
		{name: "temp", root: "temp", helperSize: maxOutputBytes + 1},
		{name: "aggregate-home-temp", root: "both", helperSize: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			input := filepath.Join(base, "input.apk")
			if err := os.WriteFile(input, []byte("fixture"), 0600); err != nil {
				t.Fatal(err)
			}
			tool, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			marker := filepath.Join(base, "created")
			engine, err := New(Config{
				Tools: map[string]string{"jadx": tool},
				Pins:  map[string]toolchain.Pin{"jadx": {Kind: "zip", Version: "fixture", SHA256: hex.EncodeToString(make([]byte, 32))}},
				Runner: func(ctx context.Context, spec jobs.ProcessSpec) (jobs.ProcessResult, error) {
					root := spec.Home
					if tc.root == "temp" {
						root = spec.TempDir
					}
					if tc.root == "both" {
						// Each root is below the limit; their combined logical size exceeds it.
						for _, dir := range []string{spec.Home, spec.TempDir} {
							f, err := os.Create(filepath.Join(dir, "sparse-half.bin"))
							if err != nil {
								return jobs.ProcessResult{}, err
							}
							err = f.Truncate(maxOutputBytes/2 + 1)
							closeErr := f.Close()
							if err != nil {
								return jobs.ProcessResult{}, err
							}
							if closeErr != nil {
								return jobs.ProcessResult{}, closeErr
							}
						}
					}
					return jobs.RunProcess(ctx, jobs.ProcessSpec{
						Executable: spec.Executable,
						Args:       []string{"-test.run=^TestOwnedBudgetHelper$"}, Dir: spec.Dir,
						Home: spec.Home, TempDir: spec.TempDir, Timeout: 5 * time.Second,
						TermGrace: 100 * time.Millisecond, MaxOutputBytes: 16 << 20,
						Env: map[string]string{
							"MHK_OWNED_BUDGET_HELPER": "1", "MHK_OWNED_BUDGET_ROOT": root,
							"MHK_OWNED_BUDGET_MARKER": marker, "MHK_OWNED_BUDGET_SIZE": strconv.FormatInt(tc.helperSize, 10),
						},
					})
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			result, runErr := engine.Run(context.Background(), Request{
				JobID: "owned-budget", Artifact: model.Artifact{Identity: model.ArtifactIdentity{Platform: model.Android}},
				InputPath: input, OutputDir: filepath.Join(base, "outputs", "job"), Backend: "jadx",
			})
			if time.Since(start) > 5*time.Second {
				t.Fatalf("budget cancellation exceeded five seconds: %s", time.Since(start))
			}
			markerBytes, err := os.ReadFile(marker)
			if err != nil {
				t.Fatalf("owned helper did not create its marker before cancellation: %v", err)
			}
			fields := strings.Fields(string(markerBytes))
			if len(fields) != 2 {
				t.Fatalf("invalid helper process marker %q", markerBytes)
			}
			pid, err := strconv.Atoi(fields[0])
			if err != nil {
				t.Fatalf("invalid helper PID marker: %v", err)
			}
			pgid, err := strconv.Atoi(fields[1])
			if err != nil {
				t.Fatalf("invalid helper PGID marker: %v", err)
			}
			if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
				t.Fatalf("helper process %d remains after Engine.Run (probe error %v)", pid, err)
			}
			groupGone := false
			deadline := time.Now().Add(time.Second)
			for time.Now().Before(deadline) {
				if err := syscall.Kill(-pgid, 0); errors.Is(err, syscall.ESRCH) {
					groupGone = true
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if !groupGone {
				t.Fatalf("owned process group %d remains after Engine.Run", pgid)
			}
			if runErr == nil || errors.Is(runErr, context.Canceled) || errors.Is(runErr, context.DeadlineExceeded) {
				t.Fatalf("Engine.Run error = %v, want non-context budget failure", runErr)
			}
			if len(result.Files) != 0 {
				t.Fatalf("published %d files despite budget failure", len(result.Files))
			}
		})
	}
}
func TestOutputBudgetRejectsRemovedOrReplacedOwnedRoots(t *testing.T) {
	for _, mode := range []string{"removed", "symlink"} {
		t.Run(mode, func(t *testing.T) {
			base := t.TempDir()
			root := filepath.Join(base, "owned")
			if err := os.Mkdir(root, 0700); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(base, "other")
			if err := os.Mkdir(target, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(root); err != nil {
				t.Fatal(err)
			}
			if mode == "symlink" {
				if err := os.Symlink(target, root); err != nil {
					t.Fatal(err)
				}
			}
			err := checkOutputBudget(context.Background(), []string{root}, make(chan struct{}))
			if err == nil {
				t.Fatalf("checkOutputBudget accepted %s owned root", mode)
			}
		})
	}
}
