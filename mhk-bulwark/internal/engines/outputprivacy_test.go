package engines

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/jobs"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/toolchain"
)

func TestIndexOutputMakesRetainedTreePrivate(t *testing.T) {
	root := filepath.Join(t.TempDir(), "outputs", "job-1")
	nested := filepath.Join(root, "decoded", "src")
	if err := os.MkdirAll(nested, 0755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(nested, "Main.java")
	if err := os.WriteFile(file, []byte("class Main {}"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := IndexOutput(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{
		root:                           0700,
		filepath.Join(root, "decoded"): 0700,
		nested:                         0700,
		file:                           0600,
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("mode for %s = %04o; want %04o", path, got, want)
		}
	}
}

func TestRunCancellationReportsUnsafeOutputCleanup(t *testing.T) {
	root := t.TempDir()
	outputs := filepath.Join(root, "outputs")
	jobOutput := filepath.Join(outputs, "job-1")
	foreignOutput := filepath.Join(outputs, "foreign")
	if err := os.MkdirAll(foreignOutput, 0700); err != nil {
		t.Fatal(err)
	}
	foreignFile := filepath.Join(foreignOutput, "keep.txt")
	if err := os.WriteFile(foreignFile, []byte("foreign"), 0600); err != nil {
		t.Fatal(err)
	}
	input := filepath.Join(root, "input.apk")
	if err := os.WriteFile(input, []byte("apk"), 0600); err != nil {
		t.Fatal(err)
	}
	tool, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	engine, err := New(Config{
		Tools: map[string]string{"jadx": tool},
		Pins:  map[string]toolchain.Pin{"jadx": {Kind: "zip", Version: "fixture", SHA256: hex.EncodeToString(make([]byte, 32))}},
		Runner: func(_ context.Context, spec jobs.ProcessSpec) (jobs.ProcessResult, error) {
			if err := os.RemoveAll(spec.Dir); err != nil {
				return jobs.ProcessResult{}, err
			}
			if err := os.Symlink(foreignOutput, spec.Dir); err != nil {
				return jobs.ProcessResult{}, err
			}
			cancel()
			return jobs.ProcessResult{}, context.Canceled
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, runErr := engine.Run(ctx, Request{
		JobID: "job-1", Artifact: model.Artifact{Identity: model.ArtifactIdentity{Platform: model.Android}},
		InputPath: input, OutputDir: jobOutput, Backend: "jadx",
	})
	var cleanupErr *model.OutputCleanupError
	if !errors.As(runErr, &cleanupErr) {
		t.Fatalf("Run error %v does not retain typed cleanup failure", runErr)
	}
	if _, err := os.Stat(foreignFile); err != nil {
		t.Fatalf("unsafe cleanup touched foreign output: %v", err)
	}
}
func TestRunCancellationRemovesOnlyOwnedPartialOutput(t *testing.T) {
	root := t.TempDir()
	outputs := filepath.Join(root, "outputs")
	jobOutput := filepath.Join(outputs, "job-1")
	foreignOutput := filepath.Join(outputs, "job-2")
	if err := os.MkdirAll(foreignOutput, 0700); err != nil {
		t.Fatal(err)
	}
	foreignFile := filepath.Join(foreignOutput, "keep.txt")
	if err := os.WriteFile(foreignFile, []byte("foreign"), 0600); err != nil {
		t.Fatal(err)
	}
	input := filepath.Join(root, "input.apk")
	if err := os.WriteFile(input, []byte("apk"), 0600); err != nil {
		t.Fatal(err)
	}
	tool, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	pinHash := hex.EncodeToString(make([]byte, 32))
	ctx, cancel := context.WithCancel(context.Background())
	engine, err := New(Config{
		Tools: map[string]string{"jadx": tool},
		Pins:  map[string]toolchain.Pin{"jadx": {Kind: "zip", Version: "fixture", SHA256: pinHash}},
		Runner: func(_ context.Context, spec jobs.ProcessSpec) (jobs.ProcessResult, error) {
			partial := filepath.Join(spec.Dir, "partial", "decoded.java")
			if err := os.MkdirAll(filepath.Dir(partial), 0755); err != nil {
				return jobs.ProcessResult{}, err
			}
			if err := os.WriteFile(partial, []byte("partial"), 0644); err != nil {
				return jobs.ProcessResult{}, err
			}
			cancel()
			return jobs.ProcessResult{}, context.Canceled
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, runErr := engine.Run(ctx, Request{
		JobID: "job-1", Artifact: model.Artifact{Identity: model.ArtifactIdentity{Platform: model.Android}},
		InputPath: input, OutputDir: jobOutput, Backend: "jadx",
	})
	if runErr == nil {
		t.Fatal("Run succeeded after the backend canceled")
	}
	if _, err := os.Lstat(jobOutput); !os.IsNotExist(err) {
		t.Fatalf("canceled job output still exists: %v", err)
	}
	if _, err := os.Stat(foreignFile); err != nil {
		t.Fatalf("unrelated output was removed: %v", err)
	}
}
