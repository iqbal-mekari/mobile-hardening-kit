package engines

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/jobs"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/toolchain"
)

func TestRunRejectsOverBudgetToolOutput(t *testing.T) {
	root := t.TempDir()
	input := filepath.Join(root, "input.apk")
	if err := os.WriteFile(input, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(root, "outputs", "job-1")
	tool, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var fixtureErr error
	engine, err := New(Config{
		Tools: map[string]string{"jadx": tool},
		Pins:  map[string]toolchain.Pin{"jadx": {Kind: "zip", Version: "fixture", SHA256: hex.EncodeToString(make([]byte, 32))}},
		Runner: func(ctx context.Context, spec jobs.ProcessSpec) (jobs.ProcessResult, error) {
			file, err := os.Create(filepath.Join(spec.Dir, "oversized.bin"))
			if err != nil {
				fixtureErr = err
				return jobs.ProcessResult{}, err
			}
			fixtureErr = file.Truncate(maxOutputBytes + 1)
			if err := file.Close(); fixtureErr == nil {
				fixtureErr = err
			}
			if fixtureErr != nil {
				return jobs.ProcessResult{}, fixtureErr
			}
			<-ctx.Done()
			return jobs.ProcessResult{}, ctx.Err()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	result, runErr := engine.Run(context.Background(), Request{
		JobID: "job-1", Artifact: model.Artifact{Identity: model.ArtifactIdentity{Platform: model.Android}},
		InputPath: input, OutputDir: output, Backend: "jadx",
	})
	if fixtureErr != nil {
		t.Fatalf("could not create sparse over-budget fixture: %v", fixtureErr)
	}
	if runErr == nil || !strings.Contains(runErr.Error(), "output tree unsafe or exceeds configured budget") {
		t.Fatalf("Engine.Run error = %v, want structured output-budget failure", runErr)
	}
	if errors.Is(runErr, context.Canceled) {
		t.Fatalf("budget failure leaked as context cancellation: %v", runErr)
	}
	if len(result.Files) != 0 {
		t.Fatalf("published %d files despite output-budget failure", len(result.Files))
	}
}
