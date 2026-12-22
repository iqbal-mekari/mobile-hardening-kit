package engines

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/jobs"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/toolchain"
)

func TestR2FlutterConsumesJSONStdoutAndIgnoresStderr(t *testing.T) {
	root := t.TempDir()
	input := filepath.Join(root, "libapp.so")
	if err := os.WriteFile(input, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	stringsJSON := []byte(`[{"ref":1,"len":6,"value":"secret","category":"app","two_byte":false,"canonical":true,"addr":4096,"refs":[{"obj":3,"type":"function","kind":"load","name":"main"}]}]`)
	responses := map[string][]byte{
		"-jH":  []byte(`{"kind":2,"hash":"0451907c2eaa8467e848c0067bfe8ed4","version_source":"exact-hash","dart_version":"3.13.0","cws":8,"iso_data":1,"iso_instr":1,"cluster":{}}`),
		"-jf":  []byte(`[]`),
		"-jc":  []byte(`[]`),
		"-jz":  stringsJSON,
		"-jzz": stringsJSON,
		"-jT":  []byte(`[]`),
	}
	engine := &Engine{cfg: Config{
		Tools: map[string]string{"r2flutter": input},
		Runner: func(_ context.Context, spec jobs.ProcessSpec) (jobs.ProcessResult, error) {
			return jobs.ProcessResult{Stdout: responses[spec.Args[0]], Stderr: []byte("diagnostic is not JSON { " + string(stringsJSON))}, nil
		},
	}}
	result := Result{}
	err := engine.runR2Flutter(context.Background(), Request{
		InputPath: input, OutputDir: filepath.Join(root, "output"), Artifact: model.Artifact{Identity: model.ArtifactIdentity{Platform: model.Android}}, SourceAccess: true,
	}, &result)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Strings) != 2 || result.Strings[0].Value != "secret" || result.Strings[1].Value != "secret" ||
		result.Strings[0].Precision != "object-pool-reference" || result.Strings[1].Precision != "fuzzy-carved" {
		t.Fatalf("parsed products contaminated by stderr or precision lost: %#v", result.Strings)
	}
}

func TestR2FlutterRejectsMalformedStdoutDespiteValidStderr(t *testing.T) {
	root := t.TempDir()
	input := filepath.Join(root, "libapp.so")
	if err := os.WriteFile(input, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	engine := &Engine{cfg: Config{
		Tools: map[string]string{"r2flutter": input},
		Runner: func(_ context.Context, spec jobs.ProcessSpec) (jobs.ProcessResult, error) {
			calls++
			if spec.Args[0] == "-jH" {
				return jobs.ProcessResult{Stdout: []byte(`{`), Stderr: []byte(`{"kind":2,"hash":"0451907c2eaa8467e848c0067bfe8ed4","version_source":"exact-hash","dart_version":"3.13.0","cws":8,"iso_data":1,"iso_instr":1,"cluster":{}}`)}, nil
			}
			return jobs.ProcessResult{}, nil
		},
	}}
	err := engine.runR2Flutter(context.Background(), Request{InputPath: input, OutputDir: filepath.Join(root, "output")}, &Result{})
	if err == nil || calls != 1 {
		t.Fatalf("malformed stdout was accepted or processing continued: calls=%d err=%v", calls, err)
	}
}

func TestEngineRefusesAOTopsyOnIOSBeforeExecution(t *testing.T) {
	root := t.TempDir()
	input := filepath.Join(root, "input.ipa")
	if err := os.WriteFile(input, []byte("valid inspected iOS artifact fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	tool, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	engine, err := New(Config{
		Tools: map[string]string{"aotopsy": tool},
		Pins:  map[string]toolchain.Pin{"aotopsy": {Kind: "source", Version: "fixture", Revision: "01011df108eaf5a0c1757cf5842115f9fb8b6303", SHA256: hex.EncodeToString(make([]byte, 32))}},
		Runner: func(context.Context, jobs.ProcessSpec) (jobs.ProcessResult, error) {
			calls++
			return jobs.ProcessResult{}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, runErr := engine.Run(context.Background(), Request{
		JobID: "job-1",
		Artifact: model.Artifact{Schema: model.ArtifactSchema, Kind: "ipa", Identity: model.ArtifactIdentity{
			ID: "artifact-1", SHA256: hex.EncodeToString(make([]byte, 32)), Platform: model.IOS,
		}},
		Inspection: ingest.Inspection{Kind: "ipa", Identity: ingest.Identity{Platform: "ios"}, IOS: &ingest.IOSMetadata{Executable: "App"}},
		InputPath:  input, OutputDir: filepath.Join(root, "outputs", "job-1"), Backend: "aotopsy", ABI: "arm64",
	})
	var unsupported *model.UnsupportedInputError
	if !errors.As(runErr, &unsupported) || unsupported.Capability != "ios_aotopsy" {
		t.Fatalf("iOS AOTopsy refusal = %#v, want a platform-specific unsupported capability: %v", unsupported, runErr)
	}
	if calls != 0 {
		t.Fatalf("AOTopsy runner called %d times for iOS", calls)
	}
}
