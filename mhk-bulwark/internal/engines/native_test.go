package engines

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/jobs"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

func TestResolveIOSExecutable(t *testing.T) {
	for _, tc := range []struct {
		name   string
		images []ingest.CodeImage
		files  []string
		want   string
	}{
		{name: "nested IPA app", images: []ingest.CodeImage{{Path: "Payload/App.app/App"}}, files: []string{"Payload/App.app/App"}, want: "Payload/App.app/App"},
		{name: "framework is not selected", images: []ingest.CodeImage{{Path: "Payload/App.app/Frameworks/App.framework/App"}, {Path: "Payload/App.app/App"}}, files: []string{"Payload/App.app/App"}, want: "Payload/App.app/App"},
		{name: "missing", images: []ingest.CodeImage{{Path: "Payload/App.app/Other"}}},
		{name: "ambiguous main app images", images: []ingest.CodeImage{{Path: "Payload/App.app/App"}, {Path: "Other.app/App"}}, files: []string{"Payload/App.app/App", "Other.app/App"}},
		{name: "uncontained image", images: []ingest.CodeImage{{Path: "Payload/App.app/App"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for _, rel := range tc.files {
				full := filepath.Join(root, filepath.FromSlash(rel))
				if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(full, []byte("binary"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			got, _, err := resolveIOSExecutable(root, "App", tc.images)
			if tc.want == "" {
				if err == nil {
					t.Fatalf("expected resolution failure, got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != filepath.Join(root, filepath.FromSlash(tc.want)) {
				t.Fatalf("got %q", got)
			}
		})
	}
}

func TestResolveIOSExecutableRejectsUncontainedPath(t *testing.T) {
	root := t.TempDir()
	_, _, err := resolveIOSExecutable(root, "App", []ingest.CodeImage{{Path: "Payload/App.app/../../App"}})
	if err == nil || !strings.Contains(err.Error(), "missing or ambiguous") {
		t.Fatalf("expected fail-closed resolution, got %v", err)
	}
}

func TestRunNativeRejectsUnsupportedMainArchitectureBeforeTools(t *testing.T) {
	root := t.TempDir()
	exe := filepath.Join(root, "Payload", "App.app", "App")
	if err := os.MkdirAll(filepath.Dir(exe), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, []byte("not parsed for unsupported metadata"), 0600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	engine := &Engine{cfg: Config{Runner: func(context.Context, jobs.ProcessSpec) (jobs.ProcessResult, error) {
		calls++
		return jobs.ProcessResult{}, nil
	}}}
	out := Result{}
	err := engine.runNative(context.Background(), Request{
		ExtractedDir: root, OutputDir: filepath.Join(root, "out"), ABI: "x86_64",
		Inspection: ingest.Inspection{IOS: &ingest.IOSMetadata{Executable: "App"}, CodeImages: []ingest.CodeImage{
			{Path: "Payload/App.app/App", Architectures: []string{"arm64"}},
			{Path: "Payload/App.app/Frameworks/Other.framework/Other", Architectures: []string{"x86_64"}},
		}},
	}, &out)
	var unsupported *model.UnsupportedInputError
	if !errors.As(err, &unsupported) || unsupported.Capability != "ios_native" || unsupported.Reason != "unsupported_architecture" || calls != 0 {
		t.Fatalf("unsupported main architecture result = %v, calls = %d", err, calls)
	}
}

func TestRunNativeEncryptedImageSkipsDisassemblyAndStrings(t *testing.T) {
	root := t.TempDir()
	exe := filepath.Join(root, "Payload", "App.app", "App")
	if err := os.MkdirAll(filepath.Dir(exe), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, []byte("encrypted"), 0600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	engine := &Engine{cfg: Config{Tools: map[string]string{"otool": "otool", "nm": "nm"}, Runner: func(context.Context, jobs.ProcessSpec) (jobs.ProcessResult, error) {
		calls++
		return jobs.ProcessResult{}, nil
	}}}
	out := Result{}
	err := engine.runNative(context.Background(), Request{
		ExtractedDir: root, OutputDir: filepath.Join(root, "out"),
		Inspection: ingest.Inspection{IOS: &ingest.IOSMetadata{Executable: "App"}, CodeImages: []ingest.CodeImage{{Path: "Payload/App.app/App", Architectures: []string{"arm64"}, Encrypted: true}}},
	}, &out)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 3 || len(out.Strings) != 0 {
		t.Fatalf("encrypted analysis calls = %d, strings = %d", calls, len(out.Strings))
	}
	for _, name := range []string{"load-commands.txt", "dependencies.txt", "symbols.txt"} {
		if _, err := os.Stat(filepath.Join(root, "out", "native", name)); err != nil {
			t.Fatalf("encrypted metadata product %s: %v", name, err)
		}
	}
	for _, name := range []string{"disassembly.txt", "strings.txt"} {
		if _, err := os.Stat(filepath.Join(root, "out", "native", name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("encrypted product %s should not exist: %v", name, err)
		}
	}
}
