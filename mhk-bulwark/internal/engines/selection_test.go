package engines

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/jobs"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/toolchain"
)

func TestSelectedBaseAPKUsesExactMemberAndVerifiesDigest(t *testing.T) {
	root := t.TempDir()
	baseBytes := []byte("selected base apk bytes")
	basePath := filepath.Join(root, "splits", "z-base.apk")
	if err := os.MkdirAll(filepath.Dir(basePath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(basePath, baseBytes, 0600); err != nil {
		t.Fatal(err)
	}
	otherPath := filepath.Join(root, "splits", "a-config.apk")
	if err := os.WriteFile(otherPath, []byte("feature bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(baseBytes)
	inspection := ingest.Inspection{
		SelectedAPKs: []string{"splits/a-config.apk", "splits/z-base.apk"},
		APKMembers: []ingest.APKMember{
			{Path: "splits/z-base.apk", SHA256: hex.EncodeToString(sum[:]), Base: true},
			{Path: "splits/a-config.apk", SHA256: "not-the-base", Base: false},
			{Path: "splits/unselected-base.apk", SHA256: "not-selected", Base: true},
		},
	}
	got, selected, err := selectedBaseAPK(Request{ExtractedDir: root, Inspection: inspection})
	if err != nil {
		t.Fatal(err)
	}
	if !selected || got != basePath {
		t.Fatalf("selected base = %q, %v; want %q, true", got, selected, basePath)
	}

	calls := 0
	engine, err := New(Config{
		Tools: map[string]string{"jadx": basePath},
		Pins: map[string]toolchain.Pin{
			"jadx": {Kind: "zip", Version: "fixture", SHA256: hex.EncodeToString(sum[:])},
		},
		Runner: func(_ context.Context, spec jobs.ProcessSpec) (jobs.ProcessResult, error) {
			calls++
			if len(spec.Args) == 0 || spec.Args[len(spec.Args)-1] != basePath {
				t.Errorf("backend did not receive selected base: %v", spec.Args)
			}
			err := os.WriteFile(filepath.Join(spec.Dir, "Main.java"), []byte("class Main {}\n"), 0600)
			return jobs.ProcessResult{}, err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := Request{
		JobID: "selected-base", Artifact: model.Artifact{Identity: model.ArtifactIdentity{Platform: model.Android}},
		Inspection: inspection, InputPath: otherPath, ExtractedDir: root,
		OutputDir: filepath.Join(root, "output"), Backend: "jadx",
	}
	result, err := engine.Run(context.Background(), request)
	if err != nil || calls != 1 || len(result.Files) != 1 {
		t.Fatalf("selected base analysis failed: calls=%d files=%v err=%v", calls, result.Files, err)
	}
	var selectedEvidence model.Evidence
	selectedCount := 0
	for _, evidence := range result.Provenance {
		if evidence.Kind == "selected_apk" {
			selectedEvidence = evidence
			selectedCount++
		}
	}
	if selectedCount != 1 || selectedEvidence.Source != "splits/z-base.apk" || selectedEvidence.Detail != hex.EncodeToString(sum[:]) {
		t.Fatalf("selected base provenance: count=%d evidence=%+v", selectedCount, selectedEvidence)
	}

	inspection.APKMembers[0].SHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
	if _, _, err := selectedBaseAPK(Request{ExtractedDir: root, Inspection: inspection}); err == nil {
		t.Fatal("accepted selected base whose bytes do not match its recorded digest")
	}
	if _, err := engine.Run(context.Background(), request); err == nil || calls != 1 {
		t.Fatalf("changed base digest reached backend: calls=%d err=%v", calls, err)
	}
}

func TestSelectedBaseAPKRejectsMissingOrEscapingBase(t *testing.T) {
	for _, tc := range []struct {
		name       string
		selected   []string
		memberPath string
	}{
		{name: "no selected base", selected: []string{"feature.apk"}, memberPath: "base.apk"},
		{name: "escaping base", selected: []string{"../base.apk"}, memberPath: "../base.apk"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			_, _, err := selectedBaseAPK(Request{ExtractedDir: root, Inspection: ingest.Inspection{
				SelectedAPKs: tc.selected,
				APKMembers:   []ingest.APKMember{{Path: tc.memberPath, SHA256: "", Base: true}},
			}})
			if err == nil {
				t.Fatal("accepted an absent or escaping selected base")
			}
		})
	}
}
