package analysis

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

func TestInstrumentationSignatureDetectionAndNegativeCoverage(t *testing.T) {
	for _, tc := range []struct {
		name, path, body string
		want             model.Outcome
	}{{"known library", "lib/arm64-v8a/libfrida-gadget.so", "", model.Observed}, {"known class reference", "classes.dex", "de/robv/android/xposed/IXposedHookLoadPackage", model.Observed}, {"ordinary binary", "lib/arm64-v8a/libnative.so", "ordinary native code", model.NotDetected}} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if e := os.MkdirAll(filepath.Dir(filepath.Join(root, tc.path)), 0700); e != nil {
				t.Fatal(e)
			}
			if e := os.WriteFile(filepath.Join(root, tc.path), []byte(tc.body), 0600); e != nil {
				t.Fatal(e)
			}
			h := sha256.Sum256([]byte(tc.body))
			ins := ingest.Inspection{Android: &ingest.AndroidMetadata{TargetSDK: 33}, Files: []ingest.File{{Path: tc.path, Size: int64(len(tc.body)), SHA256: hex.EncodeToString(h[:])}}}
			r, e := Analyze(context.Background(), Request{Artifact: model.Artifact{Identity: model.ArtifactIdentity{ID: "instrumentation", SHA256: strings.Repeat("e", 64), Platform: model.Android}}, Inspection: ins, Root: root, SecretKey: []byte(strings.Repeat("k", 32))})
			if e != nil {
				t.Fatal(e)
			}
			var got model.Outcome
			for _, c := range r.Report.Checks {
				if c.ID == "android.instrumentation_libraries" {
					got = c.Outcome
				}
			}
			if got != tc.want {
				t.Fatalf("got %s want %s", got, tc.want)
			}
		})
	}
}
