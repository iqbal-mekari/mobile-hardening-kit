package analysis

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

func TestAnalyzeDecodedManifestAndSecretRedaction(t *testing.T) {
	root := t.TempDir()
	data := `<manifest xmlns:android="http://schemas.android.com/apk/res/android"><uses-permission android:name="android.permission.INTERNET"/><application android:debuggable="true" android:allowBackup="false"><activity android:name=".Main" android:exported="true"/></application></manifest>`
	if err := os.WriteFile(filepath.Join(root, "AndroidManifest.xml"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	secret := "api_key=live_example_secret_value"
	if err := os.MkdirAll(filepath.Join(root, "assets"), 0700); err != nil {
		t.Fatal(err)
	}
	diskSecret := "token=resource_secret_value"
	if err := os.WriteFile(filepath.Join(root, "assets", "settings.txt"), []byte(diskSecret), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := Analyze(context.Background(), Request{Artifact: model.Artifact{Identity: model.ArtifactIdentity{ID: "artifact-1", SHA256: strings.Repeat("a", 64), AppID: "example.app", Platform: model.Android}}, Inspection: ingest.Inspection{Android: &ingest.AndroidMetadata{Debuggable: true, TargetSDK: 26}}, Root: root, Strings: []StringEvidence{{Value: secret, Path: "assets/config.txt", Backend: "fixture", Precision: "exact"}}, SecretKey: []byte(strings.Repeat("k", 32)), Now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Inventory.Permissions) != 1 || len(r.Inventory.Components) != 1 || len(r.Report.Findings) != 2 {
		t.Fatalf("unexpected results: %#v", r)
	}
	reportJSON := string(mustJSON(t, r.Report))
	if strings.Contains(reportJSON, secret) || strings.Contains(reportJSON, diskSecret) {
		t.Fatal("raw secret escaped into report")
	}
	if r.Report.Checks[0].Outcome != model.Observed {
		t.Fatal("expected positive debuggable check")
	}
	outcomes := map[string]model.Outcome{}
	for _, c := range r.Report.Checks {
		outcomes[c.ID] = c.Outcome
	}
	if outcomes["android.allow_backup"] != model.NotDetected || outcomes["android.cleartext"] != model.Observed || outcomes["android.component.exported"] != model.Observed {
		t.Fatalf("manifest defaults/precedence missed: %#v", outcomes)
	}
}
func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestAnalyzeRefusesNonXMLBinaryManifestAndMissingKey(t *testing.T) {
	root := t.TempDir()
	if e := os.WriteFile(filepath.Join(root, "AndroidManifest.xml"), []byte{0, 1, 2}, 0600); e != nil {
		t.Fatal(e)
	}
	r, e := Analyze(context.Background(), Request{Artifact: model.Artifact{Identity: model.ArtifactIdentity{ID: "artifact-binary", SHA256: strings.Repeat("b", 64), Platform: model.Android}}, Root: root, SecretKey: make([]byte, 32)})
	if e != nil {
		t.Fatal(e)
	}
	if len(r.Inventory.Limitations) == 0 {
		t.Fatal("binary manifest treated as analyzed")
	}
	if _, e = Analyze(context.Background(), Request{Root: root}); e == nil {
		t.Fatal("missing key accepted")
	}
}
