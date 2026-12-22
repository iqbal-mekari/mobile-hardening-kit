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

func analyzeNetworkConfig(t *testing.T, reference, config string) Result {
	t.Helper()
	root := t.TempDir()
	manifest := `<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application android:networkSecurityConfig="` + reference + `"/></manifest>`
	files := map[string]string{"AndroidManifest.xml": manifest}
	if config != "" {
		files["res/xml/custom.xml"] = config
	}
	ins := ingest.Inspection{Android: &ingest.AndroidMetadata{TargetSDK: 33}}
	for p, content := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, p), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256([]byte(content))
		ins.Files = append(ins.Files, ingest.File{Path: p, Size: int64(len(content)), SHA256: hex.EncodeToString(h[:])})
	}
	r, err := Analyze(context.Background(), Request{Artifact: model.Artifact{Identity: model.ArtifactIdentity{ID: "netcfg", SHA256: strings.Repeat("d", 64), Platform: model.Android}}, Inspection: ins, Root: root, SecretKey: []byte(strings.Repeat("k", 32))})
	if err != nil {
		t.Fatal(err)
	}
	return r
}
func networkOutcome(r Result) model.Outcome {
	for _, c := range r.Report.Checks {
		if c.ID == "android.network_security_config" {
			return c.Outcome
		}
	}
	return "missing"
}
func TestNetworkSecurityConfigExplicitAllowTakesPrecedence(t *testing.T) {
	r := analyzeNetworkConfig(t, "@xml/custom", `<network-security-config><base-config cleartextTrafficPermitted="false"/><domain-config cleartextTrafficPermitted="true"><domain includeSubdomains="true">example.test</domain></domain-config></network-security-config>`)
	if networkOutcome(r) != model.Observed {
		t.Fatalf("explicit domain allow not reported: %s", networkOutcome(r))
	}
}
func TestNetworkSecurityConfigFalseIsNotFindingAndUnparsedIsUnavailable(t *testing.T) {
	r := analyzeNetworkConfig(t, "@xml/custom", `<network-security-config><base-config cleartextTrafficPermitted="false"/></network-security-config>`)
	if networkOutcome(r) != model.NotDetected {
		t.Fatalf("explicit deny treated as allowed: %s", networkOutcome(r))
	}
	r = analyzeNetworkConfig(t, "@xml/custom", `<network-security-config>`)
	if networkOutcome(r) != model.Unavailable {
		t.Fatalf("empty policy treated as clean: %s", networkOutcome(r))
	}
}
func TestNetworkSecurityConfigNotConfiguredAndUnmatchedReference(t *testing.T) {
	r := analyzeNetworkConfig(t, "", "")
	if networkOutcome(r) != model.NotConfigured {
		t.Fatalf("missing reference not distinguished: %s", networkOutcome(r))
	}
	r = analyzeNetworkConfig(t, "@xml/missing", "")
	if networkOutcome(r) != model.Unavailable {
		t.Fatalf("unmatched configured resource passed: %s", networkOutcome(r))
	}
}
