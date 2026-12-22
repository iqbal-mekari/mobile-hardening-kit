package analysis

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

func TestAnalyzeIOSATSExceptionsAndEncryption(t *testing.T) {
	root := t.TempDir()
	plist := `<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key><true/></dict></dict></plist>`
	if err := os.WriteFile(filepath.Join(root, "Info.plist"), []byte(plist), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := Analyze(context.Background(), Request{Artifact: model.Artifact{Identity: model.ArtifactIdentity{ID: "artifact-ios", SHA256: strings.Repeat("c", 64), Platform: model.IOS}}, Inspection: ingest.Inspection{IOS: &ingest.IOSMetadata{BundleID: "example.ios"}, CodeImages: []ingest.CodeImage{{Path: "Frameworks/Example", Encrypted: true}}}, Root: root, SecretKey: []byte(strings.Repeat("k", 32))})
	if err != nil {
		t.Fatal(err)
	}
	outcomes := map[string]model.Outcome{}
	for _, c := range result.Report.Checks {
		outcomes[c.ID] = c.Outcome
	}
	if outcomes["ios.ats.exceptions"] != model.Observed || outcomes["ios.encryption"] != model.Observed || outcomes["ios.entitlements"] != model.Unavailable {
		t.Fatalf("unexpected iOS checks: %#v", outcomes)
	}
	if len(result.Inventory.ATSExceptions) != 1 {
		t.Fatalf("ATS exception inventory missing: %#v", result.Inventory.ATSExceptions)
	}
}
