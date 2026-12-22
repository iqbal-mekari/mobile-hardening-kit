package analysis

import (
	"context"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
	"strings"
	"testing"
)

func entitlementAnalysis(t *testing.T, evidence []EntitlementsEvidence) Result {
	t.Helper()
	r, err := Analyze(context.Background(), Request{Artifact: model.Artifact{Identity: model.ArtifactIdentity{ID: "ios-entitlements", SHA256: strings.Repeat("f", 64), Platform: model.IOS, AppID: "org.example.app"}}, Inspection: ingest.Inspection{IOS: &ingest.IOSMetadata{BundleID: "org.example.app"}}, Root: t.TempDir(), SecretKey: []byte(strings.Repeat("k", 32)), Entitlements: evidence})
	if err != nil {
		t.Fatal(err)
	}
	return r
}
func entitlementOutcome(r Result) model.Outcome {
	for _, c := range r.Report.Checks {
		if c.ID == "ios.entitlements" {
			return c.Outcome
		}
	}
	return "missing"
}
func TestEntitlementsRequireVerifiedCodesignAndDetectRiskyCapabilities(t *testing.T) {
	unverified := entitlementAnalysis(t, []EntitlementsEvidence{{BundleID: "org.example.app", Source: "codesign", Values: map[string]any{"get-task-allow": true}}})
	if entitlementOutcome(unverified) != model.Unavailable || len(unverified.Report.Findings) != 0 {
		t.Fatal("unverified entitlement evidence was trusted")
	}
	verified := entitlementAnalysis(t, []EntitlementsEvidence{{BundleID: "org.example.app", Source: "codesign", SignatureVerified: true, Values: map[string]any{"get-task-allow": true, "aps-environment": "development"}}})
	if entitlementOutcome(verified) != model.Observed || len(verified.Inventory.Entitlements) != 2 || len(verified.Report.Findings) != 2 {
		t.Fatalf("verified risky entitlements missing: %#v", verified)
	}
	safe := entitlementAnalysis(t, []EntitlementsEvidence{{BundleID: "org.example.app", Source: "codesign", SignatureVerified: true, Values: map[string]any{"get-task-allow": false, "aps-environment": "production"}}})
	if entitlementOutcome(safe) != model.NotDetected || len(safe.Report.Findings) != 0 {
		t.Fatal("safe verified entitlement set classified as risky")
	}
}
func TestEntitlementsAreScopedToExpectedBundleIdentity(t *testing.T) {
	r := entitlementAnalysis(t, []EntitlementsEvidence{{BundleID: "org.other.app", Source: "codesign", SignatureVerified: true, Values: map[string]any{"get-task-allow": true}}})
	if entitlementOutcome(r) != model.Unavailable {
		t.Fatal("another bundle's entitlements were merged")
	}
}
