package analysis

import (
	"crypto/sha256"
	"encoding/hex"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

func attachSignedEntitlements(inv *Inventory, evidence []EntitlementsEvidence, mainBundleID string) (model.Outcome, []model.Finding) {
	outcome := model.Unavailable
	findings := []model.Finding{}
	covered := map[string]bool{}
	expected := len(inv.IOSBundles)
	if expected == 0 {
		expected = 1
	}
	for _, e := range evidence {
		if e.Source != "codesign" || !e.SignatureVerified || e.BundleID == "" {
			continue
		}
		index := -1
		for i, b := range inv.IOSBundles {
			if b.BundleID != e.BundleID {
				continue
			}
			if e.BundlePath != "" && b.Path != e.BundlePath {
				continue
			}
			if e.BundlePath == "" && (b.Kind != "app" || b.BundleID != mainBundleID) {
				continue
			}
			index = i
			break
		}
		standaloneMain := index < 0 && len(inv.IOSBundles) == 0 && e.BundleID == mainBundleID && e.BundlePath == ""
		if index < 0 && !standaloneMain {
			continue
		}
		key := e.BundleID
		if index >= 0 {
			key = inv.IOSBundles[index].Path + "\x00" + e.BundleID
		}
		if covered[key] {
			continue
		}
		covered[key] = true
		if index >= 0 {
			inv.IOSBundles[index].Entitlements = e.Values
		}
		if e.BundleID == mainBundleID {
			inv.Entitlements = e.Values
		}
		outcome = model.NotDetected
		for name, value := range e.Values {
			if !riskyEntitlement(name, value) {
				continue
			}
			outcome = model.Observed
			sum := sha256.Sum256([]byte(key + "\x00" + name))
			findings = append(findings, model.Finding{ID: "ios-entitlement-" + hex.EncodeToString(sum[:8]), CheckID: "ios.entitlements", Severity: model.High, Confidence: model.HighConfidence, Title: "Risky signed entitlement", Description: "A verified bundle contains a security-sensitive entitlement.", Fingerprint: hex.EncodeToString(sum[:]), Evidence: []model.Evidence{{Kind: "codesign_entitlement", Source: "codesign", Detail: name, Location: safeLocation(e.BundleID)}}})
		}
	}
	if outcome != model.Observed && len(covered) != expected {
		outcome = model.Unavailable
	}
	return outcome, findings
}
