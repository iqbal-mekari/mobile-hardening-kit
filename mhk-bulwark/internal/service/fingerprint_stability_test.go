package service

import (
	"testing"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/reporting"
)

func TestStaticFindingFingerprintStableAcrossArtifactRepack(t *testing.T) {
	check := model.Check{
		ID:      "android.debuggable",
		Outcome: model.Observed,
		Reason:  "decoded manifest enables debuggable",
		Evidence: []model.Evidence{{
			Kind: "manifest_attribute", Source: "AndroidManifest.xml",
			Detail: "android:debuggable=true", Location: "AndroidManifest.xml",
		}},
	}
	artifact := func(id, sha string) model.Artifact {
		return model.Artifact{Identity: model.ArtifactIdentity{
			ID: id, SHA256: sha, Platform: model.Android, AppID: "org.example.app", Version: "1.0",
		}}
	}
	baseline := finalizeStatic(model.Job{ID: "baseline"}, artifact("artifact-one", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), model.Report{
		Schema: model.ReportSchema,
		Checks: []model.Check{check}, Findings: []model.Finding{}, Limitations: []string{},
	}, model.Detect, nil)
	current := finalizeStatic(model.Job{ID: "current"}, artifact("artifact-two", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"), model.Report{
		Schema: model.ReportSchema,
		Checks: []model.Check{check}, Findings: []model.Finding{}, Limitations: []string{},
	}, model.Detect, nil)
	if len(baseline.Findings) != 1 || len(current.Findings) != 1 {
		t.Fatalf("expected one finalized risk finding each: baseline=%d current=%d", len(baseline.Findings), len(current.Findings))
	}
	if baseline.Findings[0].Fingerprint != current.Findings[0].Fingerprint {
		t.Fatalf("unchanged finding changed fingerprint across repack: %q != %q", baseline.Findings[0].Fingerprint, current.Findings[0].Fingerprint)
	}
	diff, err := reporting.Diff(current, baseline, "same-provenance", "same-provenance")
	if err != nil {
		t.Fatal(err)
	}
	if len(diff.Items) != 1 || diff.Items[0].Class != reporting.Existing {
		t.Fatalf("unchanged finding must remain existing after repack: %#v", diff.Items)
	}

	changedCheck := check
	changedCheck.Evidence = []model.Evidence{{
		Kind: "manifest_attribute", Source: "AndroidManifest.xml",
		Detail: "android:debuggable=false", Location: "AndroidManifest.xml",
	}}
	changed := finalizeStatic(model.Job{ID: "changed"}, artifact("artifact-three", "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"), model.Report{
		Schema: model.ReportSchema,
		Checks: []model.Check{changedCheck}, Findings: []model.Finding{}, Limitations: []string{},
	}, model.Detect, nil)
	if len(changed.Findings) != 1 || changed.Findings[0].Fingerprint == baseline.Findings[0].Fingerprint {
		t.Fatalf("meaningfully changed evidence collapsed to same finding fingerprint: baseline=%#v changed=%#v", baseline.Findings, changed.Findings)
	}
}
