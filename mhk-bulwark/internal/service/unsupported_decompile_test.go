package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/engines"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

func TestUnsupportedDecompileRetainsStaticMetadataAndCapability(t *testing.T) {
	s := newTestService(t, "")
	const appID = "com.example.iosfixture"
	art, err := s.ws.ImportArtifact(strings.NewReader("retained iOS fixture:"+t.Name()), model.Artifact{
		Schema: model.ArtifactSchema, Kind: "ipa",
		Identity: model.ArtifactIdentity{AppID: appID, Platform: model.IOS,
			Signing: &model.SigningEvidence{SHA256: signerA, Status: "verified"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	mainPath := "Payload/fixture.app/fixture"
	aotPath := "Payload/fixture.app/Frameworks/App.framework/App"
	plistPath := "Payload/fixture.app/Info.plist"
	plistData := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.example.iosfixture</string>
<key>CFBundleExecutable</key><string>fixture</string>
<key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key><true/></dict>
</dict></plist>`)
	files := make([]ingest.File, 0, 3)
	for _, item := range []struct {
		path string
		data []byte
	}{{mainPath, []byte("main executable")}, {aotPath, []byte("AOT framework")}, {plistPath, plistData}} {
		full := filepath.Join(s.treePath(art.Identity.ID), filepath.FromSlash(item.path))
		if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, item.data, 0600); err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(item.data)
		files = append(files, ingest.File{Path: item.path, Size: int64(len(item.data)), SHA256: hex.EncodeToString(digest[:])})
	}
	rec := &inspectionRecord{
		Schema: inspectionSchema, ArtifactID: art.Identity.ID, ArtifactSHA256: art.Identity.SHA256,
		InspectedAt: time.Now().UTC(),
		Inspection: ingest.Inspection{
			Kind: "ipa", Identity: ingest.Identity{AppID: appID, Platform: "ios", SignerSHA256: signerA},
			IOS: &ingest.IOSMetadata{BundleID: appID, Executable: "fixture"}, Files: files,
			CodeImages: []ingest.CodeImage{{Path: mainPath, Architectures: []string{"arm64"}}, {Path: aotPath, Architectures: []string{"arm64"}}},
		},
	}
	if err := writeJSONAtomic(filepath.Join(s.inspectionDir(art.Identity.ID), "inspection.json"), rec); err != nil {
		t.Fatal(err)
	}
	grant, err := s.Consent(context.Background(), operator, consentFor(art, "decompile"))
	if err != nil {
		t.Fatal(err)
	}
	job, err := s.CreateJob(context.Background(), operator, model.JobRequest{
		Operation: model.Decompile, ArtifactID: art.Identity.ID, ConsentID: grant.Consent.ID,
		Options: model.AnalysisOptions{Backend: "r2flutter", ABI: "x86_64"},
	})
	if err != nil {
		t.Fatal(err)
	}
	final := waitTerminal(t, s, job.ID)
	if final.State != model.Succeeded || final.Result == nil || final.Result.Outcome != model.Observed || final.Result.CoverageStatus != "incomplete" {
		t.Fatalf("unsupported decompile did not preserve observed static risk and incomplete coverage: %+v", final)
	}
	if final.Result.PolicyPassed == nil || *final.Result.PolicyPassed || final.Result.ExitCode == nil || *final.Result.ExitCode != 1 {
		t.Fatalf("unsupported output must fail the required-check policy: %+v", final.Result)
	}
	report, err := s.Report(job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if report.ID != "report-"+job.ID || final.Result.ReportID != report.ID || report.Operation != model.Decompile {
		t.Fatalf("unsupported report identity does not match its job: report=%+v result=%+v", report, final.Result)
	}
	if report.Artifact.ID != art.Identity.ID || report.Artifact.AppID != appID ||
		report.Artifact.Signing == nil || report.Artifact.Signing.SHA256 != signerA {
		t.Fatalf("artifact metadata was lost: %+v", report.Artifact)
	}
	if !strings.Contains(strings.Join(report.Limitations, "\n"), "backend capability refusal; requested analysis is incomplete") {
		t.Fatalf("capability refusal limitation missing: %+v", report.Limitations)
	}
	var outputCheck, atsCheck, signerCheck *model.Check
	for i := range report.Checks {
		switch report.Checks[i].ID {
		case "decompile.output":
			outputCheck = &report.Checks[i]
		case "ios.ats.exceptions":
			atsCheck = &report.Checks[i]
		case "ios.signature.matches_expected":
			signerCheck = &report.Checks[i]
		}
	}
	if outputCheck == nil || outputCheck.Outcome != model.Unsupported {
		t.Fatalf("missing typed unsupported decompile check: %+v", outputCheck)
	}
	capability := false
	for _, evidence := range outputCheck.Evidence {
		if evidence.Kind == "unsupported_capability" && evidence.Source == "architecture" {
			capability = true
		}
	}
	if !capability {
		t.Fatalf("unsupported capability metadata missing: %+v", outputCheck.Evidence)
	}
	if atsCheck == nil || atsCheck.Outcome != model.Observed || !strings.Contains(atsCheck.Reason, "Info.plist") {
		t.Fatalf("supported ATS metadata check was lost: %+v", atsCheck)
	}
	if signerCheck == nil || signerCheck.Outcome != model.NotConfigured {
		t.Fatalf("supported signer metadata check was lost: %+v", signerCheck)
	}
	foundATS := false
	for _, finding := range report.Findings {
		if finding.CheckID == "ios.ats.exceptions" {
			foundATS = true
		}
	}
	if !foundATS {
		t.Fatalf("Info.plist risk finding was lost: %+v", report.Findings)
	}
}

func TestUnsupportedDecompileReportRetainsPartialEvidenceAndErrors(t *testing.T) {
	job := model.Job{ID: "job-unsupported"}
	art := model.Artifact{Identity: model.ArtifactIdentity{ID: "artifact-unsupported", Platform: model.IOS}}
	generatedAt := time.Date(2026, time.November, 8, 0, 0, 0, 0, time.UTC)
	backendCheck := model.Check{
		ID: "backend.partial", Outcome: model.Error, Reason: "partial inspection failed",
		Evidence: []model.Evidence{{Kind: "backend_error", Detail: "retained inspection error"}},
	}
	base := model.Report{
		ID: "analyzer-report", Checks: []model.Check{backendCheck},
		Limitations: []string{"static inspection was partial"}, GeneratedAt: generatedAt,
	}
	result := engines.Result{
		Files:       []model.FileMetadata{{Path: "partial/metadata.json"}},
		Provenance:  []model.Evidence{{Kind: "backend", Source: "r2flutter", Detail: "partial normalized metadata"}},
		Limitations: []string{"selected architecture was not available"},
	}
	refusal := &model.UnsupportedInputError{Capability: "architecture", Reason: "requested architecture is unavailable"}

	report := unsupportedDecompileReport(job, art, base, result, refusal)
	if report.ID != "report-"+job.ID || report.Operation != model.Decompile || report.Artifact.ID != art.Identity.ID ||
		!report.GeneratedAt.Equal(generatedAt) {
		t.Fatalf("static report identity or timestamp was lost: %+v", report)
	}
	if report.Outcome != model.Error || len(report.Checks) != 2 || report.Checks[0].ID != backendCheck.ID ||
		report.Checks[0].Outcome != model.Error || report.Checks[0].Evidence[0] != backendCheck.Evidence[0] {
		t.Fatalf("available backend error was suppressed: %+v", report)
	}
	output := report.Checks[1]
	if output.ID != "decompile.output" || output.Outcome != model.Unsupported || output.Reason != refusal.Reason ||
		len(output.Evidence) != 3 || output.Evidence[0].Kind != "unsupported_capability" ||
		output.Evidence[0].Source != refusal.Capability || output.Evidence[1].Kind != "partial_output" ||
		output.Evidence[2] != result.Provenance[0] {
		t.Fatalf("unsupported capability or partial evidence was lost: %+v", output)
	}
	limitations := strings.Join(report.Limitations, "\n")
	if !strings.Contains(limitations, base.Limitations[0]) || !strings.Contains(limitations, result.Limitations[0]) ||
		!strings.Contains(limitations, "backend capability refusal") {
		t.Fatalf("static or backend limitations were lost: %+v", report.Limitations)
	}
	if len(report.Findings) != 0 {
		t.Fatalf("unsupported output invented findings: %+v", report.Findings)
	}
}
