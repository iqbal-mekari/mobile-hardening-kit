package reporting

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

func fixtureReport() model.Report {
	return model.Report{Schema: model.ReportSchema, ID: "report-test", Artifact: model.ArtifactIdentity{ID: "artifact", SHA256: strings.Repeat("a", 64), Platform: model.Android}, Operation: model.Detect, Outcome: model.Observed, Checks: []model.Check{{ID: "android.debuggable", Outcome: model.Observed, Reason: "observed", Evidence: []model.Evidence{}}, {ID: "secrets.detected", Outcome: model.Observed, Reason: "observed", Evidence: []model.Evidence{}}}, Findings: []model.Finding{{ID: "f1", CheckID: "secrets.detected", Severity: model.High, Confidence: model.LowConfidence, Title: "Potential embedded secret", Description: "redacted only", Fingerprint: "stable", Evidence: []model.Evidence{{Kind: "secret_digest", Detail: "digest deadbeef", Location: "assets/config"}}}}, Limitations: []string{}, GeneratedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
}
func TestExportsRedactedAndValidSARIF(t *testing.T) {
	r := fixtureReport()
	j, e := JSON(r)
	if e != nil {
		t.Fatal(e)
	}
	s, e := ToSARIF(r)
	if e != nil {
		t.Fatal(e)
	}
	m, e := Markdown(r)
	if e != nil {
		t.Fatal(e)
	}
	for _, b := range [][]byte{j, s, m} {
		if strings.Contains(string(b), "raw-secret-value") {
			t.Fatal("raw secret leaked")
		}
	}
	var doc map[string]any
	if e = json.Unmarshal(s, &doc); e != nil {
		t.Fatal(e)
	}
	if doc["version"] != "2.1.0" {
		t.Fatal("invalid SARIF version")
	}
	if !strings.Contains(string(m), "digest deadbeef") {
		t.Fatal("redacted evidence missing")
	}
}
func TestExportsRedactSecretsAcrossFormats(t *testing.T) {
	r := fixtureReport()
	r.Findings[0].Evidence[0].Detail = "api_key=supersecretXYZ token=secondsecretXYZ"
	j, e := JSON(r)
	if e != nil {
		t.Fatal(e)
	}
	s, e := ToSARIF(r)
	if e != nil {
		t.Fatal(e)
	}
	m, e := Markdown(r)
	if e != nil {
		t.Fatal(e)
	}
	for _, b := range [][]byte{j, s, m} {
		if strings.Contains(string(b), "supersecretXYZ") || strings.Contains(string(b), "secondsecretXYZ") {
			t.Fatal("raw secret leaked")
		}
	}
	var doc map[string]any
	if e = json.Unmarshal(s, &doc); e != nil {
		t.Fatal(e)
	}
	if doc["version"] != "2.1.0" {
		t.Fatal("invalid SARIF version")
	}
	if !strings.Contains(string(m), "&#91;REDACTED&#93;") {
		t.Fatal("redacted evidence missing")
	}
}
func TestRedactTextPreservesOriginalOffsetsForUnicode(t *testing.T) {
	const rawIdentifier = "/private/host/build-identifier"
	input := "İİİİ TOKEN=" + rawIdentifier + " keep-MiXeD"
	got := redactText(input)
	if strings.Contains(got, rawIdentifier) {
		t.Fatalf("raw host identifier leaked: %q", got)
	}
	if !utf8.ValidString(got) || !strings.HasPrefix(got, "İİİİ ") {
		t.Fatalf("Unicode prefix was corrupted: %q", got)
	}
	if !strings.Contains(got, "keep-MiXeD") {
		t.Fatalf("mixed-case surrounding text changed: %q", got)
	}
}

func TestRedactTextHandlesUnicodeCaseContraction(t *testing.T) {
	got := redactText(strings.Repeat("ı", 21) + " AKIA1234567890123456")
	if strings.Contains(got, "AKIA1234567890123456") {
		t.Fatalf("raw access-key identifier leaked: %q", got)
	}
	if !strings.HasPrefix(got, strings.Repeat("ı", 21)+" ") || !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("Unicode prefix or surrounding text changed: %q", got)
	}
}
func TestSafeFilenameRemovesPathsAndUnsafeCharacters(t *testing.T) {
	got := SafeFilename("../../secret name.json")
	if got != "secret_name.json" {
		t.Fatalf("unsafe filename: %q", got)
	}
	if SafeFilename("../../..") != "report" {
		t.Fatal("empty filename has no safe fallback")
	}
}

func TestMarkdownKeepsArtifactTextInert(t *testing.T) {
	r := fixtureReport()
	r.Protections = []model.Protection{{
		ID: "android.protection.root_checks", Name: "Root checks", State: model.ProtectionPresent, Reason: "found", Layer: "dex", Limitation: "none",
		Evidence: []model.Evidence{{Kind: "k", Source: "dex", Detail: "![x](https://evil.example/t.png) `a` *b*\n# heading", Location: "lib/x`![y](https:evil.example)`/a.so"}},
	}}
	m, err := Markdown(r)
	if err != nil {
		t.Fatal(err)
	}
	want := "\n- Evidence (k): !&#91;x&#93;(https&#58;//evil.example/t.png) &#96;a&#96; &#42;b&#42; # heading at `lib/x'![y](https:evil.example)'/a.so`\n"
	if !strings.Contains(string(m), want) {
		t.Fatalf("markdown = %s", m)
	}
}

func TestProtectionsAreExportedAsRedactedNotes(t *testing.T) {
	r := fixtureReport()
	r.Findings = nil
	r.Protections = []model.Protection{{
		ID: "android.protection.root_checks", Name: "Root checks", State: model.ProtectionPresent, Reason: "a library is in the artifact",
		Layer: "dex", Owner: "third_party", Limitation: "Presence does not show that a check runs.",
		Evidence: []model.Evidence{{Kind: "dex_string", Source: "dex", Detail: "token=secondsecretXYZ", Location: "classes.dex"}},
	}}
	j, err := JSON(r)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ToSARIF(r)
	if err != nil {
		t.Fatal(err)
	}
	m, err := Markdown(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range [][]byte{j, s, m} {
		if strings.Contains(string(b), "secondsecretXYZ") {
			t.Fatal("raw secret leaked")
		}
	}
	if r.Protections[0].Evidence[0].Detail != "token=secondsecretXYZ" {
		t.Fatal("export changed the caller's evidence")
	}
	var doc SARIF
	if err := json.Unmarshal(s, &doc); err != nil {
		t.Fatal(err)
	}
	if results := doc.Runs[0].Results; len(results) != 1 || results[0].Level != "note" || results[0].Properties["category"] != "protection" || !strings.Contains(results[0].Message.Text, "not a problem") {
		t.Fatalf("SARIF results = %+v", results)
	}
	if !strings.Contains(string(m), "## Protections") || !strings.Contains(string(m), "No findings reported") {
		t.Fatalf("markdown = %s", m)
	}
	if got := ClassifyExit(r, Policy{FailSeverities: []model.Severity{model.Info, model.Low}}, 0); !got.Passed {
		t.Fatalf("protections affected the policy: %+v", got)
	}
}

func TestReportWithoutProtectionsKeepsItsShape(t *testing.T) {
	j, err := JSON(fixtureReport())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(j), "protections") {
		t.Fatal("an empty inventory was serialized")
	}
}
