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
	if !strings.Contains(string(m), "[REDACTED]") {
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
