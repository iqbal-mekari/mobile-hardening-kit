package model

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const testChallenge = "0123456789abcdef-_AB"

func ptr(s string) *string { return &s }

func payloadHash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// boundReport returns a report as a client sends it, together with its payload.
func boundReport(t *testing.T) (RuntimeReport, string) {
	t.Helper()
	at := time.Date(2026, 12, 23, 12, 0, 0, 123000000, time.UTC)
	r := RuntimeReport{Schema: RuntimeReportSchema, ObservedAt: at,
		Signals: []RuntimeSignal{{Type: "root", ObservedAt: at, Metadata: map[string]any{"techniques": []any{"paths"}, "score": 1}}}}
	for _, id := range runtimeCheckOrder {
		r.Checks = append(r.Checks, RuntimeCheck{ID: id, Outcome: NotDetected, Reason: "none_found", Evidence: map[string]any{"checkedCount": 2}})
	}
	r.Challenge = ptr(testChallenge)
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	bind(&r.RuntimeBinding, string(raw))
	return r, string(raw)
}

func bind(b *RuntimeBinding, raw string) {
	b.Payload, b.PayloadSHA256 = ptr(raw), ptr(payloadHash(raw))
}

func TestRuntimeReportCheckOrderMatchesContract(t *testing.T) {
	want := "android.signer.matches_expected android.install_source.matches_expected android.native_libraries.match_expected ios.bundled_images.match_expected android.debuggable android.app.virtual_host android.app.secondary_profile ios.signing_identity.matches_expected android.accessibility.control_risk android.signer.apk_consistent"
	if got := strings.Join(runtimeCheckOrder, " "); got != want {
		t.Fatalf("check order %s", got)
	}
}

func TestRuntimeReportAcceptsMatchingPayload(t *testing.T) {
	r, raw := boundReport(t)
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	// The same number in another notation is still the same finding.
	bind(&r.RuntimeBinding, strings.ReplaceAll(raw, `"checkedCount":2`, `"checkedCount":2.0`))
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	// A report without a challenge has a payload without one.
	r.Challenge = nil
	bind(&r.RuntimeBinding, strings.Replace(raw, `,"challenge":"`+testChallenge+`"`, "", 1))
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	r.RuntimeBinding = RuntimeBinding{}
	if err := r.Validate(); err != nil {
		t.Fatalf("report without binding fields rejected: %v", err)
	}
}

func TestRuntimeReportRejectsBadBinding(t *testing.T) {
	replace := func(old, new string) func(*RuntimeReport, string) {
		return func(r *RuntimeReport, raw string) {
			changed := strings.Replace(raw, old, new, 1)
			if changed == raw {
				panic("replacement did not apply: " + old)
			}
			bind(&r.RuntimeBinding, changed)
		}
	}
	for name, change := range map[string]func(*RuntimeReport, string){
		"short challenge": func(r *RuntimeReport, _ string) { r.Challenge = ptr("short") },
		"empty challenge": func(r *RuntimeReport, _ string) { r.Challenge = ptr("") },
		"payload only":    func(r *RuntimeReport, _ string) { r.PayloadSHA256 = nil },
		"hash only":       func(r *RuntimeReport, _ string) { r.Payload = nil },
		"wrong hash":      func(r *RuntimeReport, _ string) { r.PayloadSHA256 = ptr(payloadHash("other")) },
		"empty payload":   func(r *RuntimeReport, _ string) { bind(&r.RuntimeBinding, "") },
		"oversized payload": func(r *RuntimeReport, raw string) {
			bind(&r.RuntimeBinding, raw+strings.Repeat(" ", maxRuntimePayloadBytes))
		},
		"trailing data":       func(r *RuntimeReport, raw string) { bind(&r.RuntimeBinding, raw+"{}") },
		"other challenge":     func(r *RuntimeReport, _ string) { r.Challenge = ptr("another-challenge-value") },
		"challenge missing":   func(r *RuntimeReport, _ string) { r.Challenge = nil },
		"changed outcome":     func(r *RuntimeReport, _ string) { r.Checks[0].Outcome = Observed },
		"changed reason":      func(r *RuntimeReport, _ string) { r.Checks[0].Reason = "other" },
		"changed evidence":    func(r *RuntimeReport, _ string) { r.Checks[0].Evidence = map[string]any{"checkedCount": 3} },
		"dropped signal":      func(r *RuntimeReport, _ string) { r.Signals = nil },
		"changed metadata":    func(r *RuntimeReport, _ string) { r.Signals[0].Metadata = nil },
		"changed time":        func(r *RuntimeReport, _ string) { r.ObservedAt = r.ObservedAt.Add(time.Millisecond) },
		"other schema":        replace(`"mhk/integrity-report@1"`, `"mhk/integrity-report@2"`),
		"unknown key":         replace(`"schema"`, `"payload":"x","schema"`),
		"duplicate key":       replace(`"schema"`, `"schema":"x","schema"`),
		"duplicate by case":   replace(`"schema"`, `"Schema":"x","schema"`),
		"folded duplicate":    replace(`"signals":`, `"\u017fignals":[],"signals":`),
		"folded signal key":   replace(`"type":"root"`, `"type":"root","\u212a":1`),
		"folded check key":    replace(`"reason":"none_found"`, `"reason":"other","rea\u017fon":"none_found"`),
		"other case only":     replace(`"signals"`, `"Signals"`),
		"inexact integer":     replace(`"checkedCount":2`, `"checkedCount":9007199254740993`),
		"nested duplicate":    replace(`"checkedCount":2`, `"checkedCount":1,"checkedCount":2`),
		"unknown check":       replace(`"android.debuggable"`, `"android.unknown"`),
		"wrong check order":   replace(`"android.signer.matches_expected"`, `"android.signer.apk_consistent"`),
		"non-object payload":  func(r *RuntimeReport, _ string) { bind(&r.RuntimeBinding, "[]") },
		"payload with offset": replace(`.123Z"`, `.123+00:00"`),
	} {
		t.Run(name, func(t *testing.T) {
			r, raw := boundReport(t)
			change(&r, raw)
			if r.Validate() == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestLabEvidenceValidatesBinding(t *testing.T) {
	r, _ := boundReport(t)
	e := LabEvidence{Schema: LabEvidenceSchema, SessionID: "0123456789abcdef0123456789abcdef", Sequence: 1, ArtifactSHA256: strings.Repeat("a", 64), Action: "report", Source: "actual_kit_report", Signals: r.Signals, Checks: r.Checks, ObservedAt: r.ObservedAt.Add(time.Second), Restoration: "not_required", RuntimeBinding: r.RuntimeBinding}
	if err := e.Validate(); err != nil {
		t.Fatalf("a row collected after the report was rejected: %v", err)
	}
	bad := e
	bad.PayloadSHA256 = ptr(payloadHash("other"))
	if bad.Validate() == nil {
		t.Fatal("evidence with a wrong payload hash accepted")
	}
	bad = e
	bad.Signals = nil
	if bad.Validate() == nil {
		t.Fatal("evidence that differs from its payload accepted")
	}
	bad = e
	bad.Action, bad.Source, bad.Checks = "snapshot", "actual_kit_snapshot", nil
	if bad.Validate() == nil {
		t.Fatal("binding accepted on snapshot evidence")
	}
}
