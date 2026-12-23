package model

import (
	"math"
	"strings"
	"testing"
	"time"
)

func TestOutcomeTaxonomyIsClosed(t *testing.T) {
	for _, outcome := range []Outcome{Observed, NotDetected, Unsupported, NotConfigured, Unavailable, Error} {
		if !validOutcome(outcome) {
			t.Fatalf("accepted outcome rejected: %q", outcome)
		}
	}
	for _, outcome := range []Outcome{"pass", "fail", "not_exercised", "clean"} {
		if validOutcome(outcome) {
			t.Fatalf("non-runtime outcome accepted: %q", outcome)
		}
	}
}

func TestRuntimeReportRequiresCanonicalChecksAndKnownSignals(t *testing.T) {
	now := time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC)
	ids := []string{"android.signer.matches_expected", "android.install_source.matches_expected", "android.native_libraries.match_expected", "ios.bundled_images.match_expected", "android.debuggable", "android.app.virtual_host", "android.app.secondary_profile", "ios.signing_identity.matches_expected", "android.accessibility.control_risk", "android.signer.apk_consistent"}
	r := RuntimeReport{Schema: RuntimeReportSchema, ObservedAt: now}
	for _, id := range ids {
		r.Checks = append(r.Checks, RuntimeCheck{ID: id, Outcome: NotConfigured, Reason: "baseline_absent", Evidence: map[string]any{}})
	}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	r.Checks[0].Outcome = "pass"
	if r.Validate() == nil {
		t.Fatal("pass accepted as a check outcome")
	}
	r.Checks[0].Outcome = Observed
	r.Checks[0].ID = "unknown.check"
	if r.Validate() == nil {
		t.Fatal("unknown check accepted")
	}
	r.Checks[0].ID = ids[0]
	r.Signals = []RuntimeSignal{{Type: "unknown", ObservedAt: now}}
	if r.Validate() == nil {
		t.Fatal("unknown signal accepted")
	}
}

func TestValidationBoundsAndConsentScope(t *testing.T) {
	if (PageRequest{Limit: 201}).Validate() == nil {
		t.Fatal("oversized page accepted")
	}
	if (SourceReadRequest{FileID: "file-1", MaxLines: 201}).Validate() == nil {
		t.Fatal("oversized source read accepted")
	}
	now := time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC)
	c := Consent{ID: "consent-1", AppID: "app.example", ArtifactSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SigningIdentity: "signer", Actions: []string{"report"}, ExpiresAt: now.Add(time.Hour), UsesRemaining: 1}
	if err := c.Validate(now, "report"); err != nil {
		t.Fatal(err)
	}
	if c.Validate(now, "install") == nil {
		t.Fatal("out-of-scope action accepted")
	}
	if c.Validate(c.ExpiresAt, "report") == nil {
		t.Fatal("expired consent accepted")
	}
}

func TestConsentAcceptsUnderscoredAndroidPackageID(t *testing.T) {
	now := time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC)
	c := Consent{ID: "consent-1", AppID: "com.example.my_app", ArtifactSHA256: strings.Repeat("a", 64), SigningIdentity: "signer", Actions: []string{"report"}, ExpiresAt: now.Add(time.Hour), UsesRemaining: 1}
	if err := c.Validate(now, "report"); err != nil {
		t.Fatalf("valid Android package ID rejected: %v", err)
	}
	c.AppID = "not a package"
	if err := c.Validate(now, "report"); err == nil {
		t.Fatal("invalid package ID accepted")
	}
}

func TestLabEvidenceSourceActionPairs(t *testing.T) {
	now := time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC)
	base := LabEvidence{Schema: LabEvidenceSchema, SessionID: "0123456789abcdef0123456789abcdef", Sequence: 1, ArtifactSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ObservedAt: now, Restoration: "not_required"}
	snapshot := base
	snapshot.Source = "actual_kit_snapshot"
	snapshot.Action = "snapshot"
	if err := snapshot.Validate(); err != nil {
		t.Fatalf("empty snapshot rejected: %v", err)
	}
	bad := snapshot
	bad.Action = "report"
	if bad.Validate() == nil {
		t.Fatal("snapshot/report pair accepted")
	}
	event := base
	event.Source = "actual_kit_event"
	event.Action = "integrityEvents"
	event.Signals = []RuntimeSignal{{Type: "root", ObservedAt: now}}
	for _, action := range []string{"integrityEvents", "screenEvents"} {
		event.Action = action
		if err := event.Validate(); err != nil {
			t.Fatalf("%s event rejected: %v", action, err)
		}
	}
	event.Action = "screenEvents"
	bad = event
	bad.Source = "actual_kit_snapshot"
	if bad.Validate() == nil {
		t.Fatal("screen event with non-event source accepted")
	}
	bad = event
	bad.Signals = nil
	if bad.Validate() == nil {
		t.Fatal("screen event without signals accepted")
	}
	bad = event
	bad.Action = "snapshot"
	if bad.Validate() == nil {
		t.Fatal("event/snapshot pair accepted")
	}
	bad = event
	bad.SessionID = "bad"
	if bad.Validate() == nil {
		t.Fatal("invalid session header accepted")
	}
	bad = event
	bad.Signals[0].Metadata = map[string]any{"x": math.Inf(1)}
	if bad.Validate() == nil {
		t.Fatal("nonfinite metadata accepted")
	}
}

func TestWorkspaceStaticIDsDoNotWeakenRuntimeChecks(t *testing.T) {
	now := time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC)
	r := Report{Schema: ReportSchema, ID: "report-1", Operation: Detect, Outcome: Observed, GeneratedAt: now, Checks: []Check{{ID: "android.manifest.cleartext", Outcome: Observed}}}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	rr := RuntimeReport{Schema: RuntimeReportSchema, ObservedAt: now, Checks: []RuntimeCheck{{ID: "android.manifest.cleartext", Outcome: Observed, Reason: "present", Evidence: map[string]any{}}}}
	if rr.Validate() == nil {
		t.Fatal("static ID accepted in runtime report")
	}
}

func TestValidJSONAcceptsTypedNumbersAndRejectsHostileValues(t *testing.T) {
	for _, v := range []any{int(1), uint64(2), float32(1.5), float64(2.5), map[string]any{"count": uint(3)}} {
		if !validJSON(v, 0) {
			t.Fatalf("valid JSON value rejected: %#v", v)
		}
	}
	for _, v := range []any{math.NaN(), math.Inf(1), strings.Repeat("x", 4097), map[string]any{"x": make([]any, 257)}} {
		if validJSON(v, 0) {
			t.Fatalf("hostile JSON value accepted: %#v", v)
		}
	}
}

func TestJobRequestRequiresTypedInputsAndOptions(t *testing.T) {
	for _, r := range []JobRequest{{Operation: Detect}, {Operation: Diff, ArtifactID: "a"}, {Operation: Simulate, ArtifactID: "a", DeviceID: "d", ScenarioID: "s", ConsentID: "c", Options: AnalysisOptions{Backend: "/bin/sh"}}, {Operation: Decompile, ArtifactID: "a", Options: AnalysisOptions{ABI: "../../tmp"}}} {
		if r.Validate() == nil {
			t.Fatalf("invalid request accepted: %#v", r)
		}
	}
}

func TestPendingSimulationMayOmitConsent(t *testing.T) {
	r := JobRequest{Operation: Simulate, ArtifactID: "artifact-1", DeviceID: "device-1", ScenarioID: "scenario-1"}
	if err := r.Validate(); err != nil {
		t.Fatalf("pending simulation request rejected: %v", err)
	}
}

func TestJobRequestAcceptsClosedSupportedOptions(t *testing.T) {
	for _, r := range []JobRequest{
		{Operation: Decompile, ArtifactID: "artifact-1", Options: AnalysisOptions{Backend: "r2flutter", ABI: "arm64"}},
		{Operation: Decompile, ArtifactID: "artifact-1", Options: AnalysisOptions{Backend: "aotopsy", ABI: "arm64-v8a"}},
		{Operation: Decompile, ArtifactID: "artifact-1", Options: AnalysisOptions{Backend: "native", ABI: "x86_64"}},
	} {
		if err := r.Validate(); err != nil {
			t.Fatalf("supported options rejected: %v", err)
		}
	}
}

func TestLabEvidenceRequiresActualSourceAndBoundHostArtifact(t *testing.T) {
	now := time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC)
	e := LabEvidence{Schema: LabEvidenceSchema, SessionID: "00000000000000000000000000000001", Sequence: 1, ArtifactSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Action: "report", Source: "actual_kit_report", ObservedAt: now, Restoration: "not_required", HostBinding: &LabHostBinding{ArtifactSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", VerifiedAt: now}}
	for _, id := range []string{"android.signer.matches_expected", "android.install_source.matches_expected", "android.native_libraries.match_expected", "ios.bundled_images.match_expected", "android.debuggable", "android.app.virtual_host", "android.app.secondary_profile", "ios.signing_identity.matches_expected", "android.accessibility.control_risk", "android.signer.apk_consistent"} {
		e.Checks = append(e.Checks, RuntimeCheck{ID: id, Outcome: NotConfigured, Reason: "baseline_absent", Evidence: map[string]any{}})
	}
	if err := e.Validate(); err != nil {
		t.Fatal(err)
	}
	e.Source = "synthetic"
	if e.Validate() == nil {
		t.Fatal("synthetic source accepted")
	}
}
func TestLabEvidenceReportPerformanceBoundsAndActionScope(t *testing.T) {
	now := time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC)
	e := LabEvidence{Schema: LabEvidenceSchema, SessionID: "0123456789abcdef0123456789abcdef", Sequence: 1, ArtifactSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Action: "report", Source: "actual_kit_report", ObservedAt: now, Restoration: "not_required"}
	for _, id := range []string{"android.signer.matches_expected", "android.install_source.matches_expected", "android.native_libraries.match_expected", "ios.bundled_images.match_expected", "android.debuggable", "android.app.virtual_host", "android.app.secondary_profile", "ios.signing_identity.matches_expected", "android.accessibility.control_risk", "android.signer.apk_consistent"} {
		e.Checks = append(e.Checks, RuntimeCheck{ID: id, Outcome: NotConfigured, Reason: "baseline_absent", Evidence: map[string]any{}})
	}
	e.Performance = &ReportPerformance{ConsumerElapsedUS: 0, UIHeartbeatCount: 0, MaxUIHeartbeatGapUS: 0, HeartbeatIntervalUS: 16000}
	if err := e.Validate(); err != nil {
		t.Fatalf("valid zero measurements rejected: %v", err)
	}
	for _, invalid := range []ReportPerformance{
		{ConsumerElapsedUS: -1, HeartbeatIntervalUS: 16000},
		{ConsumerElapsedUS: 900000001, HeartbeatIntervalUS: 16000},
		{ConsumerElapsedUS: 100, HeartbeatIntervalUS: 999},
		{ConsumerElapsedUS: 100, HeartbeatIntervalUS: 1000001},
		{ConsumerElapsedUS: 100, UIHeartbeatCount: 1000001, HeartbeatIntervalUS: 16000},
		{ConsumerElapsedUS: 100, MaxUIHeartbeatGapUS: 101, HeartbeatIntervalUS: 16000},
		{ConsumerElapsedUS: 100, MaxUIHeartbeatGapUS: -1, HeartbeatIntervalUS: 16000},
	} {
		e.Performance = &invalid
		if e.Validate() == nil {
			t.Fatalf("accepted invalid performance: %+v", invalid)
		}
	}
	e.Performance = &ReportPerformance{ConsumerElapsedUS: 100, HeartbeatIntervalUS: 16000}
	e.Action = "snapshot"
	e.Source = "actual_kit_snapshot"
	e.Checks = nil
	if e.Validate() == nil {
		t.Fatal("accepted report performance on snapshot evidence")
	}
}

func TestReportValidatesProtections(t *testing.T) {
	valid := func() Protection {
		return Protection{ID: "android.protection.keystore", Name: "Android Keystore", State: ProtectionPresent, Reason: "referenced", Layer: "dex", Owner: "app", Limitation: "static only", Evidence: []Evidence{{Kind: "dex_string", Detail: "x"}}, References: []string{"MASTG-KNOW-0043"}}
	}
	report := func(p ...Protection) Report {
		return Report{Schema: ReportSchema, ID: "report-1", Operation: Detect, Outcome: Unavailable, Protections: p, GeneratedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	}
	if err := report(valid()).Validate(); err != nil {
		t.Fatal(err)
	}
	if err := report(valid(), valid()).Validate(); err == nil {
		t.Fatal("duplicate protection accepted")
	}
	if err := report(make([]Protection, 65)...).Validate(); err == nil {
		t.Fatal("unbounded protections accepted")
	}
	for name, mutate := range map[string]func(*Protection){
		"claims absence":      func(p *Protection) { p.State = "missing" },
		"claims verification": func(p *Protection) { p.State = "verified" },
		"no reason":           func(p *Protection) { p.State, p.Reason = ProtectionUnknown, "" },
		"no limitation":       func(p *Protection) { p.Limitation = "" },
		"no evidence":         func(p *Protection) { p.Evidence = nil },
		"unknown layer":       func(p *Protection) { p.Layer = "kernel" },
		"unknown owner":       func(p *Protection) { p.Owner = "someone" },
		"bad reference":       func(p *Protection) { p.References = []string{"https://example.com"} },
		"too much evidence":   func(p *Protection) { p.Evidence = make([]Evidence, 33) },
		"long evidence":       func(p *Protection) { p.Evidence[0].Detail = strings.Repeat("x", 4097) },
	} {
		p := valid()
		mutate(&p)
		if err := report(p).Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
