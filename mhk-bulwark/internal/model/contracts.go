package model

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"
)

const (
	ArtifactSchema      = "bulwark/artifact@1"
	JobSchema           = "bulwark/job@1"
	ReportSchema        = "bulwark/report@1"
	LabEvidenceSchema   = "bulwark/lab-evidence@1"
	RuntimeReportSchema = "mhk/integrity-report@1"
)

type Platform string

const (
	Android Platform = "android"
	IOS     Platform = "ios"
)

type Operation string

const (
	Detect    Operation = "detect"
	Decompile Operation = "decompile"
	Simulate  Operation = "simulate"
	Diff      Operation = "diff"
)

type JobState string

const (
	Queued            JobState = "queued"
	WaitingForConsent JobState = "waiting_for_consent"
	Running           JobState = "running"
	Succeeded         JobState = "succeeded"
	Failed            JobState = "failed"
	Cancelling        JobState = "cancelling"
	Restoring         JobState = "restoring"
	Cancelled         JobState = "cancelled"
	Interrupted       JobState = "interrupted"
)

type Outcome string

const (
	Observed      Outcome = "observed"
	NotDetected   Outcome = "not_detected"
	Unsupported   Outcome = "unsupported"
	NotConfigured Outcome = "not_configured"
	Unavailable   Outcome = "unavailable"
	Error         Outcome = "error"
)

type Severity string

const (
	Info     Severity = "info"
	Low      Severity = "low"
	Medium   Severity = "medium"
	High     Severity = "high"
	Critical Severity = "critical"
)

type Confidence string

const (
	LowConfidence    Confidence = "low"
	MediumConfidence Confidence = "medium"
	HighConfidence   Confidence = "high"
)

var (
	artifactIDPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	sessionNoncePattern  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	appIDPattern         = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)
	referencePattern     = regexp.MustCompile(`^MAS[A-Z]{1,5}-[A-Z0-9-]{1,40}$`)
	operatorLabelPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`)
	signalNames          = map[string]bool{"root": true, "jailbreak": true, "instrumentation": true, "debuggerAttach": true, "signatureMismatch": true, "emulator": true, "accessibilityUnrecognized": true, "devModeEnabled": true, "screenCaptureActive": true, "screenshotTaken": true, "externalDisplay": true}
)

// runtimeCheckOrder is the exact wire order of a kit report's checks.
var runtimeCheckOrder = []string{
	"android.signer.matches_expected",
	"android.install_source.matches_expected",
	"android.native_libraries.match_expected",
	"ios.bundled_images.match_expected",
	"android.debuggable",
	"android.app.virtual_host",
	"android.app.secondary_profile",
	"ios.signing_identity.matches_expected",
	"android.accessibility.control_risk",
	"android.signer.apk_consistent",
}

var checkIDs = func() map[string]bool {
	ids := make(map[string]bool, len(runtimeCheckOrder))
	for _, id := range runtimeCheckOrder {
		ids[id] = true
	}
	return ids
}()

func validOutcome(o Outcome) bool {
	switch o {
	case Observed, NotDetected, Unsupported, NotConfigured, Unavailable, Error:
		return true
	}
	return false
}
func validID(s string) bool    { return artifactIDPattern.MatchString(s) }
func validAppID(s string) bool { return len(s) <= 255 && appIDPattern.MatchString(s) }
func validHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
func validUTC(t time.Time) bool      { return !t.IsZero() && t.Location() == time.UTC }
func validVariantHash(s string) bool { return s == "" || validHash(s) }
func validJSON(v any, depth int) bool {
	if depth > 8 {
		return false
	}
	switch x := v.(type) {
	case nil, bool:
		return true
	case string:
		return len(x) <= 4096
	case json.Number:
		if _, err := x.Float64(); err != nil {
			return false
		}
		f, err := x.Float64()
		return err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	case float32:
		return !math.IsNaN(float64(x)) && !math.IsInf(float64(x), 0)
	case float64:
		return !math.IsNaN(x) && !math.IsInf(x, 0)
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return true
	case []any:
		if len(x) > 256 {
			return false
		}
		for _, v := range x {
			if !validJSON(v, depth+1) {
				return false
			}
		}
		return true
	case map[string]any:
		if len(x) > 64 {
			return false
		}
		for k, v := range x {
			if len(k) > 128 || !validJSON(v, depth+1) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

type ArtifactIdentity struct {
	ID            string           `json:"artifact_id"`
	SHA256        string           `json:"sha256"`
	VariantSHA256 string           `json:"variant_sha256,omitempty"`
	AppID         string           `json:"app_id,omitempty"`
	Platform      Platform         `json:"platform"`
	Architecture  []string         `json:"architectures,omitempty"`
	Version       string           `json:"version,omitempty"`
	Build         string           `json:"build,omitempty"`
	Signing       *SigningEvidence `json:"signing,omitempty"`
}
type SigningEvidence struct {
	Identity string `json:"identity,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
	Status   string `json:"status"`
}
type Artifact struct {
	Schema       string           `json:"schema"`
	Identity     ArtifactIdentity `json:"identity"`
	Kind         string           `json:"kind"`
	Size         int64            `json:"size"`
	ImportedAt   time.Time        `json:"imported_at"`
	SelectedAPKs []string         `json:"selected_apks,omitempty"`
}
type AnalysisOptions struct {
	ABI                string `json:"abi,omitempty"`
	Backend            string `json:"backend,omitempty"`
	BaselineArtifactID string `json:"baseline_artifact_id,omitempty"`
	Profile            string `json:"profile,omitempty"`
}
type JobRequest struct {
	Operation         Operation       `json:"operation"`
	ArtifactID        string          `json:"artifact_id,omitempty"`
	CompareArtifactID string          `json:"compare_artifact_id,omitempty"`
	CompareConsentID  string          `json:"compare_consent_id,omitempty"`
	DeviceID          string          `json:"device_id,omitempty"`
	ScenarioID        string          `json:"scenario_id,omitempty"`
	ConsentID         string          `json:"consent_id,omitempty"`
	Options           AnalysisOptions `json:"options,omitempty"`
}

func (r JobRequest) Validate() error {
	switch r.Operation {
	case Detect, Decompile, Simulate, Diff:
	default:
		return fmt.Errorf("unknown operation %q", r.Operation)
	}
	for _, id := range []string{r.ArtifactID, r.CompareArtifactID, r.CompareConsentID, r.DeviceID, r.ScenarioID, r.ConsentID, r.Options.BaselineArtifactID} {
		if id != "" && !validID(id) {
			return fmt.Errorf("invalid identifier %q", id)
		}
	}
	if r.Operation != Simulate && r.ArtifactID == "" {
		return errors.New("operation requires artifact ID")
	}
	if r.Operation == Diff && r.CompareArtifactID == "" {
		return errors.New("diff requires comparison artifact ID")
	}
	if r.Operation == Simulate && (r.ArtifactID == "" || r.DeviceID == "" || r.ScenarioID == "") {
		return errors.New("simulation requires artifact, device, and scenario IDs")
	}
	if r.Options.ABI != "" && !oneOf(r.Options.ABI, "arm64", "arm64-v8a", "armeabi-v7a", "x86", "x86_64") {
		return errors.New("invalid ABI")
	}
	if r.Options.Backend != "" && !oneOf(r.Options.Backend, "jadx", "apktool", "r2flutter", "aotopsy", "native") {
		return errors.New("invalid backend")
	}
	if r.Options.Profile != "" && !oneOf(r.Options.Profile, "default", "strict") {
		return errors.New("invalid profile")
	}
	return nil
}
func oneOf(s string, values ...string) bool {
	for _, v := range values {
		if s == v {
			return true
		}
	}
	return false
}

type Job struct {
	Schema    string     `json:"schema"`
	ID        string     `json:"job_id"`
	Request   JobRequest `json:"request"`
	State     JobState   `json:"state"`
	Progress  *Progress  `json:"progress,omitempty"`
	Result    *JobResult `json:"result,omitempty"`
	Error     *JobError  `json:"error,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
}
type Progress struct {
	Phase     string `json:"phase"`
	Completed int64  `json:"completed,omitempty"`
	Total     int64  `json:"total,omitempty"`
	Message   string `json:"message,omitempty"`
}
type JobEvent struct {
	Sequence uint64    `json:"sequence"`
	JobID    string    `json:"job_id"`
	Type     string    `json:"type"`
	At       time.Time `json:"at"`
	Progress *Progress `json:"progress,omitempty"`
	State    JobState  `json:"state,omitempty"`
}

// OutputCleanupError marks a failed cleanup of generated output after cancellation.
// Its public message is deliberately fixed and does not expose filesystem details.
type OutputCleanupError struct {
	Err error
}

func (e *OutputCleanupError) Error() string {
	return "generated output cleanup failed; generated output may remain and workspace cleanup is required"
}

func (e *OutputCleanupError) Unwrap() error { return e.Err }

// UnsupportedInputError marks a known capability refusal, not an execution failure.
type UnsupportedInputError struct {
	Capability string
	Reason     string
}

func (e *UnsupportedInputError) Error() string { return e.Reason }

type JobError struct {
	Code      string            `json:"code"`
	Message   string            `json:"message"`
	Retryable bool              `json:"retryable"`
	Details   map[string]string `json:"details,omitempty"`
}
type JobResult struct {
	Outcome        Outcome  `json:"outcome"`
	ReportID       string   `json:"report_id,omitempty"`
	Summary        string   `json:"summary"`
	Coverage       []string `json:"coverage,omitempty"`
	PolicyPassed   *bool    `json:"policy_passed,omitempty"`
	ExitCode       *int     `json:"exit_code,omitempty"`
	CoverageStatus string   `json:"coverage_status,omitempty"`
}
type Check struct {
	ID       string     `json:"id"`
	Outcome  Outcome    `json:"outcome"`
	Reason   string     `json:"reason"`
	Evidence []Evidence `json:"evidence"`
}
type Evidence struct {
	Kind     string `json:"kind"`
	Source   string `json:"source,omitempty"`
	Detail   string `json:"detail"`
	Location string `json:"location,omitempty"`
}
type Finding struct {
	ID          string     `json:"id"`
	CheckID     string     `json:"check_id"`
	Severity    Severity   `json:"severity"`
	Confidence  Confidence `json:"confidence"`
	Title       string     `json:"title"`
	Description string     `json:"description"`
	Fingerprint string     `json:"fingerprint"`
	Evidence    []Evidence `json:"evidence"`
}
type Report struct {
	Schema      string           `json:"schema"`
	ID          string           `json:"report_id"`
	Artifact    ArtifactIdentity `json:"artifact"`
	Operation   Operation        `json:"operation"`
	Outcome     Outcome          `json:"outcome"`
	Checks      []Check          `json:"checks"`
	Findings    []Finding        `json:"findings"`
	Protections []Protection     `json:"protections,omitempty"`
	Limitations []string         `json:"limitations"`
	GeneratedAt time.Time        `json:"generated_at"`
}

// ProtectionState describes static evidence only. There is deliberately no
// "missing" or "verified" state: static analysis cannot establish either.
type ProtectionState string

const (
	ProtectionPresent    ProtectionState = "present"
	ProtectionConfigured ProtectionState = "configured"
	ProtectionUnknown    ProtectionState = "unknown"
)

// Protection is one entry of the inventory of protections an artifact ships.
// It is not a finding and never affects the report outcome or policy.
type Protection struct {
	ID         string          `json:"id"`
	Name       string          `json:"name"`
	State      ProtectionState `json:"state"`
	Reason     string          `json:"reason"`
	Layer      string          `json:"layer"`
	Owner      string          `json:"owner,omitempty"`
	Evidence   []Evidence      `json:"evidence"`
	Limitation string          `json:"limitation"`
	References []string        `json:"references,omitempty"`
}

func (p Protection) validate() error {
	if !validID(p.ID) || p.Name == "" || len(p.Name) > 256 || p.Reason == "" || len(p.Reason) > 2048 || p.Limitation == "" || len(p.Limitation) > 2048 || len(p.Evidence) > 32 || len(p.References) > 8 {
		return fmt.Errorf("invalid protection %q", p.ID)
	}
	if !oneOf(string(p.State), string(ProtectionPresent), string(ProtectionConfigured), string(ProtectionUnknown)) || !oneOf(p.Layer, "dex", "native", "dart", "manifest", "resource") || !oneOf(p.Owner, "", "app", "third_party", "unknown") {
		return fmt.Errorf("invalid protection classification %q", p.ID)
	}
	if p.State != ProtectionUnknown && len(p.Evidence) == 0 {
		return fmt.Errorf("protection %q lacks evidence", p.ID)
	}
	for _, e := range p.Evidence {
		if !validEvidence(e) {
			return errors.New("invalid evidence bounds")
		}
	}
	for _, r := range p.References {
		if !referencePattern.MatchString(r) {
			return fmt.Errorf("invalid protection reference %q", p.ID)
		}
	}
	return nil
}

func validEvidence(e Evidence) bool {
	return len(e.Kind) <= 128 && len(e.Source) <= 256 && len(e.Detail) <= 4096 && len(e.Location) <= 1024
}

func (r Report) Validate() error {
	if r.Schema != ReportSchema || !validID(r.ID) || !validOutcome(r.Outcome) || !validUTC(r.GeneratedAt) || len(r.Checks) > 256 || len(r.Findings) > 256 || len(r.Protections) > 64 || len(r.Limitations) > 128 {
		return errors.New("invalid report header or bounds")
	}
	if r.Operation != Detect && r.Operation != Decompile && r.Operation != Simulate && r.Operation != Diff {
		return errors.New("invalid report operation")
	}
	if (r.Artifact.ID != "" && !validID(r.Artifact.ID)) || (r.Artifact.SHA256 != "" && !validHash(r.Artifact.SHA256)) || (r.Artifact.Platform != "" && r.Artifact.Platform != Android && r.Artifact.Platform != IOS) || len(r.Artifact.Version) > 256 || len(r.Artifact.Build) > 256 {
		return errors.New("invalid report artifact identity")
	}
	seen := map[string]bool{}
	for _, c := range r.Checks {
		if !validID(c.ID) || seen[c.ID] || !validOutcome(c.Outcome) || len(c.Reason) > 4096 || len(c.Evidence) > 64 {
			return fmt.Errorf("invalid or duplicate check %q", c.ID)
		}
		seen[c.ID] = true
		for _, e := range c.Evidence {
			if !validEvidence(e) {
				return errors.New("invalid evidence bounds")
			}
		}
	}
	for _, f := range r.Findings {
		if !validID(f.ID) || !validID(f.CheckID) || !seen[f.CheckID] || !oneOf(string(f.Severity), "info", "low", "medium", "high", "critical") || !oneOf(string(f.Confidence), "low", "medium", "high") || len(f.Title) == 0 || len(f.Title) > 512 || len(f.Description) > 4096 || len(f.Fingerprint) == 0 || len(f.Fingerprint) > 256 || len(f.Evidence) > 64 {
			return fmt.Errorf("invalid finding %q", f.ID)
		}
	}
	protections := map[string]bool{}
	for _, p := range r.Protections {
		if protections[p.ID] {
			return fmt.Errorf("duplicate protection %q", p.ID)
		}
		protections[p.ID] = true
		if err := p.validate(); err != nil {
			return err
		}
	}
	for _, limitation := range r.Limitations {
		if len(limitation) > 2048 {
			return errors.New("invalid report limitation bounds")
		}
	}
	return nil
}

type RuntimeSignal struct {
	Type       string         `json:"type"`
	ObservedAt time.Time      `json:"observedAt"`
	Metadata   map[string]any `json:"metadata,omitempty"`
}
type RuntimeCheck struct {
	ID       string         `json:"id"`
	Outcome  Outcome        `json:"outcome"`
	Reason   string         `json:"reason"`
	Evidence map[string]any `json:"evidence"`
}
type RuntimeReport struct {
	Schema     string          `json:"schema"`
	ObservedAt time.Time       `json:"observedAt"`
	Signals    []RuntimeSignal `json:"signals"`
	Checks     []RuntimeCheck  `json:"checks"`
	RuntimeBinding
}

func (r RuntimeReport) Validate() error {
	if r.Schema != RuntimeReportSchema || !validUTC(r.ObservedAt) || len(r.Signals) > 256 || len(r.Checks) > len(checkIDs) {
		return errors.New("invalid runtime report header or bounds")
	}
	for _, s := range r.Signals {
		if !signalNames[s.Type] || !validUTC(s.ObservedAt) || !validJSON(s.Metadata, 0) {
			return fmt.Errorf("invalid runtime signal %q", s.Type)
		}
	}
	seen := map[string]bool{}
	for _, c := range r.Checks {
		if !checkIDs[c.ID] || seen[c.ID] || !validOutcome(c.Outcome) || strings.TrimSpace(c.Reason) == "" || !validJSON(c.Evidence, 0) {
			return fmt.Errorf("invalid runtime check %q", c.ID)
		}
		seen[c.ID] = true
	}
	if len(seen) != len(checkIDs) {
		return errors.New("runtime report must include all canonical checks")
	}
	return r.RuntimeBinding.validate(r)
}

type FileMetadata struct {
	ID             string `json:"file_id"`
	Path           string `json:"path"`
	Size           int64  `json:"size"`
	SHA256         string `json:"sha256"`
	Classification string `json:"classification"`
	LineCount      int    `json:"line_count,omitempty"`
}
type Consent struct {
	ID                            string    `json:"consent_id"`
	AppID                         string    `json:"app_id"`
	OperatorLabel                 string    `json:"operator_label,omitempty"`
	ArtifactSHA256                string    `json:"artifact_sha256"`
	VariantSHA256                 string    `json:"variant_sha256,omitempty"`
	SigningIdentity               string    `json:"signing_identity,omitempty"`
	SignerUnavailableAcknowledged bool      `json:"signer_unavailable_acknowledged,omitempty"`
	DeviceID                      string    `json:"device_id,omitempty"`
	Actions                       []string  `json:"actions"`
	ExpiresAt                     time.Time `json:"expires_at"`
	UsesRemaining                 uint32    `json:"uses_remaining"`
}

func (c Consent) Validate(now time.Time, action string) error {
	if !validVariantHash(c.VariantSHA256) || !validID(c.ID) || !validAppID(c.AppID) || !validHash(c.ArtifactSHA256) || !validUTC(c.ExpiresAt) || !now.Before(c.ExpiresAt) || c.UsesRemaining == 0 || (c.OperatorLabel != "" && !operatorLabelPattern.MatchString(c.OperatorLabel)) {
		return errors.New("invalid or expired consent")
	}
	if c.SigningIdentity == "" && !c.SignerUnavailableAcknowledged {
		return errors.New("signer identity unavailable without acknowledgment")
	}
	if action == "" || len(c.Actions) == 0 || len(c.Actions) > 32 {
		return errors.New("invalid consent actions")
	}
	for _, a := range c.Actions {
		if !validConsentAction(a) {
			return errors.New("invalid consent action")
		}
	}
	for _, a := range c.Actions {
		if a == action {
			return nil
		}
	}
	return errors.New("action is outside consent scope")
}

func validConsentAction(s string) bool {
	if validID(s) {
		return true
	}
	const prefix = "simulate:"
	return strings.HasPrefix(s, prefix) && validID(strings.TrimPrefix(s, prefix))
}

type Capability struct {
	ID                    string     `json:"id"`
	Status                string     `json:"status"`
	Version               string     `json:"version,omitempty"`
	ExpectedVersion       string     `json:"expected_version,omitempty"`
	Reason                string     `json:"reason,omitempty"`
	Platforms             []Platform `json:"platforms,omitempty"`
	RequiredHostPlatforms []string   `json:"required_host_platforms,omitempty"`
}
type DeviceHandle struct {
	ID        string   `json:"device_id"`
	Platform  Platform `json:"platform"`
	Label     string   `json:"label"`
	Connected bool     `json:"connected"`
}
type LabEvidence struct {
	Schema         string             `json:"schema"`
	SessionID      string             `json:"session_id"`
	Sequence       uint64             `json:"sequence"`
	ArtifactSHA256 string             `json:"artifact_sha256"`
	Action         string             `json:"action"`
	Source         string             `json:"source"`
	Signals        []RuntimeSignal    `json:"signals"`
	Checks         []RuntimeCheck     `json:"checks"`
	ObservedAt     time.Time          `json:"observed_at"`
	Restoration    string             `json:"restoration"`
	HostBinding    *LabHostBinding    `json:"host_binding,omitempty"`
	Performance    *ReportPerformance `json:"performance,omitempty"`
	RuntimeBinding
}
type ReportPerformance struct {
	ConsumerElapsedUS   int64  `json:"consumer_elapsed_us"`
	UIHeartbeatCount    uint64 `json:"ui_heartbeat_count"`
	MaxUIHeartbeatGapUS int64  `json:"max_ui_heartbeat_gap_us"`
	HeartbeatIntervalUS int64  `json:"heartbeat_interval_us"`
}
type LabHostBinding struct {
	DeviceID        string    `json:"device_id,omitempty"`
	ArtifactSHA256  string    `json:"artifact_sha256"`
	SigningIdentity string    `json:"signing_identity,omitempty"`
	VerifiedAt      time.Time `json:"verified_at"`
}

func (e LabEvidence) Validate() error {
	if e.Schema != LabEvidenceSchema || !sessionNoncePattern.MatchString(e.SessionID) || e.Sequence == 0 || !validHash(e.ArtifactSHA256) || !validUTC(e.ObservedAt) {
		return errors.New("invalid lab evidence header")
	}
	if e.Restoration != "not_required" && e.Restoration != "restored" && e.Restoration != "pending" && e.Restoration != "failed" {
		return errors.New("invalid restoration status")
	}
	if e.HostBinding != nil && (!validHash(e.HostBinding.ArtifactSHA256) || e.HostBinding.ArtifactSHA256 != e.ArtifactSHA256 || !validUTC(e.HostBinding.VerifiedAt) || (e.HostBinding.DeviceID != "" && !validID(e.HostBinding.DeviceID)) || len(e.HostBinding.SigningIdentity) > 256) {
		return errors.New("invalid host binding")
	}
	for _, s := range e.Signals {
		if !signalNames[s.Type] || !validUTC(s.ObservedAt) || !validJSON(s.Metadata, 0) {
			return errors.New("invalid evidence signal")
		}
	}
	if e.Performance != nil && (e.Performance.ConsumerElapsedUS < 0 || e.Performance.ConsumerElapsedUS > 900000000 || e.Performance.HeartbeatIntervalUS < 1000 || e.Performance.HeartbeatIntervalUS > 1000000 || e.Performance.UIHeartbeatCount > 1000000 || e.Performance.MaxUIHeartbeatGapUS < 0 || e.Performance.MaxUIHeartbeatGapUS > e.Performance.ConsumerElapsedUS) {
		return errors.New("invalid report performance")
	}
	if e.RuntimeBinding != (RuntimeBinding{}) && e.Action != "report" {
		return errors.New("report binding is only valid for report evidence")
	}
	switch {
	case e.Source == "actual_kit_snapshot" && e.Action == "snapshot":
		if e.Performance != nil {
			return errors.New("report performance is only valid for report evidence")
		}
		if len(e.Signals) > 256 || len(e.Checks) != 0 {
			return errors.New("invalid snapshot evidence")
		}
		return nil
	case e.Source == "actual_kit_event" && oneOf(e.Action, "integrityEvents", "screenEvents"):
		if e.Performance != nil {
			return errors.New("report performance is only valid for report evidence")
		}
		if len(e.Signals) == 0 || len(e.Signals) > 256 || len(e.Checks) != 0 {
			return errors.New("invalid event evidence")
		}
		return nil
	case e.Source == "actual_kit_report" && e.Action == "report":
		r := RuntimeReport{Schema: RuntimeReportSchema, ObservedAt: e.ObservedAt, Signals: e.Signals, Checks: e.Checks}
		if err := r.Validate(); err != nil {
			return err
		}
		r.ObservedAt = time.Time{} // the row carries its collection time, not the report time
		return e.RuntimeBinding.validate(r)
	default:
		return errors.New("lab evidence source does not match action")
	}
}

type PageRequest struct {
	Cursor string `json:"cursor,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

func (p PageRequest) Validate() error {
	if p.Limit < 0 || p.Limit > 200 || len(p.Cursor) > 1024 {
		return errors.New("invalid page request")
	}
	return nil
}

type Page[T any] struct {
	Items      []T    `json:"items"`
	NextCursor string `json:"next_cursor,omitempty"`
}
type SourceReadRequest struct {
	FileID    string `json:"file_id"`
	StartLine int    `json:"start_line,omitempty"`
	MaxLines  int    `json:"max_lines,omitempty"`
	MaxBytes  int    `json:"max_bytes,omitempty"`
}

func (r SourceReadRequest) Validate() error {
	if !validID(r.FileID) || r.StartLine < 0 || r.MaxLines < 0 || r.MaxLines > 200 || r.MaxBytes < 0 || r.MaxBytes > 256*1024 {
		return errors.New("invalid source read limits")
	}
	return nil
}
