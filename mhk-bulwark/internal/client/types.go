package client

import (
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

// Wire schema identifiers that the client verifies.
const (
	HealthSchema       = "bulwark/health@1"
	CapabilitiesSchema = "bulwark/capabilities@1"
)

// Health is the authenticated runtime identity returned by GET /api/v1/health.
type Health struct {
	Schema      string    `json:"schema"`
	InstanceID  string    `json:"instance_id"`
	WorkspaceID string    `json:"workspace_id"`
	StartedAt   time.Time `json:"started_at"`
	APIVersion  string    `json:"api_version,omitempty"`
}

type Capabilities struct {
	Schema       string               `json:"schema"`
	Capabilities []model.Capability   `json:"capabilities"`
	Devices      []model.DeviceHandle `json:"devices"`
}

// CatalogEntry mirrors catalog.Entry without importing the catalog package.
type CatalogEntry struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Platforms      []string `json:"platforms"`
	Modes          []string `json:"modes"`
	SignalType     string   `json:"signalType,omitempty"`
	Techniques     []string `json:"techniques,omitempty"`
	Implementation string   `json:"implementation"`
	Prerequisites  []string `json:"prerequisites"`
	Limitations    []string `json:"limitations"`
	Verification   string   `json:"verification"`
	References     []string `json:"references,omitempty"`
}

type CatalogList struct {
	Entries []CatalogEntry `json:"entries"`
}

type Scenario struct {
	ID                   string           `json:"scenario_id"`
	Name                 string           `json:"name"`
	Platforms            []model.Platform `json:"platforms"`
	RequiredCapabilities []string         `json:"required_capabilities"`
	Actions              []string         `json:"actions"`
	Description          string           `json:"description"`
	RestorationPlan      string           `json:"restoration_plan"`
}

type ScenarioList struct {
	Items []Scenario `json:"items"`
}

type PreflightRequest struct {
	ArtifactID string `json:"artifact_id"`
	DeviceID   string `json:"device_id"`
	ScenarioID string `json:"scenario_id"`
}

type PreflightCheck struct {
	ID       string `json:"id"`
	Outcome  string `json:"outcome"`
	Reason   string `json:"reason"`
	Evidence any    `json:"evidence,omitempty"`
}

type PreflightTarget struct {
	AppID                         string   `json:"app_id"`
	ArtifactSHA256                string   `json:"artifact_sha256"`
	VariantSHA256                 string   `json:"variant_sha256,omitempty"`
	SelectedAPKs                  []string `json:"selected_apks,omitempty"`
	SigningIdentity               string   `json:"signing_identity,omitempty"`
	SignerUnavailableAcknowledged bool     `json:"signer_unavailable_acknowledged,omitempty"`
}

type Preflight struct {
	Ready           bool             `json:"ready"`
	Checks          []PreflightCheck `json:"checks"`
	Target          PreflightTarget  `json:"target"`
	Actions         []string         `json:"actions"`
	RestorationPlan string           `json:"restoration_plan"`
}

// ToolDependency uses the actual toolchain.SourceDependency JSON keys.
type ToolDependency struct {
	Name        string `json:"name"`
	Revision    string `json:"revision"`
	Source      string `json:"source"`
	SHA256      string `json:"sha256"`
	License     string `json:"license"`
	LicenseFile string `json:"licenseFile,omitempty"`
}

type ToolPlan struct {
	Tool          string           `json:"tool"`
	Version       string           `json:"version"`
	Revision      string           `json:"revision"`
	SourceURL     string           `json:"source_url"`
	SourceSHA256  string           `json:"source_sha256"`
	License       string           `json:"license"`
	Destination   string           `json:"destination"`
	Prerequisites []string         `json:"prerequisites"`
	Installable   bool             `json:"installable"`
	Limitations   []string         `json:"limitations"`
	Dependencies  []ToolDependency `json:"dependencies,omitempty"`
}

type Installation struct {
	ID    string          `json:"installation_id"`
	Tool  string          `json:"tool,omitempty"`
	State string          `json:"state"`
	Error *model.JobError `json:"error,omitempty"`
}

// Installation states; any other value is an invalid response, never "done".
const (
	InstallQueued     = "queued"
	InstallRunning    = "running"
	InstallCancelling = "cancelling"
	InstallCancelled  = "cancelled"
	InstallSucceeded  = "succeeded"
	InstallFailed     = "failed"
	InstallInterrupt  = "interrupted"
)

func (i Installation) Terminal() bool {
	switch i.State {
	case InstallCancelled, InstallSucceeded, InstallFailed, InstallInterrupt:
		return true
	}
	return false
}

func validInstallState(s string) bool {
	switch s {
	case InstallQueued, InstallRunning, InstallCancelling, InstallCancelled, InstallSucceeded, InstallFailed, InstallInterrupt:
		return true
	}
	return false
}

// ConsentRequest is the operator-only scoped consent request. JobID resumes
// the exact waiting job; CompareConsentID carries the second diff grant.
type ConsentRequest struct {
	AppID                         string    `json:"app_id"`
	ArtifactSHA256                string    `json:"artifact_sha256"`
	VariantSHA256                 string    `json:"variant_sha256,omitempty"`
	SigningIdentity               string    `json:"signing_identity,omitempty"`
	SignerUnavailableAcknowledged bool      `json:"signer_unavailable_acknowledged,omitempty"`
	DeviceID                      string    `json:"device_id,omitempty"`
	Actions                       []string  `json:"actions"`
	ExpiresAt                     time.Time `json:"expires_at"`
	UsesRemaining                 uint32    `json:"uses_remaining"`
	JobID                         string    `json:"job_id,omitempty"`
	CompareConsentID              string    `json:"compare_consent_id,omitempty"`
}

type FileSlice struct {
	FileID    string `json:"file_id"`
	Path      string `json:"path"`
	StartLine int    `json:"start_line"`
	Text      string `json:"text"`
	Truncated bool   `json:"truncated"`
}

type SearchRequest struct {
	JobID  string `json:"job_id"`
	Query  string `json:"query"`
	Limit  int    `json:"limit,omitempty"`
	Cursor string `json:"cursor,omitempty"`
}

// SearchMatch is the engines.SearchMatch wire shape {file_id,path,line,text}.
type SearchMatch struct {
	FileID string `json:"file_id"`
	Path   string `json:"path"`
	Line   int    `json:"line"`
	Text   string `json:"text"`
}

// ImportRequest asks the service to import from an operator-approved root.
type ImportRequest struct {
	Path         string   `json:"path"`
	SelectedAPKs []string `json:"selected_apks,omitempty"`
}

type CleanupItem struct {
	Kind     string `json:"kind"`
	ID       string `json:"id"`
	Bytes    int64  `json:"bytes"`
	Eligible bool   `json:"eligible"`
	Reason   string `json:"reason"`
}

type CleanupPreview struct {
	Schema        string        `json:"schema"`
	PlanID        string        `json:"plan_id"`
	Items         []CleanupItem `json:"items"`
	EligibleBytes int64         `json:"eligible_bytes"`
}

type CleanupResult struct {
	Schema         string        `json:"schema"`
	PlanID         string        `json:"plan_id"`
	Removed        []CleanupItem `json:"removed"`
	Skipped        []CleanupItem `json:"skipped"`
	ReclaimedBytes int64         `json:"reclaimed_bytes"`
}
