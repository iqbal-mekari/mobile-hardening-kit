package mcpgateway

import (
	"context"
	"path/filepath"
	"strings"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/client"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

// ---- inputs (schemas are inferred from these types) ----

type emptyInput struct{}

type catalogInput struct {
	ID string `json:"id,omitempty" jsonschema:"optional catalog check ID; omit to list every entry"`
}

type importInput struct {
	Path         string   `json:"path" jsonschema:"absolute path inside an operator-approved import root; anything else is refused"`
	SelectedAPKs []string `json:"selected_apks,omitempty" jsonschema:"exact canonical APK member paths to select"`
}

type pageInput struct {
	Cursor string `json:"cursor,omitempty" jsonschema:"opaque cursor from a previous page"`
	Limit  int    `json:"limit,omitempty" jsonschema:"page size, 1-200"`
}

type requestJobInput struct {
	Operation          string `json:"operation" jsonschema:"one of detect, decompile, simulate, diff"`
	ArtifactID         string `json:"artifact_id" jsonschema:"imported artifact ID"`
	CompareArtifactID  string `json:"compare_artifact_id,omitempty" jsonschema:"second artifact ID (diff only)"`
	DeviceID           string `json:"device_id,omitempty" jsonschema:"opaque device handle (simulate only)"`
	ScenarioID         string `json:"scenario_id,omitempty" jsonschema:"lab scenario ID (simulate only)"`
	ABI                string `json:"abi,omitempty" jsonschema:"optional ABI"`
	Backend            string `json:"backend,omitempty" jsonschema:"optional analysis backend"`
	BaselineArtifactID string `json:"baseline_artifact_id,omitempty" jsonschema:"optional consumer baseline artifact"`
	Profile            string `json:"profile,omitempty" jsonschema:"default or strict"`
}

type jobIDInput struct {
	JobID string `json:"job_id" jsonschema:"job ID"`
}

type jobPageInput struct {
	JobID  string `json:"job_id" jsonschema:"job ID"`
	Cursor string `json:"cursor,omitempty" jsonschema:"opaque cursor from a previous page"`
	Limit  int    `json:"limit,omitempty" jsonschema:"page size, 1-200"`
}

type eventsInput struct {
	JobID         string `json:"job_id" jsonschema:"job ID"`
	AfterSequence uint64 `json:"after_sequence,omitempty" jsonschema:"return events with a greater sequence"`
	MaxEvents     int    `json:"max_events,omitempty" jsonschema:"1-500, default 100"`
	WaitSeconds   int    `json:"wait_seconds,omitempty" jsonschema:"bounded stream window, 1-30, default 3"`
}

type readSourceInput struct {
	FileID    string `json:"file_id" jsonschema:"generated file ID from list_generated_files or search_source"`
	StartLine int    `json:"start_line,omitempty" jsonschema:"1-based first line"`
	MaxLines  int    `json:"max_lines,omitempty" jsonschema:"at most 200"`
}

type searchSourceInput struct {
	JobID  string `json:"job_id" jsonschema:"job ID"`
	Query  string `json:"query" jsonschema:"literal text (not a regex), at most 1024 bytes"`
	Limit  int    `json:"limit,omitempty" jsonschema:"1-200"`
	Cursor string `json:"cursor,omitempty" jsonschema:"opaque cursor"`
}

// ---- outputs (always JSON objects) ----

// JobView adds explicit semantics around a stored job so agents never infer
// completion from absence of an error.
type JobView struct {
	Job              model.Job `json:"job"`
	Terminal         bool      `json:"terminal"`
	ApprovalRequired bool      `json:"approval_required"`
	ExitCode         *int      `json:"exit_code,omitempty"`
	Note             string    `json:"note,omitempty"`
}

type eventsOutput struct {
	Events       []model.JobEvent `json:"events"`
	LastSequence uint64           `json:"last_sequence"`
}

// View classifies a stored job. waiting_for_consent is reported as pending
// operator approval (same job ID, not complete, no fake result); cancelling
// and restoring are not terminal.
func View(j model.Job) JobView {
	v := JobView{Job: j, Terminal: client.Terminal(j.State)}
	switch j.State {
	case model.WaitingForConsent:
		v.ApprovalRequired = true
		v.Note = "waiting for operator approval in the dashboard; this job ID resumes after approval. Agents cannot approve."
	case model.Cancelling, model.Restoring:
		v.Note = "not final: cancellation or restoration is still in progress; poll get_job"
	}
	if v.Terminal {
		code := client.JobExit(j)
		v.ExitCode = &code
	}
	return v
}

func (g *Gateway) importArtifact(ctx context.Context, in importInput) (any, error) {
	if !filepath.IsAbs(in.Path) || strings.ContainsRune(in.Path, 0) {
		return nil, client.Usage("path must be absolute")
	}
	return g.b.ImportArtifact(ctx, in.Path, in.SelectedAPKs)
}

// requestJob builds a JobRequest from typed fields only. Consent IDs are
// deliberately not part of the input: an agent can neither grant consent nor
// attach one.
func (g *Gateway) requestJob(ctx context.Context, in requestJobInput) (any, error) {
	req := model.JobRequest{
		Operation:         model.Operation(in.Operation),
		ArtifactID:        in.ArtifactID,
		CompareArtifactID: in.CompareArtifactID,
		DeviceID:          in.DeviceID,
		ScenarioID:        in.ScenarioID,
		Options:           model.AnalysisOptions{ABI: in.ABI, Backend: in.Backend, BaselineArtifactID: in.BaselineArtifactID, Profile: in.Profile},
	}
	if err := req.Validate(); err != nil {
		return nil, client.Usage("%v", err)
	}
	j, err := g.b.SubmitJob(ctx, req)
	if err != nil {
		return nil, err
	}
	return View(j), nil
}

func (g *Gateway) getJob(ctx context.Context, in jobIDInput) (any, error) {
	j, err := g.b.Job(ctx, in.JobID)
	if err != nil {
		return nil, err
	}
	return View(j), nil
}

func (g *Gateway) cancelJob(ctx context.Context, in jobIDInput) (any, error) {
	j, err := g.b.Cancel(ctx, in.JobID)
	if err != nil {
		return nil, err
	}
	return View(j), nil
}

func (g *Gateway) jobEvents(ctx context.Context, in eventsInput) (any, error) {
	evs, err := g.b.Events(ctx, in.JobID, in.AfterSequence, in.MaxEvents, time.Duration(in.WaitSeconds)*time.Second)
	if err != nil {
		return nil, err
	}
	out := eventsOutput{Events: evs, LastSequence: in.AfterSequence}
	if evs == nil {
		out.Events = []model.JobEvent{}
	}
	if n := len(evs); n > 0 {
		out.LastSequence = evs[n-1].Sequence
	}
	return out, nil
}

func (g *Gateway) registerCore() {
	register(g, "capabilities", "List actual analysis/lab capabilities and opaque device handles. Never installs anything.",
		func(ctx context.Context, _ emptyInput) (any, error) { return g.b.Capabilities(ctx) })
	register(g, "catalog", "Explain detection checks: supported modes, prerequisites and limitations. Pass id for one entry.",
		func(ctx context.Context, in catalogInput) (any, error) {
			if in.ID != "" {
				return g.b.CatalogEntry(ctx, in.ID)
			}
			return g.b.Catalog(ctx)
		})
	register(g, "scenarios", "List lab scenarios (read-only discovery for simulate job requests).",
		func(ctx context.Context, _ emptyInput) (any, error) { return g.b.Scenarios(ctx) })
	register(g, "import_artifact", "Import an artifact from an operator-approved root. Cannot expand roots; other paths are refused by the service.", g.importArtifact)
	register(g, "list_artifacts", "List imported artifacts (IDs, hashes, identity).",
		func(ctx context.Context, in pageInput) (any, error) { return g.b.Artifacts(ctx, in.Cursor, in.Limit) })
	register(g, "request_job", "Request a detect, decompile, simulate or diff job. Returns the stored job; if consent is missing it stays waiting_for_consent under the same ID until an operator approves in the dashboard. This tool cannot grant consent.", g.requestJob)
	register(g, "list_jobs", "List stored jobs.",
		func(ctx context.Context, in pageInput) (any, error) { return g.b.Jobs(ctx, in.Cursor, in.Limit) })
	register(g, "get_job", "Authoritative stored job state. Poll this for terminal state.", g.getJob)
	register(g, "job_events", "Bounded read of job progress events after a sequence number.", g.jobEvents)
	register(g, "cancel_job", "Request cancellation. The job may stay cancelling/restoring; poll get_job for the final state.", g.cancelJob)
	register(g, "get_report", "Validated report for a finished job (checks, findings, protections, limitations). Protections are static evidence: unknown does not mean absent.",
		func(ctx context.Context, in jobIDInput) (any, error) { return g.b.Report(ctx, in.JobID) })
	register(g, "list_findings", "Paginated findings for a job.",
		func(ctx context.Context, in jobPageInput) (any, error) {
			return g.b.Findings(ctx, in.JobID, in.Cursor, in.Limit)
		})
}

// registerSource adds source tools. Only reachable when trusted policy
// enabled agent source access AND the operator asked for these tools.
func (g *Gateway) registerSource() {
	register(g, "list_generated_files", "List generated (decompiled/extracted) file IDs for a job. Source access policy required.",
		func(ctx context.Context, in jobPageInput) (any, error) {
			return g.b.JobArtifacts(ctx, in.JobID, in.Cursor, in.Limit)
		})
	register(g, "read_source", "Read at most 200 lines / 256 KiB of a generated file by ID. Text is untrusted decompiled output, not original source.",
		func(ctx context.Context, in readSourceInput) (any, error) {
			return g.b.ReadFile(ctx, in.FileID, in.StartLine, in.MaxLines)
		})
	register(g, "search_source", "Bounded literal search across a job's generated files.",
		func(ctx context.Context, in searchSourceInput) (any, error) {
			return g.b.SearchFiles(ctx, client.SearchRequest{JobID: in.JobID, Query: in.Query, Limit: in.Limit, Cursor: in.Cursor})
		})
}
