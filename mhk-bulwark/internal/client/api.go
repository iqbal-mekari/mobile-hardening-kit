package client

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

// Health returns the authenticated runtime identity and checks its schema.
func (c *Client) Health(ctx context.Context) (Health, error) {
	var h Health
	if err := c.do(ctx, http.MethodGet, apiPrefix+"/health", nil, nil, &h); err != nil {
		return Health{}, err
	}
	if h.Schema != HealthSchema || h.InstanceID == "" || h.WorkspaceID == "" {
		return Health{}, fmt.Errorf("%w: health identity", ErrInvalidResponse)
	}
	return h, nil
}

// Session is the caller's own principal as reported by the access guard. The
// CSRF token, if any, is deliberately not decoded.
type Session struct {
	Authenticated bool   `json:"authenticated"`
	Role          string `json:"role"`
	SourceAccess  bool   `json:"source_access"`
}

func (c *Client) Session(ctx context.Context) (Session, error) {
	var s Session
	err := c.do(ctx, http.MethodGet, apiPrefix+"/session", nil, nil, &s)
	return s, err
}

func (c *Client) Capabilities(ctx context.Context) (Capabilities, error) {
	var out Capabilities
	if err := c.do(ctx, http.MethodGet, apiPrefix+"/capabilities", nil, nil, &out); err != nil {
		return out, err
	}
	if out.Schema != CapabilitiesSchema {
		return Capabilities{}, fmt.Errorf("%w: capabilities schema", ErrInvalidResponse)
	}
	return out, nil
}

func (c *Client) Catalog(ctx context.Context) (CatalogList, error) {
	var out CatalogList
	err := c.do(ctx, http.MethodGet, apiPrefix+"/catalog", nil, nil, &out)
	return out, err
}

func (c *Client) CatalogEntry(ctx context.Context, id string) (CatalogEntry, error) {
	var out CatalogEntry
	p, err := idPath("/catalog", id)
	if err != nil {
		return out, err
	}
	err = c.do(ctx, http.MethodGet, p, nil, nil, &out)
	return out, err
}

func (c *Client) Scenarios(ctx context.Context) (ScenarioList, error) {
	var out ScenarioList
	err := c.do(ctx, http.MethodGet, apiPrefix+"/scenarios", nil, nil, &out)
	return out, err
}

func (c *Client) Preflight(ctx context.Context, req PreflightRequest) (Preflight, error) {
	var out Preflight
	for _, id := range []string{req.ArtifactID, req.DeviceID, req.ScenarioID} {
		if !ValidID(id) {
			return out, Usage("preflight requires artifact, device and scenario IDs")
		}
	}
	err := c.do(ctx, http.MethodPost, apiPrefix+"/lab/preflight", nil, req, &out)
	return out, err
}

// ImportArtifact imports from an operator-approved root. The client only
// checks that the path is absolute and plain; the service enforces the roots.
func (c *Client) ImportArtifact(ctx context.Context, path string, selectedAPKs []string) (model.Artifact, error) {
	var out model.Artifact
	if path == "" || len(path) > 4096 || strings.ContainsRune(path, 0) || !filepath.IsAbs(path) {
		return out, Usage("import path must be an absolute path inside an approved root")
	}
	if err := c.do(ctx, http.MethodPost, apiPrefix+"/artifacts/import", nil, ImportRequest{Path: path, SelectedAPKs: selectedAPKs}, &out); err != nil {
		return out, err
	}
	if out.Schema != model.ArtifactSchema || !ValidID(out.Identity.ID) {
		return model.Artifact{}, fmt.Errorf("%w: artifact", ErrInvalidResponse)
	}
	return out, nil
}

func (c *Client) Artifacts(ctx context.Context, cursor string, limit int) (model.Page[model.Artifact], error) {
	var out model.Page[model.Artifact]
	q, err := pageQuery(cursor, limit)
	if err != nil {
		return out, err
	}
	err = c.do(ctx, http.MethodGet, apiPrefix+"/artifacts", q, nil, &out)
	return out, err
}

// Artifact finds one artifact by paging the list endpoint (there is no
// single-artifact route in the contract).
func (c *Client) Artifact(ctx context.Context, id string) (model.Artifact, error) {
	if !ValidID(id) {
		return model.Artifact{}, Usage("invalid identifier")
	}
	cursor := ""
	for pages := 0; pages < 1000; pages++ {
		page, err := c.Artifacts(ctx, cursor, 200)
		if err != nil {
			return model.Artifact{}, err
		}
		for _, a := range page.Items {
			if a.Identity.ID == id {
				return a, nil
			}
		}
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	return model.Artifact{}, &APIError{Status: http.StatusNotFound, Code: "artifact_not_found", Message: "artifact not found"}
}

// SubmitJob validates locally (same rules as the service) and submits. A job
// that needs consent comes back in waiting_for_consent with a stable ID.
func (c *Client) SubmitJob(ctx context.Context, req model.JobRequest) (model.Job, error) {
	if err := req.Validate(); err != nil {
		return model.Job{}, Usage("%v", err)
	}
	var out model.Job
	if err := c.do(ctx, http.MethodPost, apiPrefix+"/jobs", nil, req, &out); err != nil {
		return model.Job{}, err
	}
	return checkJob(out)
}

func (c *Client) Jobs(ctx context.Context, cursor string, limit int) (model.Page[model.Job], error) {
	var out model.Page[model.Job]
	q, err := pageQuery(cursor, limit)
	if err != nil {
		return out, err
	}
	if err = c.do(ctx, http.MethodGet, apiPrefix+"/jobs", q, nil, &out); err != nil {
		return out, err
	}
	for i := range out.Items {
		if out.Items[i], err = checkJob(out.Items[i]); err != nil {
			return model.Page[model.Job]{}, err
		}
	}
	return out, nil
}

func (c *Client) Job(ctx context.Context, id string) (model.Job, error) {
	p, err := idPath("/jobs", id)
	if err != nil {
		return model.Job{}, err
	}
	var out model.Job
	if err = c.do(ctx, http.MethodGet, p, nil, nil, &out); err != nil {
		return model.Job{}, err
	}
	if out.ID != id {
		return model.Job{}, fmt.Errorf("%w: job identity", ErrInvalidResponse)
	}
	return checkJob(out)
}

// Cancel requests cancellation. The job may legitimately remain restoring;
// callers must poll Job for the authoritative terminal state.
func (c *Client) Cancel(ctx context.Context, id string) (model.Job, error) {
	p, err := idPath("/jobs", id, "/cancel")
	if err != nil {
		return model.Job{}, err
	}
	var out model.Job
	if err = c.do(ctx, http.MethodPost, p, nil, nil, &out); err != nil {
		return model.Job{}, err
	}
	return checkJob(out)
}

func (c *Client) Report(ctx context.Context, id string) (model.Report, error) {
	var out model.Report
	p, err := idPath("/jobs", id, "/report")
	if err != nil {
		return out, err
	}
	if err = c.do(ctx, http.MethodGet, p, nil, nil, &out); err != nil {
		return out, err
	}
	if err = out.Validate(); err != nil {
		return model.Report{}, fmt.Errorf("%w: report", ErrInvalidResponse)
	}
	return out, nil
}

// ReportFormat fetches a rendered report (sarif|markdown|json), preserving the
// server's response bytes and validating its content type in raw().
func (c *Client) ReportFormat(ctx context.Context, id, format string) ([]byte, error) {
	p, err := idPath("/jobs", id, "/report")
	if err != nil {
		return nil, err
	}
	accept := "application/json"
	switch format {
	case "json":
	case "sarif":
		accept = "application/sarif+json"
	case "markdown":
		accept = "text/markdown"
	default:
		return nil, Usage("unknown export format")
	}
	return c.raw(ctx, p, url.Values{"format": {format}}, accept)
}

// Baseline fetches the consumer baseline generated from the immutable job result.
func (c *Client) Baseline(ctx context.Context, id string) ([]byte, error) {
	p, err := idPath("/jobs", id, "/baseline")
	if err != nil {
		return nil, err
	}
	return c.raw(ctx, p, nil, "application/json")
}

func (c *Client) Findings(ctx context.Context, id, cursor string, limit int) (model.Page[model.Finding], error) {
	var out model.Page[model.Finding]
	p, err := idPath("/jobs", id, "/findings")
	if err != nil {
		return out, err
	}
	q, err := pageQuery(cursor, limit)
	if err != nil {
		return out, err
	}
	err = c.do(ctx, http.MethodGet, p, q, nil, &out)
	return out, err
}

func (c *Client) JobArtifacts(ctx context.Context, id, cursor string, limit int) (model.Page[model.FileMetadata], error) {
	var out model.Page[model.FileMetadata]
	p, err := idPath("/jobs", id, "/artifacts")
	if err != nil {
		return out, err
	}
	q, err := pageQuery(cursor, limit)
	if err != nil {
		return out, err
	}
	err = c.do(ctx, http.MethodGet, p, q, nil, &out)
	return out, err
}

// ReadFile reads a bounded slice of a generated source file ID.
func (c *Client) ReadFile(ctx context.Context, fileID string, startLine, maxLines int) (FileSlice, error) {
	var out FileSlice
	req := model.SourceReadRequest{FileID: fileID, StartLine: startLine, MaxLines: maxLines}
	if err := req.Validate(); err != nil {
		return out, Usage("%v", err)
	}
	p, err := idPath("/files", fileID)
	if err != nil {
		return out, err
	}
	q := url.Values{}
	if startLine > 0 {
		q.Set("start_line", strconv.Itoa(startLine))
	}
	if maxLines > 0 {
		q.Set("max_lines", strconv.Itoa(maxLines))
	}
	err = c.do(ctx, http.MethodGet, p, q, nil, &out)
	return out, err
}

// SearchFiles runs the bounded literal search; there is no regex mode.
func (c *Client) SearchFiles(ctx context.Context, req SearchRequest) (model.Page[SearchMatch], error) {
	var out model.Page[SearchMatch]
	if !ValidID(req.JobID) || req.Query == "" || len(req.Query) > 1024 || req.Limit < 0 || req.Limit > 200 || len(req.Cursor) > 1024 {
		return out, Usage("invalid search request")
	}
	err := c.do(ctx, http.MethodPost, apiPrefix+"/files/search", nil, req, &out)
	return out, err
}

func (c *Client) ToolPlan(ctx context.Context, name string) (ToolPlan, error) {
	var out ToolPlan
	p, err := idPath("/tools", name, "/plan")
	if err != nil {
		return out, err
	}
	err = c.do(ctx, http.MethodGet, p, nil, nil, &out)
	return out, err
}

// InstallTool is operator-only. The caller must already hold explicit human
// approval for the exact plan returned by ToolPlan.
func (c *Client) InstallTool(ctx context.Context, tool string) (Installation, error) {
	var out Installation
	if !ValidID(tool) {
		return out, Usage("invalid tool name")
	}
	if err := c.do(ctx, http.MethodPost, apiPrefix+"/operator/tools/install", nil, map[string]string{"tool": tool}, &out); err != nil {
		return out, err
	}
	return checkInstallation(out)
}

func (c *Client) Installation(ctx context.Context, id string) (Installation, error) {
	var out Installation
	p, err := idPath("/tool-installations", id)
	if err != nil {
		return out, err
	}
	if err = c.do(ctx, http.MethodGet, p, nil, nil, &out); err != nil {
		return out, err
	}
	return checkInstallation(out)
}

func checkInstallation(i Installation) (Installation, error) {
	if !ValidID(i.ID) || !validInstallState(i.State) {
		return Installation{}, fmt.Errorf("%w: installation state", ErrInvalidResponse)
	}
	return i, nil
}

// CreateConsent is operator-only (cookie + CSRF).
func (c *Client) CreateConsent(ctx context.Context, req ConsentRequest) (model.Consent, error) {
	var out model.Consent
	if !ValidID(req.AppID) || len(req.ArtifactSHA256) != 64 || len(req.Actions) == 0 || req.UsesRemaining == 0 || req.ExpiresAt.IsZero() {
		return out, Usage("incomplete consent request")
	}
	if req.JobID != "" && !ValidID(req.JobID) || req.CompareConsentID != "" && !ValidID(req.CompareConsentID) {
		return out, Usage("invalid identifier")
	}
	req.ExpiresAt = req.ExpiresAt.UTC()
	if err := c.do(ctx, http.MethodPost, apiPrefix+"/operator/consents", nil, req, &out); err != nil {
		return out, err
	}
	if !ValidID(out.ID) {
		return model.Consent{}, fmt.Errorf("%w: consent", ErrInvalidResponse)
	}
	return out, nil
}

// CleanupPreview obtains the service's opaque, revalidated cleanup plan.
func (c *Client) CleanupPreview(ctx context.Context) (CleanupPreview, error) {
	var out CleanupPreview
	err := c.do(ctx, http.MethodGet, apiPrefix+"/operator/cleanup/preview", nil, nil, &out)
	return out, err
}

func (c *Client) CleanupApply(ctx context.Context, planID string) (CleanupResult, error) {
	var out CleanupResult
	if planID == "" || len(planID) > 256 {
		return out, Usage("invalid cleanup plan")
	}
	err := c.do(ctx, http.MethodPost, apiPrefix+"/operator/cleanup/apply", nil, map[string]string{"plan_id": planID}, &out)
	return out, err
}
