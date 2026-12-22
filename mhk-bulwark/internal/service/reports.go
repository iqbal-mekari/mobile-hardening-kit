package service

import (
	"context"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/analysis"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/catalog"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/engines"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/reporting"
)

const maxReadBytes = 256 << 10

// Report export formats.
const (
	FormatJSON     = "json"
	FormatSARIF    = "sarif"
	FormatMarkdown = "markdown"
)

func (s *Service) storedReport(jobID string) (model.Report, error) {
	job, err := s.Job(jobID)
	if err != nil {
		return model.Report{}, err
	}
	id := "report-" + job.ID
	if job.Result != nil && job.Result.ReportID != "" {
		id = job.Result.ReportID
	}
	if !validID(id) {
		return model.Report{}, notFound("report not found")
	}
	r, err := s.ws.LoadReport(id)
	if err != nil {
		return model.Report{}, conflict("report_unavailable", "the job has no report yet")
	}
	if r.ID != id {
		return model.Report{}, internal(os.ErrInvalid)
	}
	return r, nil
}

// Report returns the redacted report for a job.
func (s *Service) Report(jobID string) (model.Report, error) {
	r, err := s.storedReport(jobID)
	if err != nil {
		return model.Report{}, err
	}
	b, err := reporting.JSON(r)
	if err != nil {
		return model.Report{}, internal(err)
	}
	var out model.Report
	if err = json.Unmarshal(b, &out); err != nil {
		return model.Report{}, internal(err)
	}
	return out, nil
}

// Findings pages the redacted findings of a job's report.
func (s *Service) Findings(jobID string, req model.PageRequest) (model.Page[model.Finding], error) {
	r, err := s.Report(jobID)
	if err != nil {
		return model.Page[model.Finding]{}, err
	}
	return pageByIndex(r.Findings, req)
}

// Baseline creates the consumer baseline from a job's immutable artifact using
// the same inventory analyzer as detection. Incomplete inventories are refused.
func (s *Service) Baseline(ctx context.Context, jobID string) (analysis.Baseline, error) {
	job, err := s.Job(jobID)
	if err != nil {
		return analysis.Baseline{}, err
	}
	art, rec, err := s.loadInspected(ctx, job.Request.ArtifactID)
	if err != nil {
		return analysis.Baseline{}, err
	}
	result, err := s.analyze(ctx, art, rec, nil, nil)
	if err != nil {
		return analysis.Baseline{}, err
	}
	baseline, err := analysis.GenerateBaseline(result.Inventory, s.now().UTC().Format(time.RFC3339))
	if err != nil {
		return analysis.Baseline{}, unprocessable("baseline_unavailable", "the inspected artifact inventory is incomplete and cannot be used as a baseline")
	}
	return baseline, nil
}

// ExportedReport is a rendered, redacted report ready to download.
type ExportedReport struct {
	Data        []byte
	ContentType string
	Filename    string
}

// ExportReport renders the redacted report as JSON, SARIF 2.1.0 or Markdown.
func (s *Service) ExportReport(jobID, format string) (ExportedReport, error) {
	r, err := s.storedReport(jobID)
	if err != nil {
		return ExportedReport{}, err
	}
	var data []byte
	var ctype, ext string
	switch format {
	case "", FormatJSON:
		data, err = reporting.JSON(r)
		ctype, ext = "application/json", "json"
	case FormatSARIF:
		data, err = reporting.ToSARIF(r)
		ctype, ext = "application/sarif+json", "sarif"
	case FormatMarkdown:
		data, err = reporting.Markdown(r)
		ctype, ext = "text/markdown; charset=utf-8", "md"
	default:
		return ExportedReport{}, invalid("report format must be json, sarif or markdown")
	}
	if err != nil {
		return ExportedReport{}, internal(err)
	}
	return ExportedReport{Data: data, ContentType: ctype, Filename: reporting.SafeFilename("bulwark-" + jobID + "." + ext)}, nil
}

func (s *Service) requireSource(actor Actor) error {
	if !actor.valid() || !actor.SourceAccess {
		return forbidden("source access is not authorized")
	}
	return nil
}

// acquireOutput registers a reader on a job's generated output so retention
// cannot delete it mid-read.
func (s *Service) acquireOutput(jobID string) (func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.retiring[jobID] {
		return nil, notFound("generated output is no longer available")
	}
	s.readers[jobID]++
	return func() {
		s.mu.Lock()
		if s.readers[jobID] > 0 {
			s.readers[jobID]--
		}
		s.mu.Unlock()
	}, nil
}

// GeneratedFiles lists a job's generated-file tree. It is source-gated: the
// tree exposes decompiled paths.
func (s *Service) GeneratedFiles(actor Actor, jobID string, req model.PageRequest) (model.Page[model.FileMetadata], error) {
	if err := s.requireSource(actor); err != nil {
		return model.Page[model.FileMetadata]{}, err
	}
	if _, err := s.Job(jobID); err != nil {
		return model.Page[model.FileMetadata]{}, err
	}
	files, err := s.ws.LoadFiles(jobID)
	if err != nil {
		if os.IsNotExist(err) {
			return pageByIndex([]model.FileMetadata{}, req)
		}
		return model.Page[model.FileMetadata]{}, internal(err)
	}
	return pageByKey(files, req, func(f model.FileMetadata) string { return f.ID })
}

// FileContent is a bounded slice of one generated file.
type FileContent struct {
	FileID    string `json:"file_id"`
	Path      string `json:"path"`
	StartLine int    `json:"start_line"`
	Text      string `json:"text"`
	Truncated bool   `json:"truncated"`
}

// locateFile finds the job whose generated index contains fileID.
func (s *Service) locateFile(jobID, fileID string) (string, model.FileMetadata, error) {
	candidates := []string{jobID}
	if jobID == "" {
		candidates = candidates[:0]
		all := s.mgr.List()
		for i := len(all) - 1; i >= 0; i-- {
			candidates = append(candidates, all[i].ID)
		}
	} else if _, err := s.Job(jobID); err != nil {
		return "", model.FileMetadata{}, err
	}
	for _, id := range candidates {
		files, err := s.ws.LoadFiles(id)
		if err != nil {
			continue
		}
		for _, f := range files {
			if f.ID == fileID {
				return id, f, nil
			}
		}
	}
	return "", model.FileMetadata{}, notFound("file not found")
}

// ReadFile reads at most 200 lines / 256 KiB of a generated file. It is
// source-gated and addressed only by generated file ID; no host path is ever
// accepted. jobID may be empty to resolve the file by ID.
func (s *Service) ReadFile(ctx context.Context, actor Actor, jobID, fileID string, startLine, maxLines int) (FileContent, error) {
	if err := s.requireSource(actor); err != nil {
		return FileContent{}, err
	}
	if ctx == nil || !validID(fileID) || (jobID != "" && !validID(jobID)) || startLine < 0 || maxLines < 0 || maxLines > 200 {
		return FileContent{}, invalid("invalid file read request")
	}
	if startLine < 1 {
		startLine = 1
	}
	if maxLines == 0 {
		maxLines = 200
	}
	done, err := s.enter()
	if err != nil {
		return FileContent{}, err
	}
	defer done()
	owner, meta, err := s.locateFile(jobID, fileID)
	if err != nil {
		return FileContent{}, err
	}
	release, err := s.acquireOutput(owner)
	if err != nil {
		return FileContent{}, err
	}
	defer release()
	text, truncated, err := engines.ReadFileAuthorized(ctx, s.outputDir(owner), fileID, startLine, maxLines, maxReadBytes, true)
	if err != nil {
		if ctx.Err() != nil {
			return FileContent{}, ctx.Err()
		}
		return FileContent{}, notFound("file is unavailable")
	}
	return FileContent{FileID: fileID, Path: meta.Path, StartLine: startLine, Text: text, Truncated: truncated}, nil
}

// SearchRequest is a literal, bounded search across one job's generated files.
type SearchRequest struct {
	JobID  string `json:"job_id"`
	Query  string `json:"query"`
	Limit  int    `json:"limit,omitempty"`
	Cursor string `json:"cursor,omitempty"`
}

// SearchFiles performs a literal (never regex) search. It is source-gated and
// bounded in matches, scanned bytes and returned bytes.
func (s *Service) SearchFiles(ctx context.Context, actor Actor, req SearchRequest) (model.Page[engines.SearchMatch], error) {
	empty := model.Page[engines.SearchMatch]{}
	if err := s.requireSource(actor); err != nil {
		return empty, err
	}
	if ctx == nil || !validID(req.JobID) || req.Query == "" || len(req.Query) > 4096 || strings.ContainsRune(req.Query, 0) || req.Limit < 0 || req.Limit > 200 || len(req.Cursor) > 16 {
		return empty, invalid("invalid search request")
	}
	limit := req.Limit
	if limit == 0 {
		limit = 50
	}
	offset := 0
	if req.Cursor != "" {
		n, err := strconv.Atoi(req.Cursor)
		if err != nil || n < 0 {
			return empty, invalid("invalid search cursor")
		}
		offset = n
	}
	if offset+limit+1 > 1000 {
		return empty, invalid("search cursor is too deep; narrow the query")
	}
	done, err := s.enter()
	if err != nil {
		return empty, err
	}
	defer done()
	if _, err = s.Job(req.JobID); err != nil {
		return empty, err
	}
	files, err := s.ws.LoadFiles(req.JobID)
	if err != nil {
		if os.IsNotExist(err) {
			return model.Page[engines.SearchMatch]{Items: []engines.SearchMatch{}}, nil
		}
		return empty, internal(err)
	}
	release, err := s.acquireOutput(req.JobID)
	if err != nil {
		return empty, err
	}
	defer release()
	matches, err := engines.SearchAuthorized(ctx, s.outputDir(req.JobID), files, req.Query, offset+limit+1, true)
	if err != nil {
		if ctx.Err() != nil {
			return empty, ctx.Err()
		}
		return empty, unprocessable("search_failed", "search could not complete within its bounds")
	}
	page := model.Page[engines.SearchMatch]{Items: []engines.SearchMatch{}}
	if offset < len(matches) {
		end := offset + limit
		if end > len(matches) {
			end = len(matches)
		}
		page.Items = append(page.Items, matches[offset:end]...)
		if len(matches) > offset+limit {
			page.NextCursor = strconv.Itoa(offset + limit)
		}
	}
	return page, nil
}

// Catalog returns the embedded detection catalog.
func (s *Service) Catalog() (catalog.Catalog, error) {
	c, err := catalog.Load()
	if err != nil {
		return catalog.Catalog{}, internal(err)
	}
	return c, nil
}

// CatalogEntry returns one catalog entry.
func (s *Service) CatalogEntry(id string) (catalog.Entry, error) {
	c, err := s.Catalog()
	if err != nil {
		return catalog.Entry{}, err
	}
	for _, e := range c.Entries {
		if e.ID == id {
			return e, nil
		}
	}
	return catalog.Entry{}, notFound("catalog entry not found")
}
