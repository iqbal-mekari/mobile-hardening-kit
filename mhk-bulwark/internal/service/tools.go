package service

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/store"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/toolchain"
)

var toolNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// Installation states are a closed set.
const (
	InstallQueued      = "queued"
	InstallRunning     = "running"
	InstallCancelling  = "cancelling"
	InstallCancelled   = "cancelled"
	InstallSucceeded   = "succeeded"
	InstallFailed      = "failed"
	InstallInterrupted = "interrupted"
)

func installTerminal(state string) bool {
	switch state {
	case InstallCancelled, InstallSucceeded, InstallFailed, InstallInterrupted:
		return true
	}
	return false
}

// loadPins always delegates to the toolchain's canonical embedded-or-explicit loader.
func (s *Service) loadPins() (map[string]toolchain.Pin, error) {
	pins, err := toolchain.LoadPins(s.cfg.ToolManifest)
	if err != nil {
		return nil, unprocessable("tool_manifest_unavailable", "pinned tool manifest is unavailable or invalid")
	}
	return pins, nil
}

func platformSupported(platforms []string) bool {
	for _, p := range platforms {
		if p == runtime.GOOS {
			return true
		}
	}
	return false
}

// ToolPlan discloses exactly what installing a pinned tool would fetch and
// where it would land. It performs no network or filesystem mutation.
type ToolPlan struct {
	Tool          string                       `json:"tool"`
	Version       string                       `json:"version"`
	Revision      string                       `json:"revision"`
	SourceURL     string                       `json:"source_url"`
	SourceSHA256  string                       `json:"source_sha256"`
	License       string                       `json:"license"`
	Destination   string                       `json:"destination"`
	Prerequisites []string                     `json:"prerequisites"`
	Installable   bool                         `json:"installable"`
	Limitations   []string                     `json:"limitations"`
	Dependencies  []toolchain.SourceDependency `json:"dependencies,omitempty"`
	Reason        string                       `json:"reason,omitempty"`
}

// ToolPlan returns the pinned plan for one tool. The destination is a logical
// location inside the private tool prefix, never a host path.
func (s *Service) ToolPlan(name string) (ToolPlan, error) {
	if !toolNamePattern.MatchString(name) {
		return ToolPlan{}, notFound("unknown tool")
	}
	pins, err := s.loadPins()
	if err != nil {
		return ToolPlan{}, err
	}
	p, ok := pins[name]
	if !ok {
		return ToolPlan{}, notFound("unknown tool")
	}
	plan := ToolPlan{Tool: name, Version: p.Version, Revision: p.Revision, SourceURL: p.Source, SourceSHA256: p.SHA256, License: p.License, Destination: "<private-tool-prefix>/" + name, Prerequisites: append([]string{}, p.Requires...), Installable: p.Installable, Limitations: []string{}, Reason: p.Reason}
	if !platformSupported(p.Platforms) {
		plan.Installable = false
		plan.Limitations = append(plan.Limitations, "this host platform is not supported by the pin")
	}
	if !p.Installable && p.Reason != "" {
		plan.Limitations = append(plan.Limitations, p.Reason)
	}
	plan.Limitations = append(plan.Limitations, "installs only the pinned source with a verified SHA-256 into the private prefix; no global SDK or compiler is installed")
	if len(p.Dependencies) > 0 {
		plan.Dependencies = append([]toolchain.SourceDependency(nil), p.Dependencies...)
		plan.Limitations = append(plan.Limitations, "builds also fetch the listed pinned secondary source dependencies")
	}
	return plan, nil
}

// Installation is the public tool-installation status.
type Installation struct {
	ID    string          `json:"installation_id"`
	Tool  string          `json:"tool"`
	State string          `json:"state"`
	Error *model.JobError `json:"error,omitempty"`
}

type installState struct {
	Installation
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	cancel    context.CancelFunc
}

func (s *Service) installPath(id string) string {
	return filepath.Join(s.root, "installs", id+".json")
}

func (s *Service) persistInstall(st *installState) {
	_ = writeJSONAtomic(s.installPath(st.ID), st)
}

// InstallTool starts the pinned, operator-approved installation of one tool.
// The tool-specific consent is minted here for the exact pin and digest with a
// short expiry; the closed analysis operations are not widened for setup.
func (s *Service) InstallTool(ctx context.Context, actor Actor, tool string) (Installation, error) {
	if !actor.operator() {
		return Installation{}, forbidden("operator approval is required")
	}
	if ctx == nil {
		return Installation{}, invalid("nil context")
	}
	if !toolNamePattern.MatchString(tool) {
		return Installation{}, notFound("unknown tool")
	}
	pins, err := s.loadPins()
	if err != nil {
		return Installation{}, err
	}
	pin, ok := pins[tool]
	if !ok {
		return Installation{}, notFound("unknown tool")
	}
	if !pin.Installable || !platformSupported(pin.Platforms) {
		return Installation{}, unprocessable("not_installable", "tool cannot be installed on this host")
	}
	id, err := store.NewID()
	if err != nil {
		return Installation{}, internal(err)
	}
	now := s.now()
	consent := toolchain.InstallConsent{ID: id, Tool: tool, Revision: pin.Revision, SourceDigest: pin.SHA256, ApprovedAt: now, ExpiresAt: now.Add(10 * time.Minute), Operator: s.cfg.OperatorLabel}
	st := &installState{Installation: Installation{ID: id, Tool: tool, State: InstallQueued}, CreatedAt: now, UpdatedAt: now}
	s.mu.Lock()
	if s.closing || s.closed {
		s.mu.Unlock()
		return Installation{}, newError(503, "shutting_down", "service is shutting down")
	}
	for _, other := range s.installs {
		if other.Tool == tool && !installTerminal(other.State) {
			s.mu.Unlock()
			return Installation{}, conflict("install_in_progress", "an installation of this tool is already in progress")
		}
	}
	s.installs[id] = st
	s.children.Add(1)
	runCtx, cancel := context.WithCancel(s.lifeCtx)
	st.cancel = cancel
	snapshot := st.Installation
	s.mu.Unlock()
	s.persistInstall(st)
	go func() {
		defer s.children.Done()
		defer cancel()
		s.setInstall(st, InstallRunning, nil)
		ierr := s.tools.Install(runCtx, tool, consent)
		switch {
		case ierr == nil:
			s.setInstall(st, InstallSucceeded, nil)
		case runCtx.Err() != nil:
			s.mu.Lock()
			closing := s.closing
			s.mu.Unlock()
			if closing {
				s.setInstall(st, InstallInterrupted, nil)
			} else {
				s.setInstall(st, InstallCancelled, nil)
			}
		default:
			s.setInstall(st, InstallFailed, &model.JobError{Code: "install_failed", Message: "tool installation failed", Retryable: true})
		}
	}()
	return snapshot, nil
}

func (s *Service) setInstall(st *installState, state string, e *model.JobError) {
	s.mu.Lock()
	st.State = state
	st.Error = e
	st.UpdatedAt = s.now()
	cp := *st
	s.mu.Unlock()
	s.persistInstall(&cp)
}

// CancelInstallation cancels a running installation; the terminal state is
// authoritative from polling.
func (s *Service) CancelInstallation(actor Actor, id string) (Installation, error) {
	if !actor.operator() {
		return Installation{}, forbidden("operator approval is required")
	}
	if !validID(id) {
		return Installation{}, notFound("installation not found")
	}
	s.mu.Lock()
	st := s.installs[id]
	if st == nil {
		s.mu.Unlock()
		return Installation{}, notFound("installation not found")
	}
	if !installTerminal(st.State) {
		st.State = InstallCancelling
		if st.cancel != nil {
			st.cancel()
		}
	}
	out := st.Installation
	s.mu.Unlock()
	return out, nil
}

// Installation returns installation status, including after a restart.
func (s *Service) Installation(id string) (Installation, error) {
	if !validID(id) {
		return Installation{}, notFound("installation not found")
	}
	s.mu.Lock()
	if st := s.installs[id]; st != nil {
		out := st.Installation
		s.mu.Unlock()
		return out, nil
	}
	s.mu.Unlock()
	b, err := os.ReadFile(s.installPath(id))
	if err != nil {
		return Installation{}, notFound("installation not found")
	}
	var st installState
	if json.Unmarshal(b, &st) != nil || st.ID != id {
		return Installation{}, notFound("installation not found")
	}
	return st.Installation, nil
}

// restoreInstalls marks any installation that was in flight at the last
// shutdown as interrupted; no half-finished install is reported as running.
func (s *Service) restoreInstalls() {
	entries, err := os.ReadDir(filepath.Join(s.root, "installs"))
	if err != nil {
		return
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		b, rerr := os.ReadFile(filepath.Join(s.root, "installs", name))
		if rerr != nil {
			continue
		}
		var st installState
		if json.Unmarshal(b, &st) != nil || !validID(st.ID) || st.ID+".json" != name {
			continue
		}
		if !installTerminal(st.State) {
			st.State = InstallInterrupted
			st.Error = &model.JobError{Code: "interrupted", Message: "installation was interrupted by a restart; re-approve to retry"}
			st.UpdatedAt = s.now()
			s.persistInstall(&st)
		}
		cp := st
		s.installs[st.ID] = &cp
	}
}
