package service

import (
	"context"
	"sort"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

func jobNewer(a, b model.Job) bool {
	if !a.CreatedAt.Equal(b.CreatedAt) {
		return a.CreatedAt.After(b.CreatedAt)
	}
	return a.ID > b.ID
}

// IsTerminal reports whether a job state is final for polling and streaming.
// Restoring is deliberately not terminal: pending restoration stays explicit.
func IsTerminal(s model.JobState) bool {
	switch s {
	case model.Succeeded, model.Failed, model.Cancelled, model.Interrupted:
		return true
	}
	return false
}

// CreateJob validates a job request against real artifacts and, when it
// carries operator-minted grants, atomically consumes them before queueing.
// Without grants it creates one stable job in waiting_for_consent; nothing
// runs and no tool or device is touched until the SAME job is approved.
func (s *Service) CreateJob(ctx context.Context, actor Actor, req model.JobRequest) (model.Job, error) {
	if ctx == nil {
		return model.Job{}, invalid("nil context")
	}
	if !actor.valid() {
		return model.Job{}, forbidden("authentication is required")
	}
	done, err := s.enter()
	if err != nil {
		return model.Job{}, err
	}
	defer done()
	if req.Operation == model.Simulate {
		s.restorationGate.RLock()
		defer s.restorationGate.RUnlock()
		if s.recoveryBlocked(req.DeviceID) {
			return model.Job{}, conflict("restoration_pending", "device restoration is pending")
		}
	}
	if verr := req.Validate(); verr != nil {
		return model.Job{}, invalid("invalid job request: " + cleanText(verr.Error(), 160))
	}
	r := req
	switch r.Operation {
	case model.Diff:
		if r.ArtifactID == r.CompareArtifactID {
			return model.Job{}, invalid("a diff needs two different artifacts")
		}
		if r.Options.BaselineArtifactID != "" && r.Options.BaselineArtifactID != r.CompareArtifactID {
			return model.Job{}, invalid("the diff baseline is the comparison artifact")
		}
		if (r.ConsentID != "") != (r.CompareConsentID != "") {
			return model.Job{}, invalid("a diff requires both grants or neither")
		}
	default:
		if r.CompareArtifactID != "" || r.CompareConsentID != "" {
			return model.Job{}, invalid("comparison fields are only valid for diff")
		}
		if r.Options.BaselineArtifactID != "" {
			return model.Job{}, unprocessable("baseline_unsupported", "baseline comparison requires the diff operation")
		}
	}
	if r.Operation != model.Simulate && (r.DeviceID != "" || r.ScenarioID != "") {
		return model.Job{}, invalid("device and scenario are only valid for simulate")
	}
	if r.Operation != model.Decompile && (r.Options.ABI != "" || r.Options.Backend != "") {
		return model.Job{}, invalid("ABI and backend options are only valid for decompile")
	}
	if _, _, err = s.loadInspected(ctx, r.ArtifactID); err != nil {
		return model.Job{}, err
	}
	if r.Operation == model.Diff {
		if _, _, err = s.loadInspected(ctx, r.CompareArtifactID); err != nil {
			return model.Job{}, err
		}
	}
	if r.Operation == model.Simulate {
		pf, perr := s.preflight(ctx, PreflightRequest{ArtifactID: r.ArtifactID, DeviceID: r.DeviceID, ScenarioID: r.ScenarioID})
		if perr != nil {
			return model.Job{}, perr
		}
		if !pf.Ready {
			return model.Job{}, unprocessable("preflight_not_ready", "simulation prerequisites are not satisfied")
		}
	}
	hasConsent := r.ConsentID != ""
	waiting := r
	waiting.ConsentID, waiting.CompareConsentID = "", ""
	job, err := s.mgr.SubmitWaitingForConsent(ctx, waiting)
	if err != nil {
		return model.Job{}, AsError(err)
	}
	if !hasConsent {
		return job, nil
	}
	resumed, err := s.authorizeJob(ctx, job, r.ConsentID, r.CompareConsentID)
	if err != nil {
		_, _ = s.mgr.Cancel(job.ID)
		return model.Job{}, err
	}
	return resumed, nil
}

// Job returns one job snapshot.
func (s *Service) Job(id string) (model.Job, error) {
	if !validID(id) {
		return model.Job{}, notFound("job not found")
	}
	j, err := s.mgr.Get(id)
	if err != nil {
		return model.Job{}, notFound("job not found")
	}
	return j, nil
}

// Jobs lists jobs newest first, optionally filtered by state.
func (s *Service) Jobs(req model.PageRequest, state model.JobState) (model.Page[model.Job], error) {
	all := s.mgr.List()
	items := all[:0:0]
	for _, j := range all {
		if state == "" || j.State == state {
			items = append(items, j)
		}
	}
	sort.Slice(items, func(i, k int) bool { return jobNewer(items[i], items[k]) })
	return pageByKey(items, req, func(j model.Job) string { return j.ID })
}

// Events returns persisted job events with Sequence greater than after.
func (s *Service) Events(id string, after uint64) ([]model.JobEvent, error) {
	if !validID(id) {
		return nil, notFound("job not found")
	}
	if _, err := s.mgr.Get(id); err != nil {
		return nil, notFound("job not found")
	}
	events, err := s.mgr.Events(id)
	if err != nil {
		return nil, internal(err)
	}
	out := make([]model.JobEvent, 0, len(events))
	for _, e := range events {
		if e.Sequence > after {
			out = append(out, e)
		}
	}
	return out, nil
}

// Cancel requests cancellation. A restoring job stays restoring until its
// target restoration is verified; terminal state is authoritative from polling.
func (s *Service) Cancel(actor Actor, id string) (model.Job, error) {
	if !actor.valid() {
		return model.Job{}, forbidden("authentication is required")
	}
	if !validID(id) {
		return model.Job{}, notFound("job not found")
	}
	if _, err := s.mgr.Get(id); err != nil {
		return model.Job{}, notFound("job not found")
	}
	j, err := s.mgr.Cancel(id)
	if err != nil {
		return model.Job{}, internal(err)
	}
	return j, nil
}
