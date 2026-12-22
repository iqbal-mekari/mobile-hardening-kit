package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/lab"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/store"
)

const (
	CleanupSchema     = "bulwark/cleanup@1"
	orphanImportAge   = 24 * time.Hour
	maxCleanupEntries = 200000
)

// CleanupItem is one retention candidate.
type CleanupItem struct {
	Kind     string `json:"kind"`
	ID       string `json:"id"`
	Bytes    int64  `json:"bytes"`
	Eligible bool   `json:"eligible"`
	Reason   string `json:"reason"`
}

// CleanupPlan is the explicit retention preview.
type CleanupPlan struct {
	Schema        string        `json:"schema"`
	PlanID        string        `json:"plan_id"`
	Items         []CleanupItem `json:"items"`
	EligibleBytes int64         `json:"eligible_bytes"`
}

type cleanupSelection struct {
	plan    CleanupPlan
	expires time.Time
}

type CleanupResult struct {
	Schema         string        `json:"schema"`
	PlanID         string        `json:"plan_id"`
	Removed        []CleanupItem `json:"removed"`
	Skipped        []CleanupItem `json:"skipped"`
	ReclaimedBytes int64         `json:"reclaimed_bytes"`
}

func dirSize(root string) int64 {
	var total int64
	entries := 0
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		entries++
		if entries > maxCleanupEntries {
			return filepath.SkipAll
		}
		if !d.IsDir() {
			if info, ierr := d.Info(); ierr == nil {
				total += info.Size()
			}
		}
		return nil
	})
	return total
}

func activeState(st model.JobState) bool {
	switch st {
	case model.Queued, model.Running, model.Cancelling, model.Restoring, model.WaitingForConsent:
		return true
	}
	return false
}

// plan computes eligibility from current state. Active jobs, active readers,
// artifacts referenced by non-terminal jobs, and pending restoration journals
// are always protected.
func (s *Service) plan() CleanupPlan {
	now := s.now()
	plan := CleanupPlan{Schema: CleanupSchema, Items: []CleanupItem{}}
	referenced := map[string]bool{}
	allJobs := s.mgr.List()
	for _, j := range allJobs {
		if activeState(j.State) {
			for _, id := range []string{j.Request.ArtifactID, j.Request.CompareArtifactID, j.Request.Options.BaselineArtifactID} {
				if id != "" {
					referenced[id] = true
				}
			}
		}
	}
	s.mu.Lock()
	readers := map[string]int{}
	for k, v := range s.readers {
		readers[k] = v
	}
	active := map[string]int{}
	for k, v := range s.activeArt {
		active[k] = v
	}
	s.mu.Unlock()
	for _, j := range allJobs {
		dir := s.outputDir(j.ID)
		st, err := os.Lstat(dir)
		if err != nil || !st.IsDir() {
			continue
		}
		item := CleanupItem{Kind: "job_output", ID: j.ID, Bytes: dirSize(dir)}
		switch {
		case activeState(j.State):
			item.Reason = "job is active or waiting"
		case readers[j.ID] > 0:
			item.Reason = "generated output has an active reader"
		case now.Sub(j.UpdatedAt) < retentionWindow:
			item.Reason = "within the retention window"
		default:
			if jr, jerr := s.ws.LoadJournal(j.ID); jerr == nil && jr.Pending {
				item.Reason = "pending restoration journal"
			} else {
				item.Eligible, item.Reason = true, "idle past the retention window"
			}
		}
		plan.Items = append(plan.Items, item)
	}
	if entries, err := os.ReadDir(filepath.Join(s.root, "inspections")); err == nil {
		for _, e := range entries {
			id := e.Name()
			if !e.IsDir() || !validID(id) {
				continue
			}
			dir := s.inspectionDir(id)
			item := CleanupItem{Kind: "inspection", ID: id, Bytes: dirSize(dir)}
			_, artErr := s.ws.Artifact(id)
			idle := time.Time{}
			if info, ierr := os.Stat(filepath.Join(dir, "inspection.json")); ierr == nil {
				idle = info.ModTime()
			} else if info, ierr = os.Stat(dir); ierr == nil {
				idle = info.ModTime()
			}
			switch {
			case artErr != nil || s.hidden(id):
				item.Eligible, item.Reason = true, "inspection of an artifact that no longer exists"
			case referenced[id] || active[id] > 0:
				item.Reason = "artifact is used by an active job"
			case now.Sub(idle) < retentionWindow:
				item.Reason = "within the retention window"
			default:
				item.Eligible, item.Reason = true, "retained extraction idle past the window; it is rebuilt on demand"
			}
			plan.Items = append(plan.Items, item)
		}
	}
	if entries, err := os.ReadDir(filepath.Join(s.root, "originals")); err == nil {
		for _, e := range entries {
			id := e.Name()
			if !e.IsDir() || !validID(id) {
				continue
			}
			if _, err := os.Lstat(filepath.Join(s.root, "artifacts", id+".json")); err == nil {
				continue
			}
			dir := filepath.Join(s.root, "originals", id)
			item := CleanupItem{Kind: "orphan_import", ID: id, Bytes: dirSize(dir)}
			if info, ierr := os.Stat(dir); ierr == nil && now.Sub(info.ModTime()) >= orphanImportAge {
				item.Eligible, item.Reason = true, "incomplete import with no artifact record"
			} else {
				item.Reason = "recent incomplete import; may still be in flight"
			}
			plan.Items = append(plan.Items, item)
		}
	}
	sort.Slice(plan.Items, func(i, j int) bool {
		if plan.Items[i].Kind != plan.Items[j].Kind {
			return plan.Items[i].Kind < plan.Items[j].Kind
		}
		return plan.Items[i].ID < plan.Items[j].ID
	})
	for _, it := range plan.Items {
		if it.Eligible {
			plan.EligibleBytes += it.Bytes
		}
	}
	return plan
}

// CleanupPreview issues a short-lived opaque plan over a bounded set of candidates.
func (s *Service) CleanupPreview(actor Actor) (CleanupPlan, error) {
	if !actor.operator() {
		return CleanupPlan{}, forbidden("operator approval is required")
	}
	plan := s.plan()
	if len(plan.Items) > 1000 {
		plan.Items = plan.Items[:1000]
		plan.EligibleBytes = 0
		for _, item := range plan.Items {
			if item.Eligible {
				plan.EligibleBytes += item.Bytes
			}
		}
	}
	var id [24]byte
	if _, err := rand.Read(id[:]); err != nil {
		return CleanupPlan{}, internal(err)
	}
	plan.PlanID = hex.EncodeToString(id[:])
	s.mu.Lock()
	now := s.now()
	for key, selection := range s.cleanupPlans {
		if now.After(selection.expires) {
			delete(s.cleanupPlans, key)
		}
	}
	s.cleanupPlans[plan.PlanID] = cleanupSelection{plan: plan, expires: now.Add(5 * time.Minute)}
	s.mu.Unlock()
	return plan, nil
}

// CleanupApply applies only eligible items captured in an unexpired preview.
func (s *Service) CleanupApply(ctx context.Context, actor Actor, planID string) (CleanupResult, error) {
	if !actor.operator() {
		return CleanupResult{}, forbidden("operator approval is required")
	}
	if ctx == nil || len(planID) != 48 {
		return CleanupResult{}, invalid("a valid cleanup plan_id is required")
	}
	done, err := s.enter()
	if err != nil {
		return CleanupResult{}, err
	}
	defer done()
	s.mu.Lock()
	selection, ok := s.cleanupPlans[planID]
	delete(s.cleanupPlans, planID)
	s.mu.Unlock()
	if !ok || s.now().After(selection.expires) {
		return CleanupResult{}, conflict("cleanup_plan_expired", "cleanup preview is missing or expired")
	}
	out := CleanupResult{Schema: CleanupSchema, PlanID: planID, Removed: []CleanupItem{}, Skipped: []CleanupItem{}}
	current := s.plan()
	eligibleNow := make(map[string]CleanupItem, len(current.Items))
	for _, item := range current.Items {
		if item.Eligible {
			eligibleNow[item.Kind+"\x00"+item.ID] = item
		}
	}
	for _, selected := range selection.plan.Items {
		if !selected.Eligible {
			continue
		}
		if err = ctx.Err(); err != nil {
			return out, err
		}
		key := selected.Kind + "\x00" + selected.ID
		current, stillEligible := eligibleNow[key]
		if !stillEligible {
			selected.Eligible = false
			selected.Reason = "no longer eligible at apply time"
			out.Skipped = append(out.Skipped, selected)
			continue
		}
		if s.remove(current) {
			out.Removed = append(out.Removed, current)
			out.ReclaimedBytes += current.Bytes
		} else {
			current.Eligible, current.Reason = false, "became active before removal"
			out.Skipped = append(out.Skipped, current)
		}
	}
	return out, nil
}

// remove deletes one eligible item after re-checking activity under lock.
func (s *Service) remove(it CleanupItem) bool {
	switch it.Kind {
	case "job_output":
		s.mu.Lock()
		if s.readers[it.ID] > 0 || s.retiring[it.ID] {
			s.mu.Unlock()
			return false
		}
		s.retiring[it.ID] = true
		s.mu.Unlock()
		defer func() {
			s.mu.Lock()
			delete(s.retiring, it.ID)
			s.mu.Unlock()
		}()
		if j, err := s.mgr.Get(it.ID); err != nil || activeState(j.State) {
			return false
		}
		_ = os.Remove(filepath.Join(s.root, "files", it.ID+".json"))
		return os.RemoveAll(s.outputDir(it.ID)) == nil
	case "inspection":
		s.inspectMu.Lock()
		defer s.inspectMu.Unlock()
		s.mu.Lock()
		if s.activeArt[it.ID] > 0 {
			s.mu.Unlock()
			return false
		}
		delete(s.records, it.ID)
		s.mu.Unlock()
		return os.RemoveAll(s.inspectionDir(it.ID)) == nil
	case "orphan_import":
		return os.RemoveAll(filepath.Join(s.root, "originals", it.ID)) == nil
	}
	return false
}

// ---- restoration recovery ----

// Restoration describes a simulation whose target restoration is still
// pending. It stays explicit and durable across crashes and disconnects.
type Restoration struct {
	JobID      string    `json:"job_id"`
	DeviceID   string    `json:"device_id,omitempty"`
	ScenarioID string    `json:"scenario_id,omitempty"`
	Platform   string    `json:"platform,omitempty"`
	Error      string    `json:"error,omitempty"`
	Pending    bool      `json:"pending"`
	UpdatedAt  time.Time `json:"updated_at"`
}

func restorationJournalMissing(job model.Job) bool {
	return job.Error != nil &&
		(job.Error.Code == "restoration_journal_missing" || job.Error.Details["restoration_journal_missing"] == "true")
}

func (s *Service) pendingRestorations() []Restoration {
	out := []Restoration{}
	for _, j := range s.mgr.List() {
		if j.Request.Operation != model.Simulate {
			continue
		}
		if restorationJournalMissing(j) {
			out = append(out, Restoration{
				JobID: j.ID, DeviceID: j.Request.DeviceID, ScenarioID: j.Request.ScenarioID,
				Error:   "restoration journal is missing; cleanup remains unresolved",
				Pending: true, UpdatedAt: j.UpdatedAt,
			})
			continue
		}
		jr, err := s.ws.LoadJournal(j.ID)
		if journalNotFound(err) && j.State == model.Restoring {
			out = append(out, Restoration{
				JobID: j.ID, DeviceID: j.Request.DeviceID, ScenarioID: j.Request.ScenarioID,
				Error:   "restoration journal is missing; cleanup remains unresolved",
				Pending: true, UpdatedAt: j.UpdatedAt,
			})
			continue
		}
		if err != nil || !jr.Pending {
			continue
		}
		r := Restoration{JobID: j.ID, DeviceID: jr.DeviceID, ScenarioID: j.Request.ScenarioID, Pending: true, UpdatedAt: jr.UpdatedAt}
		var lease lab.Lease
		if json.Unmarshal(jr.Data, &lease) == nil {
			r.Platform = cleanText(lease.Platform, 32)
			r.Error = sanitizeDetail(lease.Error)
		}
		out = append(out, r)
	}
	return out
}

// Restorations lists simulations with pending restoration.
func (s *Service) Restorations(actor Actor) ([]Restoration, error) {
	if !actor.valid() {
		return nil, forbidden("authentication is required")
	}
	return s.pendingRestorations(), nil
}

func (s *Service) recoveryHooks() lab.Hooks {
	return lab.Hooks{
		Progress: func(string, string, string) {},
		Phase:    func(string, string) error { return nil },
		Journal: func(jobID string, lease lab.Lease) error {
			if !validID(jobID) {
				return errors.New("recovery journal job identity is invalid")
			}
			job, err := s.mgr.Get(jobID)
			if err != nil {
				return err
			}
			if job.Request.Operation != model.Simulate ||
				lease.JobID != jobID || lease.DeviceHandle != job.Request.DeviceID {
				return errors.New("recovery lease does not match its simulation")
			}
			current, err := s.ws.LoadJournal(jobID)
			if err != nil {
				return s.markRecoveryDurabilityFailure(jobID, err)
			}
			var existing lab.Lease
			if current.JobID != jobID || current.DeviceID != job.Request.DeviceID ||
				json.Unmarshal(current.Data, &existing) != nil ||
				existing.JobID != jobID || existing.DeviceHandle != job.Request.DeviceID ||
				(!current.Pending || (!existing.Pending && existing.Error == "")) {
				return errors.New("recovery journal is not owned by this simulation")
			}
			lease.Error = cleanText(sanitizeDetail(lease.Error), 256)
			data, err := json.Marshal(lease)
			if err != nil {
				return err
			}
			pending := lease.Pending || lease.Error != ""
			if err = s.ws.SaveJournal(store.Journal{JobID: jobID, DeviceID: job.Request.DeviceID, Pending: pending, Data: data}); err != nil {
				return s.markRecoveryDurabilityFailure(jobID, err)
			}
			return nil
		},
	}
}

func journalNotFound(err error) bool {
	return errors.Is(err, store.ErrNotFound) || errors.Is(err, os.ErrNotExist)
}

func (s *Service) pendingLeases() ([]lab.Lease, error) {
	var out []lab.Lease
	for _, job := range s.mgr.List() {
		if job.Request.Operation != model.Simulate {
			continue
		}
		if restorationJournalMissing(job) {
			continue
		}
		journal, err := s.ws.LoadJournal(job.ID)
		if journalNotFound(err) {
			continue
		}
		if err != nil {
			return nil, s.markRecoveryDurabilityFailure(job.ID, err)
		}
		if !journal.Pending {
			continue
		}
		var lease lab.Lease
		if journal.JobID != job.ID || journal.DeviceID != job.Request.DeviceID ||
			json.Unmarshal(journal.Data, &lease) != nil ||
			lease.JobID != job.ID || lease.DeviceHandle != job.Request.DeviceID ||
			(!lease.Pending && lease.Error == "") {
			return nil, errors.New("pending restoration journal is not owned by this simulation")
		}
		out = append(out, lease)
	}
	return out, nil
}

func (s *Service) markRecoveryDurabilityFailure(jobID string, cause error) error {
	return errors.Join(cause, s.mgr.MarkRecoveryDurabilityFailure(jobID))
}
func (s *Service) reconciledRestorationResult(job model.Job) *model.JobResult {
	if job.Request.Operation != model.Simulate ||
		(job.State != model.Interrupted && job.State != model.Restoring) ||
		job.Error != nil || job.Result == nil || job.Result.Outcome != model.Error ||
		job.Result.ExitCode == nil || *job.Result.ExitCode != ExitInternal ||
		job.Result.CoverageStatus != "unavailable" || job.Result.PolicyPassed != nil {
		return nil
	}
	result := *job.Result
	result.Coverage = append([]string(nil), job.Result.Coverage...)
	restorationObserved := false
	for _, item := range result.Coverage {
		if item == "lab.restoration:observed" {
			restorationObserved = true
			break
		}
	}
	if !restorationObserved {
		result.Coverage = append(result.Coverage, "lab.restoration:observed")
	}
	result.CoverageStatus = "incomplete"
	return &result
}

func (s *Service) reconcileRecoveredRestoration(job model.Job, journal store.Journal) (bool, error) {
	if job.Request.Operation != model.Simulate ||
		(job.State != model.Interrupted && job.State != model.Restoring) {
		return false, nil
	}
	if journal.JobID != job.ID || journal.DeviceID != job.Request.DeviceID || journal.Pending {
		return false, errors.New("restoration journal is not cleared for this simulation")
	}
	var lease lab.Lease
	if err := json.Unmarshal(journal.Data, &lease); err != nil ||
		lease.JobID != job.ID || lease.DeviceHandle != job.Request.DeviceID || lease.Pending || lease.Error != "" {
		return false, errors.New("cleared restoration journal is not verified for this simulation")
	}
	result := s.reconciledRestorationResult(job)
	cancelledInterrupted := job.State == model.Interrupted && job.Error != nil && job.Error.Code == "cancelled"
	if job.State != model.Restoring && result == nil && !cancelledInterrupted {
		return false, nil
	}
	if err := s.mgr.FinishRecoveredRestoration(job.ID, result); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Service) reconcileRecoveredRestorations() error {
	for _, job := range s.mgr.List() {
		if job.Request.Operation != model.Simulate ||
			(job.State != model.Interrupted && job.State != model.Restoring) ||
			restorationJournalMissing(job) {
			continue
		}
		journal, err := s.ws.LoadJournal(job.ID)
		if journalNotFound(err) {
			continue
		}
		if err != nil {
			return s.markRecoveryDurabilityFailure(job.ID, err)
		}
		if journal.Pending {
			continue
		}
		if _, err = s.reconcileRecoveredRestoration(job, journal); err != nil {
			return s.markRecoveryDurabilityFailure(job.ID, err)
		}
	}
	return nil
}
func (s *Service) recoveryBlocked(deviceID string) bool {
	for _, job := range s.mgr.List() {
		if job.Request.Operation == model.Simulate {
			if restorationJournalMissing(job) && job.Request.DeviceID == deviceID {
				return true
			}
			journal, err := s.ws.LoadJournal(job.ID)
			if journalNotFound(err) && job.State == model.Restoring && job.Request.DeviceID == deviceID {
				return true
			}
			if err == nil && journal.Pending &&
				(job.Request.DeviceID == deviceID || journal.DeviceID == deviceID) {
				return true
			}
		}
		if job.Request.DeviceID != deviceID {
			continue
		}
		current, err := s.mgr.Get(job.ID)
		if err == nil && current.Error != nil &&
			(current.Error.Code == "durability_failure" || current.Error.Code == "restoration_journal_missing" ||
				current.Error.Details["recovery_durability_failure"] == "true" || current.Error.Details["restoration_journal_missing"] == "true") {
			return true
		}
	}
	return false
}
func (s *Service) runRecovery(ctx context.Context) error {
	recoverer, ok := s.lab.(labRecoverer)
	if !ok {
		return errors.New("lab recovery is unavailable")
	}
	initial, err := s.pendingLeases()
	if err != nil {
		return err
	}
	if len(initial) == 0 && len(s.pendingRestorations()) > 0 {
		return errors.New("restoration cleanup cannot be verified without its journal")
	}
	expected := make(map[string]lab.Lease, len(initial))
	for _, lease := range initial {
		expected[lease.JobID] = lease
	}
	leases, err := recoverer.Recover(ctx, initial, s.recoveryHooks())
	if err != nil {
		if reconcileErr := s.reconcileRecoveredRestorations(); reconcileErr != nil {
			return errors.Join(err, reconcileErr)
		}
		return err
	}
	seen := make(map[string]struct{}, len(leases))
	for _, lease := range leases {
		original, ok := expected[lease.JobID]
		if !ok || lease.DeviceHandle != original.DeviceHandle {
			for id, expectedLease := range expected {
				journal, journalErr := s.ws.LoadJournal(id)
				if journalErr == nil && !journal.Pending && journal.JobID == id && journal.DeviceID == expectedLease.DeviceHandle {
					return s.markRecoveryDurabilityFailure(id, errors.New("recovery returned a lease outside its pending simulation"))
				}
			}
			return errors.New("recovery returned a lease outside its pending simulation")
		}
		if _, duplicate := seen[lease.JobID]; duplicate {
			return s.markRecoveryDurabilityFailure(lease.JobID, errors.New("recovery returned a duplicate lease"))
		}
		seen[lease.JobID] = struct{}{}
		job, err := s.mgr.Get(lease.JobID)
		if err != nil {
			return err
		}
		journal, err := s.ws.LoadJournal(lease.JobID)
		if err != nil {
			return s.markRecoveryDurabilityFailure(lease.JobID, err)
		}
		var current lab.Lease
		if job.Request.Operation != model.Simulate ||
			journal.JobID != job.ID || journal.DeviceID != job.Request.DeviceID ||
			json.Unmarshal(journal.Data, &current) != nil ||
			current.JobID != job.ID || current.DeviceHandle != job.Request.DeviceID {
			return s.markRecoveryDurabilityFailure(lease.JobID, errors.New("recovery journal ownership changed during cleanup"))
		}
		lease.Error = cleanText(sanitizeDetail(lease.Error), 256)
		data, err := json.Marshal(lease)
		if err != nil {
			return s.markRecoveryDurabilityFailure(lease.JobID, err)
		}
		pending := lease.Pending || lease.Error != ""
		if err = s.ws.SaveJournal(store.Journal{JobID: lease.JobID, DeviceID: job.Request.DeviceID, Pending: pending, Data: data}); err != nil {
			return s.markRecoveryDurabilityFailure(lease.JobID, err)
		}
		if !pending {
			journal, err = s.ws.LoadJournal(lease.JobID)
			if err != nil {
				return s.markRecoveryDurabilityFailure(lease.JobID, err)
			}
			if _, err = s.reconcileRecoveredRestoration(job, journal); err != nil {
				return s.markRecoveryDurabilityFailure(lease.JobID, err)
			}
		}
	}
	return s.reconcileRecoveredRestorations()
}

// RecoverRestorations asks the lab to finish pending cleanup. It refuses
// while simulations are active, and never clears a journal the lab did not
// report restored.
func (s *Service) RecoverRestorations(ctx context.Context, actor Actor) ([]Restoration, error) {
	if !actor.operator() {
		return nil, forbidden("operator approval is required")
	}
	if ctx == nil {
		return nil, invalid("nil context")
	}
	done, err := s.enter()
	if err != nil {
		return nil, err
	}
	defer done()
	s.mu.Lock()
	if s.recovering {
		s.mu.Unlock()
		return nil, conflict("recovery_in_progress", "restoration recovery is already running")
	}
	s.recovering = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.recovering = false
		s.mu.Unlock()
	}()
	s.restorationGate.Lock()
	defer s.restorationGate.Unlock()
	for _, j := range s.mgr.List() {
		if j.Request.Operation != model.Simulate || !activeState(j.State) || j.State == model.WaitingForConsent {
			continue
		}
		if j.State == model.Restoring {
			journal, jerr := s.ws.LoadJournal(j.ID)
			if jerr == nil && journal.Pending {
				continue
			}
		}
		return nil, conflict("recovery_blocked", "simulation jobs are active")
	}
	if err = s.runRecovery(ctx); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, unprocessable("recovery_failed", "restoration recovery could not complete; pending state is preserved")
	}
	return s.pendingRestorations(), nil
}

// recoverStartup runs once from New: installs left in flight become
// interrupted, and pending restoration journals trigger a background lab
// recovery attempt. A failed attempt leaves them explicit and pending.
func (s *Service) recoverStartup() error {
	s.restoreInstalls()
	if err := s.reconcileRecoveredRestorations(); err != nil {
		return err
	}
	pendingLeases, err := s.pendingLeases()
	if err != nil {
		return err
	}
	if len(pendingLeases) == 0 {
		return nil
	}
	s.mu.Lock()
	s.recovering = true
	s.children.Add(1)
	s.mu.Unlock()
	go func() {
		defer s.children.Done()
		defer func() {
			s.mu.Lock()
			s.recovering = false
			s.mu.Unlock()
		}()
		s.restorationGate.Lock()
		defer s.restorationGate.Unlock()
		ctx, cancel := context.WithTimeout(s.lifeCtx, 2*time.Minute)
		defer cancel()
		_ = s.runRecovery(ctx)
	}()
	return nil
}
