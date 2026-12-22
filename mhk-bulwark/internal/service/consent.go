package service

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/jobs"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/store"
)

const (
	maxConsentLifetime = 24 * time.Hour
	maxConsentUses     = 20
	receiptSchema      = "bulwark/authorization@1"
)

// ConsentRequest is the operator-scoped grant request. With JobID it approves
// the exact waiting job; CompareConsentID names the separately minted grant
// for the comparison artifact of a diff.
type ConsentRequest struct {
	AppID                         string    `json:"app_id"`
	ArtifactSHA256                string    `json:"artifact_sha256"`
	VariantSHA256                 string    `json:"variant_sha256,omitempty"`
	SigningIdentity               string    `json:"signing_identity,omitempty"`
	SignerUnavailableAcknowledged bool      `json:"signer_unavailable_acknowledged,omitempty"`
	DeviceID                      string    `json:"device_id,omitempty"`
	Actions                       []string  `json:"actions"`
	ExpiresAt                     time.Time `json:"expires_at"`
	UsesRemaining                 uint32    `json:"uses_remaining,omitempty"`
	JobID                         string    `json:"job_id,omitempty"`
	CompareConsentID              string    `json:"compare_consent_id,omitempty"`
}

// ConsentResult is the minted grant and, when it approved a waiting job, the
// SAME job after it moved back to the queue.
type ConsentResult struct {
	Consent model.Consent
	Job     *model.Job
}

// jobAction is the exact action identifier a grant must carry for a job.
func jobAction(r model.JobRequest) string {
	if r.Operation == model.Simulate {
		return "simulate:" + r.ScenarioID
	}
	return string(r.Operation)
}

func (s *Service) knownScenario(id string) bool {
	for _, sc := range s.lab.Scenarios() {
		if sc.ID == id {
			return true
		}
	}
	return false
}

func (s *Service) validAction(a string) bool {
	switch a {
	case "detect", "decompile", "diff":
		return true
	}
	if strings.HasPrefix(a, "simulate:") {
		return s.knownScenario(strings.TrimPrefix(a, "simulate:"))
	}
	return false
}

// Consent mints an operator-scoped grant. It is operator-only: agents can
// neither mint nor widen grants, whatever the transport.
func (s *Service) Consent(ctx context.Context, actor Actor, req ConsentRequest) (ConsentResult, error) {
	if !actor.operator() {
		return ConsentResult{}, forbidden("operator approval is required")
	}
	if ctx == nil {
		return ConsentResult{}, invalid("nil context")
	}
	done, err := s.enter()
	if err != nil {
		return ConsentResult{}, err
	}
	defer done()
	now := s.now()
	if !validHex(req.ArtifactSHA256, 64) {
		return ConsentResult{}, invalid("artifact digest is invalid")
	}
	if req.VariantSHA256 != "" && !validHex(req.VariantSHA256, 64) {
		return ConsentResult{}, invalid("selection fingerprint is invalid")
	}
	if req.UsesRemaining == 0 {
		req.UsesRemaining = 1
	}
	if req.UsesRemaining > maxConsentUses {
		return ConsentResult{}, invalid("uses_remaining exceeds the allowed bound")
	}
	if req.ExpiresAt.IsZero() || !req.ExpiresAt.After(now) || req.ExpiresAt.After(now.Add(maxConsentLifetime)) {
		return ConsentResult{}, invalid("expiry must be in the future and within 24 hours")
	}
	expires := req.ExpiresAt.UTC()
	if len(req.Actions) == 0 || len(req.Actions) > 32 {
		return ConsentResult{}, invalid("between 1 and 32 actions are required")
	}
	seen := map[string]bool{}
	hasSim, hasStatic := false, false
	for _, a := range req.Actions {
		if seen[a] || !s.validAction(a) {
			return ConsentResult{}, invalid("actions must be unique, known identifiers")
		}
		seen[a] = true
		if strings.HasPrefix(a, "simulate:") {
			hasSim = true
		} else {
			hasStatic = true
		}
	}
	if hasSim && hasStatic {
		return ConsentResult{}, invalid("simulation grants cannot be combined with static actions")
	}
	if hasSim != (req.DeviceID != "") || (req.DeviceID != "" && !validID(req.DeviceID)) {
		return ConsentResult{}, invalid("a device is required for simulation grants and forbidden otherwise")
	}
	if hasSim {
		s.restorationGate.RLock()
		defer s.restorationGate.RUnlock()
		if s.recoveryBlocked(req.DeviceID) {
			return ConsentResult{}, conflict("restoration_pending", "device restoration is pending")
		}
	}
	var job model.Job
	var art model.Artifact
	if req.JobID != "" {
		if !validID(req.JobID) {
			return ConsentResult{}, invalid("invalid job id")
		}
		job, err = s.mgr.Get(req.JobID)
		if err != nil {
			return ConsentResult{}, notFound("job not found")
		}
		if job.State != model.WaitingForConsent {
			return ConsentResult{}, conflict("job_not_waiting", "job is not waiting for approval")
		}
		action := jobAction(job.Request)
		if len(req.Actions) != 1 || req.Actions[0] != action || req.UsesRemaining != 1 || req.DeviceID != job.Request.DeviceID {
			return ConsentResult{}, invalid("a job approval must grant exactly the job's action once on its device")
		}
		if (job.Request.Operation == model.Diff) != (req.CompareConsentID != "") || (req.CompareConsentID != "" && !validID(req.CompareConsentID)) {
			return ConsentResult{}, invalid("a diff approval requires exactly one comparison grant")
		}
		art, _, err = s.loadInspected(ctx, job.Request.ArtifactID)
		if err != nil {
			return ConsentResult{}, err
		}
		if art.Identity.SHA256 != req.ArtifactSHA256 || art.Identity.VariantSHA256 != req.VariantSHA256 {
			return ConsentResult{}, unprocessable("target_mismatch", "approval does not match the waiting job's artifact selection")
		}
	} else {
		if req.CompareConsentID != "" {
			return ConsentResult{}, invalid("comparison grants are only referenced when approving a job")
		}
		found, ok := s.findBySelection(req.ArtifactSHA256, req.VariantSHA256)
		if !ok {
			return ConsentResult{}, notFound("no imported artifact has that digest")
		}
		art = found
	}
	if art.Identity.VariantSHA256 != req.VariantSHA256 {
		return ConsentResult{}, unprocessable("target_mismatch", "selection fingerprint does not match the artifact")
	}
	if art.Identity.AppID != req.AppID {
		return ConsentResult{}, unprocessable("target_mismatch", "application identity does not match the artifact")
	}
	binding := signerBinding(art)
	ack := false
	if binding != "" {
		if req.SigningIdentity != binding {
			return ConsentResult{}, unprocessable("target_mismatch", "signing identity does not match the artifact")
		}
	} else {
		if req.SigningIdentity != "" {
			return ConsentResult{}, unprocessable("target_mismatch", "artifact signer is unavailable and cannot be bound")
		}
		if !req.SignerUnavailableAcknowledged {
			return ConsentResult{}, invalid("signer is unavailable; explicit acknowledgment is required")
		}
		ack = true
	}
	if hasSim {
		if _, derr := s.resolveDevice(ctx, req.DeviceID); derr != nil {
			return ConsentResult{}, derr
		}
	}
	id, err := store.NewID()
	if err != nil {
		return ConsentResult{}, internal(err)
	}
	actions := append([]string(nil), req.Actions...)
	sort.Strings(actions)
	c := model.Consent{ID: id, AppID: req.AppID, OperatorLabel: s.cfg.OperatorLabel, ArtifactSHA256: req.ArtifactSHA256, VariantSHA256: req.VariantSHA256, SigningIdentity: binding, SignerUnavailableAcknowledged: ack, DeviceID: req.DeviceID, Actions: actions, ExpiresAt: expires, UsesRemaining: req.UsesRemaining}
	if verr := c.Validate(now, actions[0]); verr != nil {
		return ConsentResult{}, invalid("grant is not valid")
	}
	if err = s.ws.SaveConsent(c); err != nil {
		return ConsentResult{}, internal(err)
	}
	if req.JobID == "" {
		return ConsentResult{Consent: c}, nil
	}
	resumed, err := s.authorizeJob(ctx, job, c.ID, req.CompareConsentID)
	if err != nil {
		c.UsesRemaining = 0
		if revokeErr := s.ws.SaveConsent(c); revokeErr != nil {
			scope := scopeFor(art, jobAction(job.Request), job.Request.DeviceID)
			if _, consumeErr := s.ws.ConsumeConsent(c.ID, scope, now); consumeErr != nil {
				return ConsentResult{}, internal(errors.Join(revokeErr, consumeErr))
			}
		}
		return ConsentResult{}, err
	}
	// Report the grant as it stands after atomic consumption.
	if stored, lerr := s.ws.LoadConsent(c.ID); lerr == nil {
		c = stored
	}
	return ConsentResult{Consent: c, Job: &resumed}, nil
}

type authTarget struct {
	ArtifactID     string    `json:"artifact_id"`
	ArtifactSHA256 string    `json:"artifact_sha256"`
	VariantSHA256  string    `json:"variant_sha256,omitempty"`
	AppID          string    `json:"app_id"`
	Signer         string    `json:"signer"`
	ConsentID      string    `json:"consent_id"`
	ExpiresAt      time.Time `json:"expires_at"`
}

// receipt is the durable proof that every grant a job needs was atomically
// consumed before it was queued. The executor refuses to run without it.
type receipt struct {
	Schema     string      `json:"schema"`
	JobID      string      `json:"job_id"`
	Action     string      `json:"action"`
	DeviceID   string      `json:"device_id,omitempty"`
	Primary    authTarget  `json:"primary"`
	Compare    *authTarget `json:"compare,omitempty"`
	ConsumedAt time.Time   `json:"consumed_at"`
}

func (s *Service) receiptPath(jobID string) string {
	return filepath.Join(s.root, "authorizations", jobID+".json")
}

func scopeFor(art model.Artifact, action, device string) store.ConsentScope {
	return store.ConsentScope{Action: action, AppID: art.Identity.AppID, ArtifactSHA256: art.Identity.SHA256, VariantSHA256: art.Identity.VariantSHA256, SigningIdentity: signerBinding(art), DeviceID: device}
}

// checkConsent mirrors store.ConsumeConsent without consuming, so an invalid
// second grant cannot burn the first.
func (s *Service) checkConsent(id string, scope store.ConsentScope, now time.Time) error {
	if !validID(id) {
		return forbidden("consent is not valid for this job")
	}
	c, err := s.ws.LoadConsent(id)
	if err != nil {
		return forbidden("consent is not valid for this job")
	}
	if c.Validate(now, scope.Action) != nil || c.AppID != scope.AppID || c.ArtifactSHA256 != scope.ArtifactSHA256 || c.VariantSHA256 != scope.VariantSHA256 || c.SigningIdentity != scope.SigningIdentity || c.DeviceID != scope.DeviceID {
		return forbidden("consent does not authorize this exact target")
	}
	return nil
}

// authorizeJob validates and atomically consumes every grant a waiting job
// needs (both artifacts of a diff), records the durable receipt, and resumes
// the SAME job. A failed consumption never runs the job.
func (s *Service) authorizeJob(ctx context.Context, job model.Job, consentID, compareID string) (model.Job, error) {
	r := job.Request
	if (r.Operation == model.Diff) != (compareID != "") {
		return model.Job{}, invalid("a diff requires exactly one comparison grant")
	}
	if consentID == "" {
		return model.Job{}, forbidden("consent is required")
	}
	primary, _, err := s.loadInspected(ctx, r.ArtifactID)
	if err != nil {
		return model.Job{}, err
	}
	action := jobAction(r)
	now := s.now()
	pScope := scopeFor(primary, action, r.DeviceID)
	var compare model.Artifact
	var cScope store.ConsentScope
	if compareID != "" {
		compare, _, err = s.loadInspected(ctx, r.CompareArtifactID)
		if err != nil {
			return model.Job{}, err
		}
		cScope = scopeFor(compare, "diff", "")
	}
	if err = s.checkConsent(consentID, pScope, now); err != nil {
		return model.Job{}, err
	}
	if compareID != "" {
		if compareID == consentID {
			return model.Job{}, forbidden("a grant cannot authorize two artifacts")
		}
		if err = s.checkConsent(compareID, cScope, now); err != nil {
			return model.Job{}, err
		}
	}
	pc, err := s.ws.ConsumeConsent(consentID, pScope, now)
	if err != nil {
		return model.Job{}, forbidden("consent could not be consumed for this job")
	}
	rec := receipt{Schema: receiptSchema, JobID: job.ID, Action: action, DeviceID: r.DeviceID, ConsumedAt: now,
		Primary: authTarget{ArtifactID: primary.Identity.ID, ArtifactSHA256: primary.Identity.SHA256, VariantSHA256: primary.Identity.VariantSHA256, AppID: primary.Identity.AppID, Signer: signerBinding(primary), ConsentID: consentID, ExpiresAt: pc.ExpiresAt}}
	if compareID != "" {
		cc, cerr := s.ws.ConsumeConsent(compareID, cScope, now)
		if cerr != nil {
			return model.Job{}, forbidden("comparison consent could not be consumed for this job")
		}
		rec.Compare = &authTarget{ArtifactID: compare.Identity.ID, ArtifactSHA256: compare.Identity.SHA256, VariantSHA256: compare.Identity.VariantSHA256, AppID: compare.Identity.AppID, Signer: signerBinding(compare), ConsentID: compareID, ExpiresAt: cc.ExpiresAt}
	}
	if err = writeJSONAtomic(s.receiptPath(job.ID), rec); err != nil {
		return model.Job{}, internal(err)
	}
	resumed, err := s.mgr.ResumeAuthorized(job.ID, consentID, compareID)
	if err != nil {
		_ = os.Remove(s.receiptPath(job.ID))
		if errors.Is(err, jobs.ErrQueueFull) {
			return model.Job{}, conflict("queue_full", "job queue is full; grants were consumed and must be re-approved")
		}
		return model.Job{}, conflict("job_not_waiting", "job could not be resumed; grants were consumed and must be re-approved")
	}
	return resumed, nil
}

// verifyAuthorization is the executor's independent gate: receipt present,
// matches the job's exact action/device/consents/targets, grants unexpired and
// the artifact records unchanged.
func (s *Service) verifyAuthorization(job model.Job) error {
	path := s.receiptPath(job.ID)
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 || st.Size() > 64<<10 {
		return execFail(ExitAuthorization, "authorization is missing", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return execFail(ExitAuthorization, "authorization is missing", err)
	}
	var r receipt
	if json.Unmarshal(b, &r) != nil || r.Schema != receiptSchema || r.JobID != job.ID {
		return execFail(ExitAuthorization, "authorization is invalid", nil)
	}
	req := job.Request
	if r.Action != jobAction(req) || r.DeviceID != req.DeviceID || r.Primary.ConsentID == "" || r.Primary.ConsentID != req.ConsentID || r.Primary.ArtifactID != req.ArtifactID {
		return execFail(ExitAuthorization, "authorization does not match the job", nil)
	}
	if req.Operation == model.Diff {
		if r.Compare == nil || r.Compare.ConsentID != req.CompareConsentID || r.Compare.ArtifactID != req.CompareArtifactID {
			return execFail(ExitAuthorization, "comparison authorization does not match the job", nil)
		}
	} else if r.Compare != nil || req.CompareConsentID != "" {
		return execFail(ExitAuthorization, "authorization does not match the job", nil)
	}
	now := s.now()
	targets := []authTarget{r.Primary}
	if r.Compare != nil {
		targets = append(targets, *r.Compare)
	}
	for _, t := range targets {
		if !now.Before(t.ExpiresAt) {
			return execFail(ExitAuthorization, "authorization expired before dispatch", nil)
		}
		art, aerr := s.Artifact(t.ArtifactID)
		if aerr != nil || art.Identity.SHA256 != t.ArtifactSHA256 || art.Identity.VariantSHA256 != t.VariantSHA256 || art.Identity.AppID != t.AppID || signerBinding(art) != t.Signer {
			return execFail(ExitAuthorization, "authorized target changed", nil)
		}
	}
	return nil
}

// ApprovalTarget describes one artifact a pending approval will authorize.
type ApprovalTarget struct {
	Role                  string         `json:"role"`
	ArtifactID            string         `json:"artifact_id"`
	AppID                 string         `json:"app_id"`
	Platform              model.Platform `json:"platform"`
	ArtifactSHA256        string         `json:"artifact_sha256"`
	VariantSHA256         string         `json:"variant_sha256,omitempty"`
	SigningIdentity       string         `json:"signing_identity,omitempty"`
	SelectedAPKs          []string       `json:"selected_apks,omitempty"`
	SignerUnavailable     bool           `json:"signer_unavailable"`
	RequiredAction        string         `json:"required_action"`
	RequiresDeviceBinding bool           `json:"requires_device_binding"`
	RequiredDeviceHandle  string         `json:"device_id,omitempty"`
	RestorationPlan       string         `json:"restoration_plan,omitempty"`
}

// PendingApproval is a stable waiting_for_consent job and the exact scoped
// grants required to resume it.
type PendingApproval struct {
	Job     model.Job        `json:"job"`
	Action  string           `json:"action"`
	Targets []ApprovalTarget `json:"targets"`
}

// PendingApprovals lists jobs waiting for operator consent, newest first.
func (s *Service) PendingApprovals(req model.PageRequest) (model.Page[PendingApproval], error) {
	if err := req.Validate(); err != nil {
		return model.Page[PendingApproval]{}, invalid("invalid page request")
	}
	all := s.mgr.List()
	var waiting []model.Job
	for _, j := range all {
		if j.State == model.WaitingForConsent {
			waiting = append(waiting, j)
		}
	}
	sort.Slice(waiting, func(i, k int) bool { return jobNewer(waiting[i], waiting[k]) })
	page, err := pageByKey(waiting, req, func(j model.Job) string { return j.ID })
	if err != nil {
		return model.Page[PendingApproval]{}, err
	}
	out := model.Page[PendingApproval]{Items: make([]PendingApproval, 0, len(page.Items)), NextCursor: page.NextCursor}
	plans := map[string]string{}
	for _, sc := range s.lab.Scenarios() {
		plans[sc.ID] = sc.RestorationPlan
	}
	for _, j := range page.Items {
		item := PendingApproval{Job: j, Action: jobAction(j.Request), Targets: []ApprovalTarget{}}
		add := func(role, artifactID, action string) {
			art, aerr := s.Artifact(artifactID)
			if aerr != nil {
				return
			}
			t := ApprovalTarget{Role: role, ArtifactID: art.Identity.ID, AppID: art.Identity.AppID, Platform: art.Identity.Platform, ArtifactSHA256: art.Identity.SHA256, VariantSHA256: art.Identity.VariantSHA256, SelectedAPKs: append([]string(nil), art.SelectedAPKs...), SigningIdentity: signerBinding(art), RequiredAction: action}
			t.SignerUnavailable = t.SigningIdentity == ""
			if j.Request.Operation == model.Simulate && role == "primary" {
				t.RequiresDeviceBinding = true
				t.RequiredDeviceHandle = j.Request.DeviceID
				t.RestorationPlan = plans[j.Request.ScenarioID]
			}
			item.Targets = append(item.Targets, t)
		}
		add("primary", j.Request.ArtifactID, item.Action)
		if j.Request.Operation == model.Diff {
			add("comparison", j.Request.CompareArtifactID, "diff")
		}
		out.Items = append(out.Items, item)
	}
	return out, nil
}
