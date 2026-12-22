package lab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/jobs"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

var (
	errNoObservation = errors.New("expected lab observation did not arrive within the bounded window")
	errNoEvidenceYet = errors.New("lab evidence file is not present yet")
)

// driver is the platform-specific, read-or-mutate surface. Every mutating method is invoked only
// after the cleanup lease has been durably journaled by the orchestrator.
type driver interface {
	state(ctx context.Context, dev deviceRef, desc Descriptor) (appState, error)
	deviceChecks(ctx context.Context, p *plan) error
	install(ctx context.Context, r *run) (string, error)
	launch(ctx context.Context, r *run, cmd []byte) (int, error)
	send(ctx context.Context, r *run, cmd []byte) error
	read(ctx context.Context, r *run) ([]byte, error)
	debug(ctx context.Context, r *run) error
	capture(ctx context.Context, r *run) error
	instrument(ctx context.Context, r *run) error
	restore(ctx context.Context, l Lease, dev deviceRef, desc Descriptor) (Lease, []string)
}

// run is one prepare -> baseline -> one action -> bounded observe -> restore -> verify execution.
type run struct {
	s                                                            *Service
	p                                                            *plan
	drv                                                          driver
	lc                                                           *Lifecycle
	session                                                      string
	started                                                      time.Time
	issued                                                       map[string]bool
	rows                                                         Rows
	pid                                                          int
	actionOK                                                     bool
	detached                                                     bool // a debugger/instrument client was attached; verify absence afterwards
	detachedDebugger, detachedDebuggerAt, detachedDebuggerSource string
}

// Run executes exactly one approved scenario against one owned target. Runtime outcomes are reported
// in Result; the error is non-nil only for invalid requests. Success is never reported until
// restoration has been verified.
func (s *Service) Run(ctx context.Context, req Request) (Result, error) {
	res := Result{JobID: req.JobID, ScenarioID: req.ScenarioID, Restoration: "complete"}
	if !jobIDPattern.MatchString(req.JobID) {
		return res, errors.New("invalid lab job ID")
	}
	if req.Hooks.Journal == nil {
		return res, errors.New("lab run requires a durable cleanup journal hook")
	}
	p, err := s.buildPlan(ctx, req)
	if err != nil {
		res.Outcome, res.Error = OutcomeCancelled, s.sanitize(err)
		return res, nil
	}
	if len(p.unsupported) > 0 || p.drv == nil {
		res.Outcome, res.UnsupportedReason = OutcomeUnsupported, p.unsupportedReason()
		return res, nil
	}
	session, err := s.newSession()
	if err != nil {
		res.Outcome, res.Error = OutcomeFailed, s.sanitize(err)
		return res, nil
	}
	lease := Lease{JobID: req.JobID, ScenarioID: req.ScenarioID, DeviceHandle: req.DeviceHandle, SessionID: session, TargetID: req.Artifact.Identity.ID,
		TargetDigest: p.artifactSHA, BundleDigest: p.bundleDigest, Platform: p.platform, AppID: p.desc.AppID, OriginalState: p.orig.original()}
	r := &run{s: s, p: p, drv: p.drv, lc: NewLifecycle(lease), session: session, started: s.now(), issued: map[string]bool{}}
	return r.execute(ctx, res), nil
}

func (r *run) progress(msg string) {
	if h := r.p.req.Hooks.Progress; h != nil {
		h(r.p.req.JobID, string(r.lc.Phase()), r.s.clean(msg, r.p.dev.raw))
	}
}

func (r *run) journal(l Lease) error { return r.p.req.Hooks.Journal(r.p.req.JobID, l) }

func (r *run) phase(next Phase) error {
	if err := r.lc.Transition(next); err != nil {
		return err
	}
	if next != PhaseRestoring {
		if h := r.p.req.Hooks.Phase; h != nil {
			if err := h(r.p.req.JobID, string(next)); err != nil {
				return fmt.Errorf("phase hook: %w", err)
			}
		}
	}
	r.progress("phase " + string(next))
	return nil
}

// mutate journals the intended job-owned resource durably BEFORE running the mutation.
func (r *run) mutate(token string, fn func() error) error { return r.mutateWith(token, nil, fn) }

func (r *run) mutateWith(token string, upd func(*Lease), fn func() error) error {
	prev := r.lc.Lease()
	if token != "" || upd != nil {
		r.lc.UpdateLease(func(l *Lease) {
			if token != "" {
				l.addResource(token)
			}
			if upd != nil {
				upd(l)
			}
		})
	}
	attempted := false
	err := r.lc.RequireMutationLease(r.journal, func() error {
		attempted = true
		return fn()
	})
	if err != nil && !attempted {
		// The durable lease could not be written, so the mutation was never attempted: forget the
		// intended resource rather than leaving a phantom cleanup obligation.
		r.lc.UpdateLease(func(l *Lease) { *l = prev })
	}
	return err
}

// updateLease records a bookkeeping fact (PID, installed digest) and durably journals it.
func (r *run) updateLease(f func(*Lease)) error {
	return r.journal(r.lc.UpdateLease(f))
}

// command builds one bounded, validated command for the armed session.
func (r *run) command(name string) ([]byte, error) {
	c := Command{Schema: CommandSchema, SessionID: r.session, ArtifactSHA256: r.p.artifactSHA, Command: name}
	if name == "snapshot" || name == "report" {
		c.Baseline = r.p.wire
		c.ExpectedSignatureSHA256 = r.p.expected
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return nil, errors.New("lab command encoding failed")
	}
	limit := r.s.cfg.MaxCommandBytes
	if r.p.platform == PlatformIOSSimulator && limit > iosCommandInboxLimit {
		limit = iosCommandInboxLimit
	}
	if r.p.platform == PlatformAndroid && limit > 96<<10 {
		limit = 96 << 10 // adb/am argument size practicality
	}
	if int64(len(raw)) > limit {
		return nil, errors.New("lab command exceeds the bounded size")
	}
	if _, err := ValidateCommand(raw, r.session); err != nil {
		return nil, err
	}
	return raw, nil
}

var commandActions = map[string][]string{
	"snapshot":        {"snapshot"},
	"report":          {"report"},
	"startMonitoring": {"screenEvents", "integrityEvents"},
}

func (r *run) markIssued(name string) {
	for _, action := range commandActions[name] {
		r.issued[action] = true
	}
}

// send delivers a follow-up command to the already armed session. leased commands are covered by a
// fresh durable lease; restore-phase commands run under the pending lease already journaled.
func (r *run) send(ctx context.Context, name string, leased bool) error {
	raw, err := r.command(name)
	if err != nil {
		return err
	}
	r.markIssued(name)
	do := func() error { return r.drv.send(ctx, r, raw) }
	if leased {
		if r.p.platform == PlatformIOSSimulator {
			return r.mutateWith("command_inbox", nil, do)
		}
		return r.mutate("", do)
	}
	if r.p.platform == PlatformIOSSimulator && !r.lc.Lease().hasResource("command_inbox") {
		if err := r.updateLease(func(l *Lease) { l.addResource("command_inbox") }); err != nil {
			return err
		}
	}
	return do()
}

// refresh reads and validates the session file against the host-bound session, artifact, sequence,
// time window and the commands the host actually issued (rows for unrequested actions are spoofing).
func (r *run) refresh(ctx context.Context) (Rows, error) {
	raw, err := r.drv.read(ctx, r)
	if err != nil {
		return Rows{}, err
	}
	raw = trimPartialLine(raw)
	now := r.s.now()
	rows, err := ParseRows(bytes.NewReader(raw), r.session, r.p.artifactSHA, ParseOptions{
		MaxBytes: r.s.cfg.MaxEvidenceBytes, MaxLines: r.s.cfg.MaxLines,
		NotBefore: r.started.Add(-10 * time.Minute), NotAfter: now.Add(10 * time.Minute), // generous: device clocks may skew
	})
	if err != nil {
		return Rows{}, err
	}
	for _, e := range rows.Evidence {
		if !r.issued[e.Action] {
			return Rows{}, errors.New("lab evidence for an action the host never requested")
		}
	}
	r.rows = rows
	return rows, nil
}

// waitFor polls until cond holds, the lab reports an explicit error, or the bounded window ends.
func (r *run) waitFor(ctx context.Context, window time.Duration, cond func(Rows) bool) (Rows, bool, error) {
	deadline := time.Now().Add(window)
	for {
		rows, err := r.refresh(ctx)
		switch {
		case err == nil:
			if ce := rows.ControlError(); ce != nil {
				return rows, false, fmt.Errorf("lab reported error %q", ce.Kind)
			}
			if cond(rows) {
				return rows, true, nil
			}
		case errors.Is(err, errNoEvidenceYet):
		default:
			return rows, false, err
		}
		if !time.Now().Before(deadline) {
			return r.rows, false, nil
		}
		if err := sleepCtx(ctx, r.s.cfg.PollInterval); err != nil {
			return r.rows, false, err
		}
	}
}

func (r *run) execute(ctx context.Context, res Result) Result {
	res.Supported, res.SessionID = true, r.session
	var failure error
	if err := r.phase(PhasePreflight); err != nil {
		failure = err
	} else if err := r.phase(PhasePrepared); err != nil {
		failure = err
	}
	if failure == nil {
		failure = r.prepareAndAct(ctx)
	}
	if failure != nil && r.lc.Phase() != PhaseFailed && r.lc.Phase() != PhasePreflight {
		r.progress("run failed: " + r.s.sanitize(failure, r.p.dev.raw))
	}
	if r.lc.Phase() == PhasePreflight {
		// Nothing was mutated: no lease exists to restore.
		_ = r.lc.Transition(PhaseFailed)
		res.Outcome, res.Error, res.Restoration = OutcomeFailed, r.s.sanitize(failure, r.p.dev.raw), "complete"
		return res
	}
	// Restoration always runs, on a context detached from cancellation, under the pending lease.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 120*time.Second)
	defer cancel()
	problems, journalErr := r.restoreAll(rctx)
	res.Evidence = r.rows.Evidence
	res.DetachedDebugger, res.DetachedDebuggerObservedAt, res.DetachedDebuggerSource = r.detachedDebugger, r.detachedDebuggerAt, r.detachedDebuggerSource
	res.ActionSucceeded = failure == nil && r.actionOK
	res.DetectionObserved = detection(r.p.sc.ID, r.rows)
	switch {
	case len(problems) > 0 || journalErr != nil:
		res.Restoration = "pending"
		msgs := append([]string(nil), problems...)
		if failure != nil {
			msgs = append(msgs, "run failed: "+r.s.sanitize(failure, r.p.dev.raw))
		}
		if journalErr != nil {
			msgs = append(msgs, "cleanup journal update failed: "+r.s.sanitize(journalErr))
		}
		res.Error = r.s.clean(strings.Join(msgs, "; "), r.p.dev.raw)
		res.Outcome = OutcomeRestorationPending
		res.ActionSucceeded = false
		return res
	}
	res.Restoration = "complete"
	switch {
	case ctx.Err() != nil:
		res.Outcome, res.Error = OutcomeCancelled, "cancelled"
	case errors.Is(failure, errNoObservation):
		res.Outcome, res.Error = OutcomeNoObservation, r.s.sanitize(failure)
	case failure != nil:
		res.Outcome, res.Error = OutcomeFailed, r.s.sanitize(failure, r.p.dev.raw)
	case res.DetectionObserved:
		res.Outcome = OutcomeObserved
	default:
		res.Outcome = OutcomeNotObserved
	}
	return res
}

// prepareAndAct performs prepare, baseline capture, exactly one action and its bounded observation.
func (r *run) prepareAndAct(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := r.revalidate(ctx); err != nil {
		return err
	}
	if !r.p.orig.Present {
		r.progress("installing owned lab fixture")
		var digest string
		err := r.mutate("app_install", func() error {
			d, e := r.drv.install(ctx, r)
			digest = d
			return e
		})
		if err != nil {
			return err
		}
		if err := r.updateLease(func(l *Lease) { l.InstalledDigest = digest }); err != nil {
			return fmt.Errorf("journal installed digest: %w", err)
		}
	}
	// Prepare: arm one fresh session by launching with the baseline snapshot command.
	raw, err := r.command("snapshot")
	if err != nil {
		return err
	}
	r.markIssued("snapshot")
	if err := r.revalidateTarget(ctx); err != nil {
		return err
	}
	r.progress("launching owned lab and capturing baseline")
	var pid int
	if err := r.mutateWith("app_launch", func(l *Lease) { l.addResource("session_file") }, func() error {
		p, e := r.drv.launch(ctx, r, raw)
		pid = p
		return e
	}); err != nil {
		return err
	}
	r.pid = pid
	if err := r.updateLease(func(l *Lease) { l.PID = pid }); err != nil {
		return fmt.Errorf("journal process ID: %w", err)
	}
	if _, ok, err := r.waitFor(ctx, r.s.cfg.ObservationWindow, func(rw Rows) bool { _, f := rw.Find("snapshot"); return f }); err != nil {
		return err
	} else if !ok {
		return fmt.Errorf("baseline snapshot: %w", errNoObservation)
	}
	if err := r.phase(PhaseBaseline); err != nil {
		return err
	}
	if err := r.lc.BeginAction(); err != nil {
		return err
	}
	r.progress("performing the single scenario action")
	if err := r.scenarioAction(ctx); err != nil {
		return err
	}
	return r.phase(PhaseObserving)
}

func (r *run) scenarioAction(ctx context.Context) error {
	switch r.p.sc.ID {
	case ScenarioDebugger:
		return r.drv.debug(ctx, r)
	case ScenarioScreenCapture:
		return r.drv.capture(ctx, r)
	case ScenarioInstrumentation:
		return r.drv.instrument(ctx, r)
	}
	if err := r.send(ctx, "report", true); err != nil {
		return err
	}
	_, ok, err := r.waitFor(ctx, r.s.cfg.ObservationWindow, func(rw Rows) bool { _, f := rw.Find("report"); return f })
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("report: %w", errNoObservation)
	}
	r.actionOK = true
	return nil
}

// revalidate re-checks immutable input content and the original target state immediately before any mutation.
func (r *run) revalidate(ctx context.Context) error {
	if r.p.platform == PlatformAndroid {
		h, err := fileSHA256(r.p.inputPath)
		if err != nil || h != r.p.inputDigest {
			return errors.New("artifact content changed since preflight")
		}
	} else {
		h, err := fileSHA256(r.p.inputPath)
		if err != nil || h != r.p.inputDigest || h != r.p.artifactSHA {
			return errors.New("immutable iOS artifact content changed since preflight")
		}
		d, err := dirDigest(r.p.bundlePath)
		if err != nil || d != r.p.bundleDigest {
			return errors.New("app bundle changed since preflight")
		}
	}
	return r.revalidateTarget(ctx)
}

func (r *run) revalidateTarget(ctx context.Context) error {
	if r.lc.Lease().hasResource("app_launch") {
		return nil // our own launch changed the running state; only the pre-install state is compared
	}
	st, err := r.drv.state(ctx, r.p.dev, r.p.desc)
	if err != nil {
		return fmt.Errorf("target state re-check failed: %s", r.s.sanitize(err, r.p.dev.raw))
	}
	want := r.p.orig
	if r.lc.Lease().hasResource("app_install") {
		// Our own install legitimately changed the state: it must now be the exact artifact, not running.
		want = appState{Present: true}
		if r.p.platform == PlatformAndroid {
			want.Digest = r.p.artifactSHA
		}
	}
	if st != want {
		return errors.New("target state changed since preflight; refusing to mutate")
	}
	return nil
}

// restoreAll verifies debugger absence, ends the session, collects final evidence and restores
// device state. It returns unverified-restoration problems and any journal failure. No success without a verified restore.
func (r *run) restoreAll(ctx context.Context) ([]string, error) {
	if h := r.p.req.Hooks.Phase; h != nil {
		_ = h(r.p.req.JobID, string(PhaseRestoring))
	}
	if r.lc.Phase() != PhaseRestoring {
		if err := r.lc.Transition(PhaseRestoring); err != nil {
			return []string{"cannot enter restoring phase"}, nil
		}
	}
	r.progress("restoring original state")
	var problems []string
	lease := r.lc.Lease()
	if lease.hasResource("app_launch") {
		if r.detached {
			problems = append(problems, r.verifyDetached(ctx)...)
		}
		_ = r.send(ctx, "finish", false)
		_, _, _ = r.waitFor(ctx, 3*time.Second, func(rw Rows) bool { return rw.HasControl("finished") })
		_, _ = r.refresh(ctx) // final evidence while the session file still exists
	}
	updated, more := r.drv.restore(ctx, lease, r.p.dev, r.p.desc)
	problems = append(problems, more...)
	verified := len(problems) == 0
	updated.Error = ""
	if !verified {
		updated.Error = r.s.clean(strings.Join(problems, "; "), r.p.dev.raw)
	}
	r.lc.UpdateLease(func(l *Lease) { *l = updated })
	if err := r.lc.Restored(verified); err != nil {
		problems = append(problems, "restoration state machine rejected verification")
		return problems, nil
	}
	return problems, r.journal(r.lc.Lease())
}

// verifyDetached takes one post-detach snapshot and records the actual kit's clearance result.
func (r *run) verifyDetached(ctx context.Context) []string {
	if r.p.sc.ID == ScenarioDebugger {
		r.detachedDebugger = "unavailable"
	}
	before := 0
	for _, e := range r.rows.Evidence {
		if e.Action == "snapshot" {
			before++
		}
	}
	if err := r.send(ctx, "snapshot", false); err != nil {
		return nil
	}
	rows, ok, err := r.waitFor(ctx, r.s.cfg.ObservationWindow, func(rw Rows) bool {
		n := 0
		for _, e := range rw.Evidence {
			if e.Action == "snapshot" {
				n++
			}
		}
		return n > before
	})
	if err != nil || !ok {
		return nil // unobtainable: host-side detach checks still apply
	}
	var last Evidence
	for _, e := range rows.Evidence {
		if e.Action == "snapshot" {
			last = e
		}
	}
	if r.p.sc.ID == ScenarioDebugger && last.Source == "actual_kit_snapshot" {
		r.detachedDebuggerAt = last.ObservedAt.UTC().Format(time.RFC3339Nano)
		r.detachedDebuggerSource = last.Source
		r.detachedDebugger = "clear"
		for _, s := range last.Signals {
			if s.Type == "debuggerAttach" {
				r.detachedDebugger = "not_clear"
				return []string{"debugger attachment still observed after detach"}
			}
		}
		return nil
	}
	for _, s := range last.Signals {
		if s.Type == "instrumentation" && r.p.sc.ID == ScenarioInstrumentation {
			return []string{"instrumentation still observed after the client ended"}
		}
	}
	return nil
}

// Recover re-verifies and completes restoration for pending leases, for example after a crash,
// cancel or disconnect. Raw device identifiers are re-resolved through opaque handles. It returns
// the updated leases (already passed to hooks.Journal); leases that cannot be verified stay Pending.
func (s *Service) Recover(ctx context.Context, leases []Lease, hooks Hooks) ([]Lease, error) {
	var out []Lease
	var errs []string
	for _, l := range leases {
		if !l.Pending {
			continue
		}
		updated := l
		desc, found := s.descriptorFor(l.Platform, l.AppID)
		dev, derr := s.resolveDevice(ctx, l.DeviceHandle)
		switch {
		case !found:
			updated.Error = "lease target is not a reviewed owned lab"
		case derr != nil:
			updated.Error = "device unavailable for recovery: " + s.sanitize(derr)
		default:
			drv, err := s.driverFor(l.Platform)
			if err != nil {
				updated.Error = "no driver for lease platform"
				break
			}
			if hooks.Phase != nil {
				_ = hooks.Phase(l.JobID, string(PhaseRestoring))
			}
			rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 120*time.Second)
			u, problems := drv.restore(rctx, l, dev, desc)
			cancel()
			updated = u
			if len(problems) == 0 {
				updated.Pending, updated.Error = false, ""
			} else {
				updated.Pending, updated.Error = true, s.clean(strings.Join(problems, "; "), dev.raw)
			}
		}
		if updated.Error != "" {
			updated.Pending = true
		}
		if hooks.Journal != nil {
			if err := hooks.Journal(l.JobID, updated); err != nil {
				updated.Pending = true
				errs = append(errs, "journal "+l.JobID+": "+s.sanitize(err))
			}
		}
		out = append(out, updated)
	}
	if len(errs) > 0 {
		return out, errors.New(strings.Join(errs, "; "))
	}
	return out, nil
}

// interest lists the signal types a scenario is about. Checks reported as observed always count.
var interest = map[string][]string{
	ScenarioStockControl:    {"root", "jailbreak", "instrumentation", "debuggerAttach", "signatureMismatch", "emulator"},
	ScenarioEnvironment:     {"root", "jailbreak", "emulator"},
	ScenarioDebugger:        {"debuggerAttach"},
	ScenarioAlternateSign:   {"signatureMismatch"},
	ScenarioNativeLibrary:   nil,
	ScenarioBundledImage:    nil,
	ScenarioScreenCapture:   {"screenCaptureActive", "screenshotTaken", "externalDisplay"},
	ScenarioInstrumentation: {"instrumentation"},
}

// detection reports whether the ACTUAL kit rows contain the scenario's signals or an observed check. It is
// never inferred from tool stdout or from the success of the host action.
func detection(scenarioID string, rows Rows) bool {
	want := interest[scenarioID]
	for _, e := range rows.Evidence {
		for _, s := range e.Signals {
			for _, w := range want {
				if s.Type == w {
					return true
				}
			}
		}
		for _, c := range e.Checks {
			if c.Outcome == model.Observed {
				return true
			}
		}
	}
	return false
}

// freeLocalPort reserves an unused loopback TCP port number for a job-owned, no-rebind forward.
func freeLocalPort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, errors.New("no free local port")
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

// gatedClient runs one interactive debugger/instrument client whose stdin is held open until the actual
// kit observation arrives (or the bounded window ends), then closed with a quit sequence. The client
// output is returned for diagnostics only and is never evidence of detection.
func (r *run) gatedClient(ctx context.Context, token string, exe string, args []string, first, closing string, cond func(Rows) bool) (jobs.ProcessResult, bool, error) {
	window := r.s.cfg.ObservationWindow
	cctx, cancel := context.WithTimeout(ctx, window+40*time.Second)
	defer cancel()
	gate := newGatedInput(cctx, first, closing)
	defer gate.Release()
	type outcome struct {
		res jobs.ProcessResult
		err error
	}
	done := make(chan outcome, 1)
	if err := r.mutate(token, func() error {
		go func() {
			res, err := r.s.runTool(cctx, exe, args, gate, window+30*time.Second, 1<<20, nil)
			done <- outcome{res, err}
		}()
		return nil
	}); err != nil {
		return jobs.ProcessResult{}, false, err
	}
	r.detached = true
	_, ok, werr := r.waitFor(ctx, window, cond)
	gate.Release()
	var o outcome
	select {
	case o = <-done:
	case <-time.After(20 * time.Second):
		cancel()
		o = <-done
	}
	if werr != nil {
		return o.res, ok, werr
	}
	return o.res, ok, o.err
}
