package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/client"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

// Operator actions (consent, tool install, cleanup) are only possible in the
// process that OWNS the service: it alone holds the one-use bootstrap secret.
// Each action additionally requires an interactive terminal and a typed
// confirmation phrase naming the exact job/tool/plan. There is no --yes flag.
// This is a deliberate-action gate, not proof that a human typed it: a process
// controlling the same OS account can drive a terminal.

func (a *app) prompt(r *bufio.Reader, msg string) (string, error) {
	fmt.Fprint(a.stderr, msg)
	line, err := r.ReadString('\n')
	if err != nil && line == "" {
		return "", client.Refusal("no input available for human approval")
	}
	return strings.TrimSpace(line), nil
}

// requireOperatorTerminal returns a refusal (exit 5) when human approval is
// unavailable. Unavailable approval is never a silent no-op success.
func (a *app) requireOperatorTerminal(l *linked, what string) error {
	if l.owned == nil {
		return client.Refusal("%s needs explicit human approval in the operator dashboard of the running service; the CLI cannot approve against an existing service", what)
	}
	if !isTTY(a.stdin) || !isTTY(os.Stderr) {
		return client.Refusal("%s needs an interactive terminal for explicit human review; none is available", what)
	}
	return nil
}

type consentTarget struct {
	AppID, SHA256, VariantSHA256, Signing string
	SelectedAPKs                          []string
}

func (t consentTarget) unavailable() bool { return t.Signing == "" }

// targetOf reads the canonical signer binding published by the service in
// identity.signing.identity. It intentionally does not derive a fallback.
func targetOf(art model.Artifact) (consentTarget, error) {
	if art.Identity.AppID == "" || len(art.Identity.SHA256) != 64 {
		return consentTarget{}, &client.ExitError{Code: client.ExitArtifact, Err: errors.New("artifact has no verified app ID or hash; refusing to mint consent")}
	}
	t := consentTarget{AppID: art.Identity.AppID, SHA256: art.Identity.SHA256, VariantSHA256: art.Identity.VariantSHA256, SelectedAPKs: append([]string(nil), art.SelectedAPKs...)}
	if s := art.Identity.Signing; s != nil {
		t.Signing = s.Identity
	}
	return t, nil
}

func actionFor(req model.JobRequest) string {
	if req.Operation == model.Simulate {
		return "simulate:" + req.ScenarioID
	}
	return string(req.Operation)
}

func (a *app) describeTarget(label string, art model.Artifact, t consentTarget) {
	sig := t.Signing
	if t.unavailable() {
		sig = "UNAVAILABLE (needs explicit acknowledgement)"
	}
	fmt.Fprintf(a.stderr, "  %s %s\n    app_id=%s platform=%s version=%s\n    sha256=%s variant_sha256=%s\n    selected_apks=%q\n    signer=%s\n",
		label, art.Identity.ID, t.AppID, art.Identity.Platform, art.Identity.Version, t.SHA256, t.VariantSHA256, t.SelectedAPKs, sig)
}

// approveInteractive reviews a waiting job and, only after explicit typed
// confirmation, mints the scoped operator consent that resumes the SAME job.
func (a *app) approveInteractive(ctx context.Context, l *linked, job model.Job) (bool, error) {
	if err := a.requireOperatorTerminal(l, "approving job "+job.ID); err != nil {
		return false, err
	}
	if job.State != model.WaitingForConsent {
		return false, client.Usage("job %s is %s, not waiting_for_consent", job.ID, job.State)
	}
	req := job.Request
	primary, err := l.cli.Artifact(ctx, req.ArtifactID)
	if err != nil {
		return false, err
	}
	pt, err := targetOf(primary)
	if err != nil {
		return false, err
	}
	device := ""
	fmt.Fprintf(a.stderr, "\nOPERATOR REVIEW — job %s\n  operation=%s action=%s\n", job.ID, req.Operation, actionFor(req))
	if req.Operation == model.Simulate {
		// Preflight is a POST the agent role may not call; the owning process
		// uses its operator session (no consent is minted by this call).
		opc, err := l.owned.operatorClient(ctx)
		if err != nil {
			return false, err
		}
		pf, err := opc.Preflight(ctx, client.PreflightRequest{ArtifactID: req.ArtifactID, DeviceID: req.DeviceID, ScenarioID: req.ScenarioID})
		if err != nil {
			return false, err
		}
		if !pf.Ready {
			for _, c := range pf.Checks {
				fmt.Fprintf(a.stderr, "  preflight %s: %s (%s)\n", c.ID, c.Outcome, client.Redact(c.Reason))
			}
			return false, &client.ExitError{Code: client.ExitToolchain, Err: errors.New("lab preflight is not ready; nothing approved")}
		}
		pt = consentTarget{AppID: pf.Target.AppID, SHA256: pf.Target.ArtifactSHA256, VariantSHA256: pf.Target.VariantSHA256, SelectedAPKs: append([]string(nil), pf.Target.SelectedAPKs...), Signing: pf.Target.SigningIdentity}
		if pt.AppID == "" || len(pt.SHA256) != 64 || pt.SHA256 != primary.Identity.SHA256 || pt.VariantSHA256 != primary.Identity.VariantSHA256 || !reflect.DeepEqual(pt.SelectedAPKs, primary.SelectedAPKs) {
			return false, &client.ExitError{Code: client.ExitArtifact, Err: errors.New("preflight target does not match the stored artifact selection; refusing to mint consent")}
		}
		device = req.DeviceID
		fmt.Fprintf(a.stderr, "  device=%s\n  restoration plan: %s\n", device, client.Redact(pf.RestorationPlan))
	}
	a.describeTarget("artifact", primary, pt)
	targets := []consentTarget{pt}
	var cmp model.Artifact
	var ct consentTarget
	if req.Operation == model.Diff {
		if cmp, err = l.cli.Artifact(ctx, req.CompareArtifactID); err != nil {
			return false, err
		}
		if ct, err = targetOf(cmp); err != nil {
			return false, err
		}
		a.describeTarget("compare ", cmp, ct)
		targets = append(targets, ct)
	}
	const uses = 1
	expires := time.Now().UTC().Add(15 * time.Minute).Truncate(time.Second)
	fmt.Fprintf(a.stderr, "  grant: %d use(s), expires %s\n\n", uses, expires.Format(time.RFC3339))
	rd := bufio.NewReader(a.stdin)
	ack := map[string]bool{}
	for _, t := range targets {
		if !t.unavailable() {
			continue
		}
		want := "acknowledge unavailable signer " + t.SHA256[:12]
		got, err := a.prompt(rd, fmt.Sprintf("Signer identity is unavailable for %s. Type %q to accept, anything else declines: ", t.SHA256[:12], want))
		if err != nil {
			return false, err
		}
		if got != want {
			fmt.Fprintln(a.stderr, "not approved; the job stays waiting_for_consent")
			return false, nil
		}
		ack[t.SHA256] = true
	}
	phrase := "approve " + job.ID
	got, err := a.prompt(rd, fmt.Sprintf("Type %q to grant exactly the scope above, anything else declines: ", phrase))
	if err != nil {
		return false, err
	}
	if got != phrase {
		fmt.Fprintln(a.stderr, "not approved; the job stays waiting_for_consent")
		return false, nil
	}
	op, err := l.owned.operatorClient(ctx)
	if err != nil {
		return false, err
	}
	mk := func(t consentTarget, dev, jobID, cmpID string) client.ConsentRequest {
		return client.ConsentRequest{
			AppID: t.AppID, ArtifactSHA256: t.SHA256, VariantSHA256: t.VariantSHA256, SigningIdentity: t.Signing,
			SignerUnavailableAcknowledged: t.unavailable() && ack[t.SHA256],
			DeviceID:                      dev, Actions: []string{actionFor(req)}, ExpiresAt: expires, UsesRemaining: uses,
			JobID: jobID, CompareConsentID: cmpID,
		}
	}
	cmpID := ""
	if req.Operation == model.Diff {
		// Both artifacts are authorised separately: the comparison grant is
		// minted first (no job), then the primary grant resumes the job.
		c2, err := op.CreateConsent(ctx, mk(ct, "", "", ""))
		if err != nil {
			return false, err
		}
		cmpID = c2.ID
	}
	if _, err := op.CreateConsent(ctx, mk(pt, device, job.ID, cmpID)); err != nil {
		return false, err
	}
	return true, nil
}

func (a *app) cmdApprove(ctx context.Context, args []string) error {
	fs := newFlagSet("approve", a)
	var ro runtimeOpts
	bindRuntime(fs, &ro, true)
	var jf jobFlags
	fs.BoolVar(&jf.wait, "wait", true, "wait for the resumed job")
	fs.DurationVar(&jf.poll, "poll", time.Second, "poll interval")
	open := fs.Bool("open", false, "when a service already runs, open its dashboard for approval")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := needArgs(pos, 1, "mhk-bulwark approve JOB [--open]"); err != nil {
		return err
	}
	return a.withLink(ctx, &ro, true, func(l *linked) error {
		job, err := l.cli.Job(ctx, pos[0])
		if err != nil {
			return err
		}
		if l.owned == nil && *open {
			if oerr := a.openURL(l.base + "/"); oerr != nil {
				fmt.Fprintf(a.stderr, "could not open the browser: %s\n", client.Redact(oerr.Error()))
			}
		}
		approved, err := a.approveInteractive(ctx, l, job)
		if err != nil {
			return err
		}
		if !approved {
			return a.reportJob(job)
		}
		if job, err = l.cli.Job(ctx, job.ID); err != nil {
			return err
		}
		return a.settle(ctx, l, job, jf)
	})
}

// ---- tools ----

func (a *app) cmdTools(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return client.Usage("usage: mhk-bulwark tools plan|list|install NAME")
	}
	sub, rest := args[0], args[1:]
	fs := newFlagSet("tools "+sub, a)
	var ro runtimeOpts
	bindRuntime(fs, &ro, true)
	var open *bool
	if sub == "install" {
		open = fs.Bool("open", false, "when a service already runs, open its dashboard for approval")
	}
	pos, err := parse(fs, rest)
	if err != nil {
		return err
	}
	switch sub {
	case "list":
		err = needArgs(pos, 0, "mhk-bulwark tools list")
	case "plan", "install":
		err = needArgs(pos, 1, "mhk-bulwark tools "+sub+" NAME")
	default:
		err = client.Usage("unknown tools subcommand %q", sub)
	}
	if err != nil {
		return err
	}
	return a.withLink(ctx, &ro, true, func(l *linked) error {
		switch sub {
		case "list":
			caps, err := l.cli.Capabilities(ctx)
			if err != nil {
				return err
			}
			return a.printJSON(caps.Capabilities)
		case "plan":
			p, err := l.cli.ToolPlan(ctx, pos[0])
			if err != nil {
				return err
			}
			return a.printJSON(p)
		default:
			return a.installTool(ctx, l, pos[0], open != nil && *open)
		}
	})
}

func (a *app) installTool(ctx context.Context, l *linked, name string, open bool) error {
	plan, err := l.cli.ToolPlan(ctx, name)
	if err != nil {
		return err
	}
	if !plan.Installable {
		return &client.ExitError{Code: client.ExitToolchain, Err: fmt.Errorf("tool %s is not installable on this host: %s", name, strings.Join(plan.Limitations, "; "))}
	}
	if l.owned == nil && open {
		if oerr := a.openURL(l.base + "/"); oerr != nil {
			fmt.Fprintf(a.stderr, "could not open the browser: %s\n", client.Redact(oerr.Error()))
		}
	}
	if err := a.requireOperatorTerminal(l, "installing "+name); err != nil {
		return err
	}
	fmt.Fprintf(a.stderr, "\nOPERATOR REVIEW — install %s\n  version=%s revision=%s\n  source=%s\n  source_sha256=%s\n  license=%s\n  destination=%s\n  prerequisites=%s\n",
		plan.Tool, plan.Version, plan.Revision, plan.SourceURL, plan.SourceSHA256, plan.License, plan.Destination, strings.Join(plan.Prerequisites, "; "))
	for _, d := range plan.Dependencies {
		fmt.Fprintf(a.stderr, "  dependency %s revision=%s source=%s sha256=%s license=%s\n", d.Name, d.Revision, d.Source, d.SHA256, d.License)
	}
	for _, lim := range plan.Limitations {
		fmt.Fprintf(a.stderr, "  limitation: %s\n", lim)
	}
	phrase := fmt.Sprintf("install %s %s", plan.Tool, plan.Version)
	got, err := a.prompt(bufio.NewReader(a.stdin), fmt.Sprintf("\nType %q to approve exactly this plan, anything else declines: ", phrase))
	if err != nil {
		return err
	}
	if got != phrase {
		return client.Refusal("installation of %s was not approved", name)
	}
	// The plan must be unchanged since the human reviewed it.
	again, err := l.cli.ToolPlan(ctx, name)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(plan, again) {
		return client.Refusal("the install plan for %s changed after review; nothing installed", name)
	}
	op, err := l.owned.operatorClient(ctx)
	if err != nil {
		return err
	}
	inst, err := op.InstallTool(ctx, name)
	if err != nil {
		return err
	}
	for !inst.Terminal() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
		if inst, err = l.cli.Installation(ctx, inst.ID); err != nil {
			return err
		}
	}
	// "Installed" is only claimed when doctor/capabilities say ready.
	ready, status := false, "unknown"
	if caps, cerr := l.cli.Capabilities(ctx); cerr == nil {
		for _, c := range caps.Capabilities {
			if c.ID == name {
				status = c.Status
				ready = c.Status == "ready"
			}
		}
	}
	if err := a.printJSON(map[string]any{"installation": inst, "capability_status": status, "ready": ready}); err != nil {
		return err
	}
	if inst.State == client.InstallSucceeded && ready {
		return nil
	}
	if inst.State == client.InstallSucceeded {
		fmt.Fprintln(a.stderr, "installation reported success but capabilities do not report the tool ready; not claiming it is installed")
	}
	return exitWith(client.ExitToolchain)
}

// ---- cleanup ----

func (a *app) cmdCleanup(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return client.Usage("usage: mhk-bulwark cleanup preview|apply")
	}
	sub, rest := args[0], args[1:]
	if sub != "preview" && sub != "apply" {
		return client.Usage("unknown cleanup subcommand %q", sub)
	}
	fs := newFlagSet("cleanup "+sub, a)
	var ro runtimeOpts
	bindRuntime(fs, &ro, true)
	pos, err := parse(fs, rest)
	if err != nil {
		return err
	}
	if err := needArgs(pos, 0, "mhk-bulwark cleanup "+sub); err != nil {
		return err
	}
	return a.withLink(ctx, &ro, true, func(l *linked) error {
		if err := a.requireOperatorTerminal(l, "cleanup "+sub); err != nil {
			return err
		}
		op, err := l.owned.operatorClient(ctx)
		if err != nil {
			return err
		}
		pv, err := op.CleanupPreview(ctx)
		if err != nil {
			return err
		}
		if sub == "preview" {
			return a.printJSON(pv)
		}
		fmt.Fprintf(a.stderr, "\nCLEANUP PLAN %s: %d item(s), %d eligible bytes\n", pv.PlanID, len(pv.Items), pv.EligibleBytes)
		for _, it := range pv.Items {
			status := "protected"
			if it.Eligible {
				status = "eligible"
			}
			fmt.Fprintf(a.stderr, "  %s %s %d bytes [%s] (%s)\n", it.Kind, it.ID, it.Bytes, status, it.Reason)
		}
		eligible := false
		for _, it := range pv.Items {
			eligible = eligible || it.Eligible
		}
		if !eligible {
			return nil
		}
		phrase := "apply " + pv.PlanID
		got, err := a.prompt(bufio.NewReader(a.stdin), fmt.Sprintf("Type %q to delete exactly these items, anything else declines: ", phrase))
		if err != nil {
			return err
		}
		if got != phrase {
			return client.Refusal("cleanup was not approved")
		}
		res, err := op.CleanupApply(ctx, pv.PlanID)
		if err != nil {
			return err
		}
		return a.printJSON(res)
	})
}
