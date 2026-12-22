package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/client"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/mcpgateway"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/runtimeinfo"
)

// ---- serve (default) ----

func (a *app) cmdServe(ctx context.Context, name string, args []string) error {
	fs := newFlagSet("serve", a)
	var ro runtimeOpts
	bindRuntime(fs, &ro, true)
	noOpen := fs.Bool("no-open", false, "do not open a browser")
	printURL := fs.Bool("print-bootstrap-url", false, "print the one-use login URL to stdout (sensitive; valid ~2 minutes, single use)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := needArgs(pos, 0, "mhk-bulwark [serve] [flags]"); err != nil {
		return err
	}
	if err := ro.resolve(a.getenv, true); err != nil {
		return err
	}
	l, err := a.link(ctx, &ro)
	if err != nil {
		return err
	}
	if l.owned == nil {
		// One shared service: never start a second owner. This process cannot
		// mint a login link for someone else's service.
		fmt.Fprintln(a.stderr, "a verified bulwark service is already running for this workspace; not starting another")
		if !*noOpen {
			if oerr := a.openURL(l.base + "/"); oerr != nil {
				fmt.Fprintf(a.stderr, "could not open the browser: %s\n", client.Redact(oerr.Error()))
			}
		}
		return a.finish(l, nil)
	}
	secret, _ := l.owned.takeBootstrapSecret()
	loginURL, uerr := runtimeinfo.BootstrapURL(l.base, secret)
	if uerr != nil {
		return a.finish(l, &client.ExitError{Code: client.ExitInternal, Err: uerr})
	}
	if *printURL {
		fmt.Fprintln(a.stdout, loginURL)
	}
	if !*noOpen {
		if oerr := a.openURL(loginURL); oerr != nil && !*printURL {
			return a.finish(l, client.Usage("could not open a browser (%s); set BROWSER or use --print-bootstrap-url", client.Redact(oerr.Error())))
		}
	} else if !*printURL {
		fmt.Fprintln(a.stderr, "warning: --no-open without --print-bootstrap-url leaves no way to log in")
	}
	a.log.Info("dashboard serving", "url", l.base+"/")
	var serveErr error
	select {
	case <-ctx.Done():
	case e, ok := <-l.owned.serveErr:
		if ok && e != nil {
			serveErr = &client.ExitError{Code: client.ExitInternal, Err: errors.New("http server failed")}
		}
	}
	return a.finish(l, serveErr)
}

// ---- mcp ----

func (a *app) cmdMCP(ctx context.Context, args []string) error {
	fs := newFlagSet("mcp", a)
	var ro runtimeOpts
	bindRuntime(fs, &ro, false) // no root/source policy flags for an agent-driven process
	source := fs.Bool("source", false, "expose source tools only if trusted service policy also allows agent source access")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := needArgs(pos, 0, "mhk-bulwark mcp [--source]"); err != nil {
		return err
	}
	return a.withLink(ctx, &ro, true, func(l *linked) error {
		gw, err := mcpgateway.New(ctx, mcpgateway.Options{Backend: l.cli, Version: version, Logger: a.log, Source: *source})
		if err != nil {
			return err
		}
		a.log.Info("mcp stdio session started", "tools", len(gw.ToolNames()))
		if err := gw.Run(ctx); err != nil && ctx.Err() == nil && !errors.Is(err, io.EOF) {
			return &client.ExitError{Code: client.ExitInternal, Err: fmt.Errorf("mcp session ended: %w", err)}
		}
		return nil
	})
}

// ---- doctor / catalog / tools ----

func (a *app) cmdDoctor(ctx context.Context, args []string) error {
	fs := newFlagSet("doctor", a)
	var ro runtimeOpts
	bindRuntime(fs, &ro, true)
	strict := fs.Bool("strict", false, "treat missing capabilities as failure too")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := needArgs(pos, 0, "mhk-bulwark doctor [--strict]"); err != nil {
		return err
	}
	return a.withLink(ctx, &ro, true, func(l *linked) error {
		caps, err := l.cli.Capabilities(ctx)
		if err != nil {
			return err
		}
		if err := a.printJSON(caps); err != nil {
			return err
		}
		worst := client.ExitOK
		for _, c := range caps.Capabilities {
			switch c.Status {
			case "ready", "unsupported":
			case "missing":
				if *strict {
					worst = client.ExitToolchain
				}
			default: // broken or unknown: never claim ready
				worst = client.ExitToolchain
			}
		}
		return exitWith(worst)
	})
}

func (a *app) cmdCatalog(ctx context.Context, args []string) error {
	fs := newFlagSet("catalog", a)
	var ro runtimeOpts
	bindRuntime(fs, &ro, true)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return client.Usage("usage: mhk-bulwark catalog [ID]")
	}
	return a.withLink(ctx, &ro, true, func(l *linked) error {
		if len(pos) == 1 {
			e, err := l.cli.CatalogEntry(ctx, pos[0])
			if err != nil {
				return err
			}
			return a.printJSON(e)
		}
		list, err := l.cli.Catalog(ctx)
		if err != nil {
			return err
		}
		return a.printJSON(list)
	})
}

// ---- artifacts & jobs ----

func looksLikePath(s string) bool {
	return strings.ContainsRune(s, '/') || strings.HasPrefix(s, ".") || strings.HasPrefix(s, "~")
}

// resolveArtifact turns an artifact ID into itself (after confirming it
// exists) or imports a path through the service's approved-root policy. The
// CLI never reads or uploads arbitrary local files itself.
func (a *app) resolveArtifact(ctx context.Context, cli *client.Client, arg string, selectedAPKs []string) (string, error) {
	if looksLikePath(arg) {
		if strings.HasPrefix(arg, "~") {
			return "", client.Usage("expand ~ in the path before passing it")
		}
		abs, err := filepath.Abs(arg)
		if err != nil {
			return "", client.Usage("invalid path")
		}
		art, err := cli.ImportArtifact(ctx, abs, selectedAPKs)
		if err != nil {
			return "", err
		}
		a.log.Info("artifact imported", "artifact_id", art.Identity.ID)
		return art.Identity.ID, nil
	}
	if len(selectedAPKs) != 0 {
		return "", client.Usage("--apk-member may only be used with a PATH; artifact selections are immutable")
	}
	if !client.ValidID(arg) {
		return "", client.Usage("not an artifact ID or path")
	}
	art, err := cli.Artifact(ctx, arg)
	if err != nil {
		return "", err
	}
	return art.Identity.ID, nil
}

type jobFlags struct {
	device, scenario, abi, backend, baseline, profile string
	wait                                              bool
	poll                                              time.Duration
	noPrompt                                          bool
}

func bindJob(fs *flag.FlagSet, j *jobFlags, op string) {
	fs.StringVar(&j.abi, "abi", "", "ABI")
	fs.StringVar(&j.backend, "backend", "", "analysis backend")
	fs.StringVar(&j.baseline, "baseline-artifact", "", "consumer baseline artifact ID")
	fs.StringVar(&j.profile, "profile", "", "default|strict")
	if op == "simulate" || op == "" {
		fs.StringVar(&j.device, "device", "", "opaque device handle")
		fs.StringVar(&j.scenario, "scenario", "", "lab scenario ID")
	}
	fs.BoolVar(&j.wait, "wait", true, "wait for a terminal state (an owned headless service always waits)")
	fs.DurationVar(&j.poll, "poll", time.Second, "poll interval while waiting")
	fs.BoolVar(&j.noPrompt, "no-prompt", false, "never offer interactive operator approval")
}

func (a *app) cmdRunJob(ctx context.Context, op string, args []string) error {
	fs := newFlagSet(op, a)
	var ro runtimeOpts
	var jf jobFlags
	bindRuntime(fs, &ro, true)
	bindJob(fs, &jf, op)
	var apkMembers, compareAPKMembers multiFlag
	fs.Var(&apkMembers, "apk-member", "exact APK member path for primary PATH import (repeatable)")
	if op == "diff" {
		fs.Var(&compareAPKMembers, "compare-apk-member", "exact APK member path for comparison PATH import (repeatable)")
	}
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	want := 1
	usage := "mhk-bulwark " + op + " ARTIFACT"
	if op == "diff" {
		want, usage = 2, "mhk-bulwark diff ARTIFACT COMPARE"
	}
	if err := needArgs(pos, want, usage); err != nil {
		return err
	}
	return a.withLink(ctx, &ro, true, func(l *linked) error {
		req := model.JobRequest{Operation: model.Operation(op), DeviceID: jf.device, ScenarioID: jf.scenario,
			Options: model.AnalysisOptions{ABI: jf.abi, Backend: jf.backend, BaselineArtifactID: jf.baseline, Profile: jf.profile}}
		var err error
		if req.ArtifactID, err = a.resolveArtifact(ctx, l.cli, pos[0], apkMembers); err != nil {
			return err
		}
		if op == "diff" {
			if req.CompareArtifactID, err = a.resolveArtifact(ctx, l.cli, pos[1], compareAPKMembers); err != nil {
				return err
			}
		}
		job, err := l.cli.SubmitJob(ctx, req)
		if err != nil {
			return err
		}
		return a.settle(ctx, l, job, jf)
	})
}

// settle drives a submitted/fetched job to its honest outcome. A job needing
// consent keeps its ID and is never reported as complete; an owned headless
// service waits because its jobs cannot outlive the process.
func (a *app) settle(ctx context.Context, l *linked, job model.Job, jf jobFlags) error {
	if job.State == model.WaitingForConsent && l.owned != nil && !jf.noPrompt && isTTY(a.stdin) && isTTY(os.Stderr) {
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
	}
	if job.State != model.WaitingForConsent && !client.Terminal(job.State) && (jf.wait || l.owned != nil) {
		var err error
		if job, err = l.cli.WaitJob(ctx, job.ID, jf.poll); err != nil {
			return err
		}
	}
	return a.reportJob(job)
}

func (a *app) reportJob(job model.Job) error {
	v := mcpgateway.View(job)
	if err := a.printJSON(v); err != nil {
		return err
	}
	switch {
	case job.State == model.WaitingForConsent:
		fmt.Fprintf(a.stderr, "job %s is waiting_for_consent: an operator must review and approve it (dashboard, or `mhk-bulwark approve %s` in the terminal that owns the service). Nothing was executed.\n", job.ID, job.ID)
		return exitWith(client.ExitRefused)
	case v.Terminal:
		return exitWith(client.JobExit(job))
	default:
		return nil // accepted; poll with `job status`
	}
}

func (a *app) cmdJob(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return client.Usage("usage: mhk-bulwark job submit|list|status|cancel|report|findings|artifacts|read|search")
	}
	sub, rest := args[0], args[1:]
	fs := newFlagSet("job "+sub, a)
	var ro runtimeOpts
	var jf jobFlags
	bindRuntime(fs, &ro, true)
	var (
		cursor, query, opName, artifact, compare string
		limit, startLine, maxLines               int
	)
	var apkMembers, compareAPKMembers multiFlag
	switch sub {
	case "submit":
		fs.StringVar(&opName, "op", "", "detect|decompile|simulate|diff")
		fs.StringVar(&artifact, "artifact", "", "artifact ID or approved-root path")
		fs.StringVar(&compare, "compare", "", "comparison artifact (diff)")
		bindJob(fs, &jf, "")
		fs.Var(&apkMembers, "apk-member", "exact APK member path for primary PATH import (repeatable)")
		fs.Var(&compareAPKMembers, "compare-apk-member", "exact APK member path for comparison PATH import (diff only)")
		jf.wait = false
	case "list", "findings", "artifacts":
		fs.StringVar(&cursor, "cursor", "", "page cursor")
		fs.IntVar(&limit, "limit", 0, "page size (1-200)")
	case "status", "cancel":
		fs.BoolVar(&jf.wait, "wait", false, "wait for terminal state")
		fs.DurationVar(&jf.poll, "poll", time.Second, "poll interval")
	case "read":
		fs.IntVar(&startLine, "start-line", 0, "first line")
		fs.IntVar(&maxLines, "max-lines", 0, "line count (max 200)")
	case "search":
		fs.StringVar(&query, "query", "", "literal search text")
		fs.StringVar(&cursor, "cursor", "", "page cursor")
		fs.IntVar(&limit, "limit", 0, "result limit (1-200)")
	case "report":
	default:
		return client.Usage("unknown job subcommand %q", sub)
	}
	pos, err := parse(fs, rest)
	if err != nil {
		return err
	}
	if sub == "list" || sub == "submit" {
		err = needArgs(pos, 0, "mhk-bulwark job "+sub+" [flags]")
	} else {
		err = needArgs(pos, 1, "mhk-bulwark job "+sub+" ID [flags]")
	}
	if err != nil {
		return err
	}
	return a.withLink(ctx, &ro, true, func(l *linked) error {
		c := l.cli
		switch sub {
		case "submit":
			req := model.JobRequest{Operation: model.Operation(opName), DeviceID: jf.device, ScenarioID: jf.scenario,
				Options: model.AnalysisOptions{ABI: jf.abi, Backend: jf.backend, BaselineArtifactID: jf.baseline, Profile: jf.profile}}
			var err error
			if len(apkMembers) > 0 && artifact == "" {
				return client.Usage("--apk-member requires a primary artifact PATH import")
			}
			if len(compareAPKMembers) > 0 && (opName != "diff" || compare == "") {
				return client.Usage("--compare-apk-member requires a diff comparison PATH import")
			}
			if artifact != "" {
				if req.ArtifactID, err = a.resolveArtifact(ctx, c, artifact, apkMembers); err != nil {
					return err
				}
			}
			if compare != "" {
				if req.CompareArtifactID, err = a.resolveArtifact(ctx, c, compare, compareAPKMembers); err != nil {
					return err
				}
			}
			job, err := c.SubmitJob(ctx, req)
			if err != nil {
				return err
			}
			return a.settle(ctx, l, job, jf)
		case "list":
			p, err := c.Jobs(ctx, cursor, limit)
			if err != nil {
				return err
			}
			return a.printJSON(p)
		case "status", "cancel":
			var job model.Job
			var err error
			if sub == "cancel" {
				job, err = c.Cancel(ctx, pos[0])
			} else {
				job, err = c.Job(ctx, pos[0])
			}
			if err != nil {
				return err
			}
			if jf.wait && !client.Terminal(job.State) && job.State != model.WaitingForConsent {
				if job, err = c.WaitJob(ctx, job.ID, jf.poll); err != nil {
					return err
				}
			}
			if sub == "cancel" && !client.Terminal(job.State) {
				fmt.Fprintln(a.stderr, "cancellation requested; the job may remain cancelling/restoring. Poll `job status` for the authoritative state.")
				return a.printJSON(mcpgateway.View(job))
			}
			return a.reportJob(job)
		case "report":
			r, err := c.Report(ctx, pos[0])
			if err != nil {
				return err
			}
			return a.printJSON(r)
		case "findings":
			p, err := c.Findings(ctx, pos[0], cursor, limit)
			if err != nil {
				return err
			}
			return a.printJSON(p)
		case "artifacts":
			p, err := c.JobArtifacts(ctx, pos[0], cursor, limit)
			if err != nil {
				return err
			}
			return a.printJSON(p)
		case "read":
			s, err := c.ReadFile(ctx, pos[0], startLine, maxLines)
			if err != nil {
				return err
			}
			return a.printJSON(s)
		case "search":
			p, err := c.SearchFiles(ctx, client.SearchRequest{JobID: pos[0], Query: query, Limit: limit, Cursor: cursor})
			if err != nil {
				return err
			}
			return a.printJSON(p)
		}
		return client.Usage("unknown job subcommand")
	})
}

// ---- baseline / export ----

func (a *app) cmdBaseline(ctx context.Context, args []string) error {
	return a.rawExport(ctx, "baseline", args)
}

func (a *app) cmdExport(ctx context.Context, args []string) error {
	return a.rawExport(ctx, "export", args)
}

func (a *app) rawExport(ctx context.Context, name string, args []string) error {
	fs := newFlagSet(name, a)
	var ro runtimeOpts
	bindRuntime(fs, &ro, true)
	out := fs.String("out", "", "write to this new file (mode 0600, never overwritten) instead of stdout")
	format := fs.String("format", "json", "json|sarif|markdown (export only)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := needArgs(pos, 1, "mhk-bulwark "+name+" JOB [flags]"); err != nil {
		return err
	}
	return a.withLink(ctx, &ro, true, func(l *linked) error {
		var b []byte
		var err error
		if name == "baseline" {
			b, err = l.cli.Baseline(ctx, pos[0])
		} else {
			b, err = l.cli.ReportFormat(ctx, pos[0], *format)
		}
		if err != nil {
			return err
		}
		if *out != "" {
			return writeNewFile(*out, b)
		}
		_, err = a.stdout.Write(b)
		return err
	})
}
