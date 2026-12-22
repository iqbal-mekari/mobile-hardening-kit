// Command mhk-bulwark is the Bulwark workbench executable.
//
//	mhk-bulwark                    start the local UI (loopback server + embedded dashboard) and open the browser
//	mhk-bulwark mcp                MCP over stdio (stdout carries protocol frames only)
//	mhk-bulwark <command> ...      headless commands against the one shared service
//
// Exit codes: 0 ok, 1 policy failed, 2 usage/config, 3 artifact, 4 toolchain/
// analysis, 5 authorization refusal or pending approval, 10 internal.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/client"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/runtimeinfo"
)

// version is overridable at link time.
var version = "dev"

func osPID() int { return os.Getpid() }

type app struct {
	stdin   *os.File
	stdout  io.Writer
	stderr  io.Writer
	getenv  func(string) string
	log     *slog.Logger
	probe   runtimeinfo.Probe // nil = real authenticated health
	openURL func(string) error
}

func newApp(stdin *os.File, stdout, stderr io.Writer, getenv func(string) string) *app {
	a := &app{stdin: stdin, stdout: stdout, stderr: stderr, getenv: getenv}
	a.log = slog.New(slog.NewTextHandler(&client.RedactWriter{W: stderr}, &slog.HandlerOptions{Level: slog.LevelInfo}))
	a.openURL = func(u string) error { return openBrowser(getenv, u) }
	return a
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	a := newApp(os.Stdin, os.Stdout, os.Stderr, os.Getenv)
	code := a.run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

const usageText = `usage: mhk-bulwark [--workspace DIR] [command]

Owner startup policy may also use --lab-config ABSOLUTE_JSON_FILE; it is not
available to MCP or existing-service clients.

  (no command)            start the local UI and open the browser
  serve                   same as no command; --no-open, --print-bootstrap-url
  mcp [--source]          MCP stdio server (restricted agent surface)
  doctor [--strict]       capability status (never installs)
  detect|decompile ARTIFACT       run a job (ARTIFACT is an ID or approved-root path)
  simulate ARTIFACT --device ID --scenario ID
  diff ARTIFACT COMPARE
    PATH imports: repeat --apk-member for primary and --compare-apk-member for comparison
  baseline JOB [--out FILE]       consumer baseline JSON from a finished job
  export JOB [--format json|sarif|markdown] [--out FILE]
  job submit --apk-member PATH [--compare-apk-member PATH]
  job submit|list|status|cancel|report|findings|artifacts|read|search
  approve JOB             operator review + consent (own-service terminal only)
  catalog [ID]
  tools plan|list|install NAME
  cleanup preview|apply
`

func (a *app) run(ctx context.Context, args []string) int {
	err := a.dispatch(ctx, args)
	if err == nil {
		return client.ExitOK
	}
	if errors.Is(err, errHelp) {
		return client.ExitOK
	}
	var ee *client.ExitError
	code := client.ExitCode(err)
	if errors.As(err, &ee) && errors.Is(ee.Err, errSilentExit) {
		return code
	}
	fmt.Fprintf(a.stderr, "mhk-bulwark: %s\n", client.Redact(err.Error()))
	return code
}

// errSilentExit lets a command have already printed its structured result
// and just set the exit code.
var errSilentExit = errors.New("exit")

func exitWith(code int) error {
	if code == client.ExitOK {
		return nil
	}
	return &client.ExitError{Code: code, Err: errSilentExit}
}

func (a *app) dispatch(ctx context.Context, args []string) error {
	// A global --workspace before the command is handled by each command's own
	// flag set; here we only route on the first non-flag token.
	cmd, rest := "", args
	if len(args) > 0 && len(args[0]) > 0 && args[0][0] != '-' {
		cmd, rest = args[0], args[1:]
	}
	switch cmd {
	case "", "serve":
		return a.cmdServe(ctx, cmd, rest)
	case "mcp":
		return a.cmdMCP(ctx, rest)
	case "doctor":
		return a.cmdDoctor(ctx, rest)
	case "detect", "decompile":
		return a.cmdRunJob(ctx, cmd, rest)
	case "simulate":
		return a.cmdRunJob(ctx, "simulate", rest)
	case "diff":
		return a.cmdRunJob(ctx, "diff", rest)
	case "baseline":
		return a.cmdBaseline(ctx, rest)
	case "export":
		return a.cmdExport(ctx, rest)
	case "job":
		return a.cmdJob(ctx, rest)
	case "approve":
		return a.cmdApprove(ctx, rest)
	case "catalog":
		return a.cmdCatalog(ctx, rest)
	case "tools":
		return a.cmdTools(ctx, rest)
	case "cleanup":
		return a.cmdCleanup(ctx, rest)
	case "help", "-h", "--help":
		fmt.Fprint(a.stderr, usageText)
		return nil
	default:
		fmt.Fprint(a.stderr, usageText)
		return client.Usage("unknown command %q", cmd)
	}
}
