package mcpgateway

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/client"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

// fake embeds Backend so any method a test does not exercise panics loudly
// instead of silently succeeding.
type fake struct {
	Backend
	session   client.Session
	sessErr   error
	submitted []model.JobRequest
	imports   []string
	job       model.Job
	events    []model.JobEvent
}

func (f *fake) Session(context.Context) (client.Session, error) { return f.session, f.sessErr }
func (f *fake) SubmitJob(_ context.Context, r model.JobRequest) (model.Job, error) {
	f.submitted = append(f.submitted, r)
	return f.job, nil
}
func (f *fake) ImportArtifact(_ context.Context, p string, _ []string) (model.Artifact, error) {
	f.imports = append(f.imports, p)
	return model.Artifact{}, nil
}
func (f *fake) Events(context.Context, string, uint64, int, time.Duration) ([]model.JobEvent, error) {
	return f.events, nil
}

func agent(source bool) client.Session {
	return client.Session{Authenticated: true, Role: "agent", SourceAccess: source}
}

func job(state model.JobState) model.Job {
	return model.Job{Schema: model.JobSchema, ID: "j1", State: state, Request: model.JobRequest{Operation: model.Detect, ArtifactID: "a1"}}
}

func TestGatewayRefusesNonAgentPrincipals(t *testing.T) {
	for name, f := range map[string]*fake{
		"operator":      {session: client.Session{Authenticated: true, Role: "operator", SourceAccess: true}},
		"unauthed":      {session: client.Session{}},
		"session error": {sessErr: errors.New("down")},
	} {
		if _, err := New(context.Background(), Options{Backend: f}); err == nil {
			t.Errorf("%s: gateway started", name)
		}
	}
}

func TestSourceToolsNeedBothOperatorRequestAndTrustedPolicy(t *testing.T) {
	source := []string{"list_generated_files", "read_source", "search_source"}
	has := func(g *Gateway, n string) bool {
		for _, x := range g.ToolNames() {
			if x == n {
				return true
			}
		}
		return false
	}
	cases := []struct {
		requested, policy, want bool
	}{{false, false, false}, {false, true, false}, {true, false, false}, {true, true, true}}
	for _, c := range cases {
		g, err := New(context.Background(), Options{Backend: &fake{session: agent(c.policy)}, Source: c.requested})
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range source {
			if has(g, n) != c.want {
				t.Errorf("requested=%v policy=%v tool %s exposed=%v", c.requested, c.policy, n, has(g, n))
			}
		}
	}
}

func TestSurfaceHasNoApprovalInstallOrArbitraryAccessCapability(t *testing.T) {
	g, err := New(context.Background(), Options{Backend: &fake{session: agent(true)}, Source: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range g.ToolNames() {
		for _, bad := range []string{"approve", "consent", "install", "cleanup", "bootstrap", "exec", "command", "shell", "root", "policy", "read_file", "download", "fetch"} {
			if strings.Contains(n, bad) {
				t.Errorf("forbidden capability exposed: %s", n)
			}
		}
	}
	// The narrow Backend interface cannot even name operator operations.
	bt := reflect.TypeOf((*Backend)(nil)).Elem()
	for i := 0; i < bt.NumMethod(); i++ {
		switch bt.Method(i).Name {
		case "CreateConsent", "InstallTool", "CleanupApply", "CleanupPreview", "Bootstrap", "Installation", "Baseline", "ReportFormat":
			t.Errorf("backend exposes operator or export method %s", bt.Method(i).Name)
		}
	}
	// request_job input has no consent fields.
	rt := reflect.TypeOf(requestJobInput{})
	for i := 0; i < rt.NumField(); i++ {
		if strings.Contains(strings.ToLower(rt.Field(i).Name), "consent") {
			t.Errorf("request_job accepts %s", rt.Field(i).Name)
		}
	}
}

func TestRequestJobValidatesBeforeBackendAndLeavesConsentToOperator(t *testing.T) {
	f := &fake{session: agent(false), job: job(model.WaitingForConsent)}
	g, _ := New(context.Background(), Options{Backend: f})
	ctx := context.Background()
	if _, err := g.requestJob(ctx, requestJobInput{Operation: "rm -rf", ArtifactID: "a1"}); client.ExitCode(err) != client.ExitUsage {
		t.Fatalf("bad operation: %v", err)
	}
	if _, err := g.requestJob(ctx, requestJobInput{Operation: "diff", ArtifactID: "a1"}); client.ExitCode(err) != client.ExitUsage {
		t.Fatalf("diff without comparison: %v", err)
	}
	if len(f.submitted) != 0 {
		t.Fatal("invalid request reached the service")
	}
	out, err := g.requestJob(ctx, requestJobInput{Operation: "detect", ArtifactID: "a1", Profile: "strict"})
	if err != nil {
		t.Fatal(err)
	}
	if r := f.submitted[0]; r.ConsentID != "" || r.CompareConsentID != "" || r.Options.Profile != "strict" {
		t.Fatalf("request: %+v", r)
	}
	v := out.(JobView)
	if !v.ApprovalRequired || v.Terminal || v.ExitCode != nil || v.Job.ID != "j1" || v.Job.State != model.WaitingForConsent {
		t.Fatalf("pending job misreported: %+v", v)
	}
}

func TestViewKeepsPendingAndRestoringNonTerminal(t *testing.T) {
	pass, fail := true, false
	cases := []struct {
		name         string
		j            model.Job
		terminal     bool
		approval     bool
		wantExit     int
		hasExit, nte bool
	}{
		{"waiting", job(model.WaitingForConsent), false, true, 0, false, true},
		{"cancelling", job(model.Cancelling), false, false, 0, false, true},
		{"restoring", job(model.Restoring), false, false, 0, false, true},
		{"running", job(model.Running), false, false, 0, false, false},
	}
	for _, c := range cases {
		v := View(c.j)
		if v.Terminal != c.terminal || v.ApprovalRequired != c.approval || (v.ExitCode != nil) != c.hasExit || (v.Note != "") != c.nte {
			t.Errorf("%s: %+v", c.name, v)
		}
	}
	ok := job(model.Succeeded)
	ok.Result = &model.JobResult{Outcome: model.Observed, PolicyPassed: &pass}
	bad := job(model.Succeeded)
	bad.Result = &model.JobResult{Outcome: model.Observed, PolicyPassed: &fail}
	if v := View(ok); !v.Terminal || *v.ExitCode != client.ExitOK {
		t.Errorf("pass: %+v", v)
	}
	if v := View(bad); !v.Terminal || *v.ExitCode != client.ExitPolicyFailed {
		t.Errorf("policy fail: %+v", v)
	}
}

func TestImportRefusesRelativeAndEmptyPathsBeforeBackend(t *testing.T) {
	f := &fake{session: agent(false)}
	g, _ := New(context.Background(), Options{Backend: f})
	for _, p := range []string{"", "app.apk", "../app.apk", "~/app.apk"} {
		if _, err := g.importArtifact(context.Background(), importInput{Path: p}); client.ExitCode(err) != client.ExitUsage {
			t.Errorf("%q: %v", p, err)
		}
	}
	if len(f.imports) != 0 {
		t.Fatal("relative path reached the service")
	}
	if _, err := g.importArtifact(context.Background(), importInput{Path: "/approved/root/app.apk"}); err != nil || len(f.imports) != 1 {
		t.Fatalf("absolute path: %v", err)
	}
}

func TestJobEventsCursorAdvancesAndEmptyIsAnArray(t *testing.T) {
	f := &fake{session: agent(false)}
	g, _ := New(context.Background(), Options{Backend: f})
	out, err := g.jobEvents(context.Background(), eventsInput{JobID: "j1", AfterSequence: 7})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(out)
	if !strings.Contains(string(b), `"events":[]`) || out.(eventsOutput).LastSequence != 7 {
		t.Fatalf("empty window: %s", b)
	}
	f.events = []model.JobEvent{{Sequence: 8, JobID: "j1"}, {Sequence: 9, JobID: "j1"}}
	out, _ = g.jobEvents(context.Background(), eventsInput{JobID: "j1", AfterSequence: 7})
	if out.(eventsOutput).LastSequence != 9 {
		t.Fatalf("cursor: %+v", out)
	}
}

func TestErrorResultIsRedactedAndClassified(t *testing.T) {
	err := &client.APIError{Status: 403, Code: "forbidden", Message: "denied /Users/me/work token=abc123"}
	res := errorResult(err)
	if !res.IsError || len(res.Content) != 1 {
		t.Fatalf("result: %+v", res)
	}
	text := res.Content[0].(*mcp.TextContent).Text
	if strings.Contains(text, "/Users/me") || strings.Contains(text, "abc123") || !strings.Contains(text, "exit class 5") {
		t.Fatalf("text: %q", text)
	}
}
