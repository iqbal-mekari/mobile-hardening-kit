package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/client"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestBrowserArgvIsFixedAndNeverShellInterpreted(t *testing.T) {
	look := func(name string) (string, error) {
		if name == "mybrowser" {
			return "/opt/bin/mybrowser", nil
		}
		return "", errors.New("not found")
	}
	url := "http://127.0.0.1:1/#bootstrap=" + strings.Repeat("a", 64)

	got, err := browserArgv(env(map[string]string{"BROWSER": "/Applications/Dev Browser/run"}), "darwin", look, url)
	if err != nil || !reflect.DeepEqual(got, []string{"/Applications/Dev Browser/run", url}) {
		t.Fatalf("absolute: %v %v", got, err)
	}
	got, err = browserArgv(env(map[string]string{"BROWSER": "mybrowser"}), "linux", look, url)
	if err != nil || !reflect.DeepEqual(got, []string{"/opt/bin/mybrowser", url}) {
		t.Fatalf("bare: %v %v", got, err)
	}
	for _, evil := range []string{"mybrowser --flag %s", "sh -c x", "mybrowser;rm", "$(x)", "a|b", "relative/path", "mybrowser\n"} {
		if _, err := browserArgv(env(map[string]string{"BROWSER": evil}), "darwin", look, url); err == nil {
			t.Errorf("BROWSER=%q accepted", evil)
		}
	}
	if _, err := browserArgv(env(map[string]string{"BROWSER": "missing"}), "darwin", look, url); err == nil {
		t.Error("unresolvable BROWSER accepted")
	}
	got, _ = browserArgv(env(nil), "darwin", look, url)
	if !reflect.DeepEqual(got, []string{"/usr/bin/open", url}) {
		t.Fatalf("default: %v", got)
	}
}

func TestRuntimeOptsResolveRejectsRelativeAndMalformedConfig(t *testing.T) {
	bad := []func(o *runtimeOpts){
		func(o *runtimeOpts) { o.workspace = "relative" },
		func(o *runtimeOpts) { o.workspace = "/ws"; o.java = "java" },
		func(o *runtimeOpts) { o.workspace = "/ws"; o.rawRoots = multiFlag{"relative/root"} },
		func(o *runtimeOpts) { o.workspace = "/ws"; o.rawTools = multiFlag{"adb=adb"} },
		func(o *runtimeOpts) { o.workspace = "/ws"; o.rawTools = multiFlag{"=/x"} },
		func(o *runtimeOpts) { o.workspace = "/ws"; o.operatorLabel = "Jane Doe <jane@corp.test>" },
	}
	for i, mut := range bad {
		var o runtimeOpts
		mut(&o)
		if err := o.resolve(env(nil), false); client.ExitCode(err) != client.ExitUsage {
			t.Errorf("case %d: %v", i, err)
		}
	}
	var o runtimeOpts
	o.workspace = "/ws"
	o.rawRoots = multiFlag{"/a/../b"}
	if err := o.resolve(env(map[string]string{"MHK_BULWARK_IMPORT_ROOTS": "/c:/d"}), true); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(o.importRoots, []string{"/b", "/c", "/d"}) || o.operatorLabel != "local-operator" {
		t.Fatalf("resolved: %+v", o)
	}
	// Env roots are ignored when the caller disallows them.
	var o2 runtimeOpts
	o2.workspace = "/ws"
	_ = o2.resolve(env(map[string]string{"MHK_BULWARK_IMPORT_ROOTS": "/c"}), false)
	if len(o2.importRoots) != 0 {
		t.Fatal("env roots honoured when disallowed")
	}
}

func TestMCPCommandBindsNoPolicyFlags(t *testing.T) {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var o runtimeOpts
	bindRuntime(fs, &o, false)
	for _, name := range []string{"import-root", "allow-agent-source", "operator-label", "lab-config"} {
		if fs.Lookup(name) != nil {
			t.Errorf("agent-driven commands must not expose --%s", name)
		}
	}
}

func TestParseAcceptsFlagsAfterPositionals(t *testing.T) {
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	out := fs.String("out", "", "")
	n := fs.Bool("n", false, "")
	pos, err := parse(fs, []string{"a", "--out", "f", "b", "-n", "--", "--c"})
	if err != nil || !reflect.DeepEqual(pos, []string{"a", "b", "--c"}) || *out != "f" || !*n {
		t.Fatalf("pos=%v out=%q err=%v", pos, *out, err)
	}
	if _, err := parse(fs, []string{"--nope"}); client.ExitCode(err) != client.ExitUsage {
		t.Fatalf("unknown flag: %v", err)
	}
}

func TestConsentTargetRequiresVerifiedIdentity(t *testing.T) {
	sha := strings.Repeat("a", 64)
	mk := func(app string, sig *model.SigningEvidence) model.Artifact {
		return model.Artifact{Identity: model.ArtifactIdentity{ID: "a1", AppID: app, SHA256: sha, Signing: sig}}
	}
	if _, err := targetOf(mk("", nil)); client.ExitCode(err) != client.ExitArtifact {
		t.Fatalf("missing app id: %v", err)
	}
	tg, err := targetOf(mk("com.example", nil))
	if err != nil || !tg.unavailable() {
		t.Fatalf("unsigned must require acknowledgement: %+v %v", tg, err)
	}
	tg, _ = targetOf(mk("com.example", &model.SigningEvidence{Identity: "Team X", Status: "verified"}))
	if tg.unavailable() || tg.Signing != "Team X" {
		t.Fatalf("signed: %+v", tg)
	}
	tg, _ = targetOf(mk("com.example", &model.SigningEvidence{SHA256: strings.Repeat("b", 64), Status: "verified"}))
	if !tg.unavailable() {
		t.Fatalf("client must not derive canonical signer identity from metadata: %+v", tg)
	}
}
func TestConsentTargetsKeepAPKVariantsDistinctForSameRawArtifact(t *testing.T) {
	rawHash := strings.Repeat("a", 64)
	variantA, variantB := strings.Repeat("1", 64), strings.Repeat("2", 64)
	artifact := func(variant string, members []string) model.Artifact {
		return model.Artifact{
			Identity:     model.ArtifactIdentity{AppID: "com.example", SHA256: rawHash, VariantSHA256: variant},
			SelectedAPKs: members,
		}
	}
	aMembers := []string{"base.apk", "config.arm64.apk"}
	bMembers := []string{"base.apk", "config.x86_64.apk"}
	a, err := targetOf(artifact(variantA, aMembers))
	if err != nil {
		t.Fatal(err)
	}
	b, err := targetOf(artifact(variantB, bMembers))
	if err != nil {
		t.Fatal(err)
	}
	if a.SHA256 != b.SHA256 || a.VariantSHA256 != variantA || b.VariantSHA256 != variantB ||
		!reflect.DeepEqual(a.SelectedAPKs, aMembers) || !reflect.DeepEqual(b.SelectedAPKs, bMembers) {
		t.Fatalf("selection scopes collapsed: A=%+v B=%+v", a, b)
	}
}

func TestActionIDsMatchConsentScopes(t *testing.T) {
	if got := actionFor(model.JobRequest{Operation: model.Simulate, ScenarioID: "stock_control"}); got != "simulate:stock_control" {
		t.Fatal(got)
	}
	if got := actionFor(model.JobRequest{Operation: model.Diff}); got != "diff" {
		t.Fatal(got)
	}
}

func TestApprovalWithoutOperatorTerminalIsAStructuredRefusal(t *testing.T) {
	a := &app{stderr: io.Discard}
	// Existing service: the CLI holds no bootstrap secret and must refuse.
	err := a.requireOperatorTerminal(&linked{}, "approving job j1")
	if client.ExitCode(err) != client.ExitRefused {
		t.Fatalf("existing service: %v", err)
	}
	// Owned service but no interactive terminal (stdin nil): still a refusal.
	err = a.requireOperatorTerminal(&linked{owned: &ownedRuntime{}}, "approving job j1")
	if client.ExitCode(err) != client.ExitRefused {
		t.Fatalf("no tty: %v", err)
	}
}

func TestBootstrapSecretIsSingleUse(t *testing.T) {
	r := &ownedRuntime{bootstrapSecret: strings.Repeat("c", 64)}
	if s, ok := r.takeBootstrapSecret(); !ok || s == "" {
		t.Fatal("first take failed")
	}
	if _, ok := r.takeBootstrapSecret(); ok {
		t.Fatal("secret reusable")
	}
	if _, err := r.operatorClient(context.Background()); client.ExitCode(err) != client.ExitRefused {
		t.Fatalf("operator client without secret: %v", err)
	}
}
