package service

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/engines"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/jobs"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/lab"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/store"
)

type fakeLab struct{}

func (fakeLab) Scenarios() []lab.Scenario {
	return []lab.Scenario{{ID: "stock_control", Name: "stock", Platforms: []string{"android"}, RequiredCapabilities: []string{"owned_lab_app"}, Actions: []string{"snapshot", "report"}, Description: "d", RestorationPlan: "r"}}
}
func (fakeLab) Preflight(context.Context, lab.Request) (lab.PreflightResult, error) {
	return lab.PreflightResult{Supported: true}, nil
}
func (fakeLab) Run(context.Context, lab.Request) (lab.Result, error) {
	return lab.Result{}, errors.New("not used")
}
func (fakeLab) Recover(context.Context, lab.Hooks) ([]lab.Lease, error) { return nil, nil }

var (
	operator = Actor{Role: RoleOperator, SourceAccess: true}
	agent    = Actor{Role: RoleAgent}
	signerA  = strings.Repeat("ab", 32)
	signerB  = strings.Repeat("cd", 32)
)

func newTestService(t *testing.T, root string) *Service {
	t.Helper()
	if root == "" {
		root = filepath.Join(t.TempDir(), "ws")
	}
	s, err := New(Config{WorkspaceRoot: root, LabBackend: fakeLab{}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = s.Close(ctx)
	})
	return s
}

// seedArtifact stores real bytes and a retained inspection record exactly as
// the import path would, without needing host signing tools.
func seedArtifact(t *testing.T, s *Service, appID, signer string) model.Artifact {
	t.Helper()
	art, err := s.ws.ImportArtifact(strings.NewReader("fixture:"+appID+":"+signer+":"+t.Name()), model.Artifact{Schema: model.ArtifactSchema, Kind: "unknown"})
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	identity := model.ArtifactIdentity{AppID: appID, Platform: model.Android}
	if signer != "" {
		identity.Signing = &model.SigningEvidence{SHA256: signer, Status: "verified"}
	}
	art, err = s.ws.EnrichArtifact(art.Identity.ID, model.Artifact{Kind: "apk", Identity: identity})
	if err != nil {
		t.Fatalf("enrich: %v", err)
	}
	id := art.Identity.ID
	if err = os.MkdirAll(s.treePath(id), 0o700); err != nil {
		t.Fatal(err)
	}
	rec := &inspectionRecord{Schema: inspectionSchema, ArtifactID: id, ArtifactSHA256: art.Identity.SHA256, InspectedAt: time.Now().UTC(),
		Inspection: ingest.Inspection{Kind: "apk", Identity: ingest.Identity{AppID: appID, Platform: "android", SignerSHA256: signer}, Android: &ingest.AndroidMetadata{}}}
	if err = writeJSONAtomic(filepath.Join(s.inspectionDir(id), "inspection.json"), rec); err != nil {
		t.Fatal(err)
	}
	return art
}

func consentFor(art model.Artifact, action string) ConsentRequest {
	signer := ""
	if art.Identity.Signing != nil {
		signer = art.Identity.Signing.SHA256
	}
	return ConsentRequest{AppID: art.Identity.AppID, ArtifactSHA256: art.Identity.SHA256, SigningIdentity: signer, SignerUnavailableAcknowledged: signer == "", Actions: []string{action}, ExpiresAt: time.Now().Add(10 * time.Minute), UsesRemaining: 1}
}

func waitTerminal(t *testing.T, s *Service, id string) model.Job {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		j, err := s.Job(id)
		if err != nil {
			t.Fatal(err)
		}
		if IsTerminal(j.State) {
			return j
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("job %s did not reach a terminal state", id)
	return model.Job{}
}

func status(err error) int {
	if e := AsError(err); e != nil {
		return e.Status
	}
	return 0
}

func TestAgentCannotMintOrWidenGrants(t *testing.T) {
	s := newTestService(t, "")
	art := seedArtifact(t, s, "com.example.app", signerA)
	_, err := s.Consent(context.Background(), agent, consentFor(art, "detect"))
	if status(err) != 403 {
		t.Fatalf("agent consent status = %d, want 403", status(err))
	}
	if _, err = s.InstallTool(context.Background(), agent, "jadx"); status(err) != 403 {
		t.Fatalf("agent install status = %d, want 403", status(err))
	}
	if _, err = s.CleanupApply(context.Background(), agent, "invalid"); status(err) != 403 {
		t.Fatalf("agent cleanup status = %d, want 403", status(err))
	}
}

func TestConsentBoundsAndTargetBinding(t *testing.T) {
	s := newTestService(t, "")
	signed := seedArtifact(t, s, "com.example.signed", signerA)
	unsigned := seedArtifact(t, s, "com.example.unsigned", "")
	cases := []struct {
		name   string
		mutate func(*ConsentRequest)
		art    model.Artifact
		want   int
	}{
		{"expiry beyond 24 hours", func(r *ConsentRequest) { r.ExpiresAt = time.Now().Add(25 * time.Hour) }, signed, 400},
		{"expired", func(r *ConsentRequest) { r.ExpiresAt = time.Now().Add(-time.Minute) }, signed, 400},
		{"too many uses", func(r *ConsentRequest) { r.UsesRemaining = 21 }, signed, 400},
		{"unknown action", func(r *ConsentRequest) { r.Actions = []string{"rm-rf"} }, signed, 400},
		{"duplicate action", func(r *ConsentRequest) { r.Actions = []string{"detect", "detect"} }, signed, 400},
		{"device on static grant", func(r *ConsentRequest) { r.DeviceID = "dev-1" }, signed, 400},
		{"simulation without device", func(r *ConsentRequest) { r.Actions = []string{"simulate:stock_control"} }, signed, 400},
		{"wrong signer", func(r *ConsentRequest) { r.SigningIdentity = signerB }, signed, 422},
		{"wrong app", func(r *ConsentRequest) { r.AppID = "com.example.other" }, signed, 422},
		{"unavailable signer without acknowledgment", func(r *ConsentRequest) { r.SignerUnavailableAcknowledged = false }, unsigned, 400},
		{"unknown digest", func(r *ConsentRequest) { r.ArtifactSHA256 = strings.Repeat("0", 64) }, signed, 404},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := consentFor(tc.art, "detect")
			tc.mutate(&req)
			if _, err := s.Consent(context.Background(), operator, req); status(err) != tc.want {
				t.Fatalf("status = %d (%v), want %d", status(err), err, tc.want)
			}
		})
	}
	res, err := s.Consent(context.Background(), operator, consentFor(unsigned, "detect"))
	if err != nil {
		t.Fatalf("acknowledged unavailable signer: %v", err)
	}
	if !res.Consent.SignerUnavailableAcknowledged || res.Consent.SigningIdentity != "" || res.Consent.OperatorLabel != s.OperatorLabel() {
		t.Fatalf("unexpected grant: %+v", res.Consent)
	}
}

func TestIdenticalArchiveVariantsDoNotShareConsent(t *testing.T) {
	s := newTestService(t, "")
	artifactA := seedArtifact(t, s, "com.example.variant", signerA)
	artifactB := seedArtifact(t, s, "com.example.variant", signerA)
	if artifactA.Identity.SHA256 != artifactB.Identity.SHA256 {
		t.Fatal("fixture artifacts must have identical raw bytes")
	}
	variantA, variantB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	setSelection := func(art model.Artifact, fingerprint, member string) model.Artifact {
		t.Helper()
		selected := []string{member}
		enriched, err := s.ws.EnrichArtifact(art.Identity.ID, model.Artifact{
			Identity:     model.ArtifactIdentity{VariantSHA256: fingerprint},
			SelectedAPKs: selected,
		})
		if err != nil {
			t.Fatalf("persist selection: %v", err)
		}
		if enriched.Identity.VariantSHA256 != fingerprint || len(enriched.SelectedAPKs) != 1 || enriched.SelectedAPKs[0] != member {
			t.Fatalf("selection was not durably enriched: %+v", enriched)
		}
		rec := &inspectionRecord{
			Schema: inspectionSchema, ArtifactID: enriched.Identity.ID, ArtifactSHA256: enriched.Identity.SHA256, InspectedAt: time.Now().UTC(),
			Inspection: ingest.Inspection{
				Kind: "apk", Identity: ingest.Identity{AppID: enriched.Identity.AppID, Platform: "android", SignerSHA256: signerA},
				Android: &ingest.AndroidMetadata{}, SelectedAPKs: selected, VariantSHA256: fingerprint,
			},
		}
		if err = writeJSONAtomic(filepath.Join(s.inspectionDir(enriched.Identity.ID), "inspection.json"), rec); err != nil {
			t.Fatalf("persist inspection selection: %v", err)
		}
		return enriched
	}
	artifactA = setSelection(artifactA, variantA, "splits/variant-a.apk")
	artifactB = setSelection(artifactB, variantB, "splits/variant-b.apk")
	if err := s.ws.Close(); err != nil {
		t.Fatalf("close workspace before durable reload: %v", err)
	}
	reopened, err := store.OpenWorkspace(s.root)
	if err != nil {
		t.Fatalf("reopen workspace: %v", err)
	}
	s.ws = reopened
	loadedA, err := s.Artifact(artifactA.Identity.ID)
	if err != nil || loadedA.Identity.VariantSHA256 != variantA || loadedA.SelectedAPKs[0] != "splits/variant-a.apk" {
		t.Fatalf("reloaded variant A = %+v, %v", loadedA, err)
	}
	grantRequest := consentFor(loadedA, "detect")
	grantRequest.VariantSHA256 = variantA
	grant, err := s.Consent(context.Background(), operator, grantRequest)
	if err != nil {
		t.Fatalf("mint variant A consent: %v", err)
	}
	job, err := s.CreateJob(context.Background(), agent, model.JobRequest{Operation: model.Detect, ArtifactID: artifactB.Identity.ID})
	if err != nil || job.State != model.WaitingForConsent {
		t.Fatalf("variant B job = %+v, %v", job, err)
	}
	if _, err = s.authorizeJob(context.Background(), job, grant.Consent.ID, ""); status(err) != 403 {
		t.Fatalf("variant A consent authorized variant B: status=%d err=%v", status(err), err)
	}
	storedGrant, err := s.ws.LoadConsent(grant.Consent.ID)
	if err != nil || storedGrant.UsesRemaining != 1 {
		t.Fatalf("wrong-variant attempt consumed consent: %+v, %v", storedGrant, err)
	}
	stillWaiting, err := s.Job(job.ID)
	if err != nil || stillWaiting.State != model.WaitingForConsent || stillWaiting.Result != nil {
		t.Fatalf("wrong-variant attempt advanced job: %+v, %v", stillWaiting, err)
	}
}

func TestCancelledCleanupFailureIsPreservedThroughServiceAndReload(t *testing.T) {
	s := newTestService(t, "")
	started := make(chan struct{})
	manager := jobs.NewManager(s.ws, func(ctx context.Context, exec *jobs.Execution) error {
		close(started)
		<-ctx.Done()
		cleanupErr := &model.OutputCleanupError{Err: errors.New("unsafe output root refused removal")}
		return s.failJob(ctx, exec, errors.Join(ctx.Err(), cleanupErr))
	})
	job, err := manager.Submit(context.Background(), model.JobRequest{Operation: model.Decompile, ArtifactID: "artifact"})
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("executor did not start")
	}
	if _, err = manager.Cancel(job.ID); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		job, err = manager.Get(job.ID)
		if err != nil {
			t.Fatal(err)
		}
		if IsTerminal(job.State) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if job.State != model.Cancelled || job.Error == nil || job.Error.Code != "output_cleanup_failed" ||
		job.Error.Message != "generated output cleanup failed; generated output may remain and workspace cleanup is required" {
		t.Fatalf("cancelled cleanup failure = %+v", job)
	}
	if err = manager.Shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown manager: %v", err)
	}
	root := s.root
	if err = s.Close(context.Background()); err != nil {
		t.Fatalf("close service: %v", err)
	}
	reopened, err := store.OpenWorkspace(root)
	if err != nil {
		t.Fatalf("reopen workspace: %v", err)
	}
	defer reopened.Close()
	stored, err := reopened.LoadJob(job.ID)
	if err != nil || stored.State != model.Cancelled || stored.Error == nil || stored.Error.Code != "output_cleanup_failed" {
		t.Fatalf("reloaded cancelled cleanup failure = %+v, %v", stored, err)
	}
}

func TestWaitingJobResumesSameIDAndNeverReportsCleanOnUnavailableCoverage(t *testing.T) {
	s := newTestService(t, "")
	art := seedArtifact(t, s, "com.example.app", signerA)
	ctx := context.Background()
	job, err := s.CreateJob(ctx, agent, model.JobRequest{Operation: model.Detect, ArtifactID: art.Identity.ID})
	if err != nil {
		t.Fatal(err)
	}
	if job.State != model.WaitingForConsent {
		t.Fatalf("state = %s, want waiting_for_consent", job.State)
	}
	time.Sleep(100 * time.Millisecond)
	if got, _ := s.Job(job.ID); got.State != model.WaitingForConsent || got.Result != nil {
		t.Fatalf("job ran without a grant: %+v", got)
	}
	req := consentFor(art, "detect")
	req.JobID = job.ID
	if _, err = s.Consent(ctx, agent, req); status(err) != 403 {
		t.Fatalf("agent approval status = %d, want 403", status(err))
	}
	// A grant for the wrong action must not resume the job.
	wrong := consentFor(art, "decompile")
	wrong.JobID = job.ID
	if _, err = s.Consent(ctx, operator, wrong); status(err) != 400 {
		t.Fatalf("wrong-action approval status = %d, want 400", status(err))
	}
	res, err := s.Consent(ctx, operator, req)
	if err != nil {
		t.Fatal(err)
	}
	if res.Job == nil || res.Job.ID != job.ID {
		t.Fatalf("approval did not resume the same job: %+v", res.Job)
	}
	if res.Consent.UsesRemaining != 0 {
		t.Fatalf("grant was not atomically consumed: %d", res.Consent.UsesRemaining)
	}
	final := waitTerminal(t, s, job.ID)
	if final.State != model.Succeeded || final.Result == nil {
		t.Fatalf("final = %+v", final)
	}
	if final.Result.Outcome == model.NotDetected || final.Result.CoverageStatus != "incomplete" {
		t.Fatalf("incomplete coverage reported clean: %+v", final.Result)
	}
	if final.Result.ExitCode == nil || *final.Result.ExitCode != 1 || final.Result.PolicyPassed == nil || *final.Result.PolicyPassed {
		t.Fatalf("policy must fail on unavailable required checks: %+v", final.Result)
	}
	report, err := s.Report(job.ID)
	if err != nil || report.Operation != model.Detect || report.Artifact.SHA256 != art.Identity.SHA256 {
		t.Fatalf("report = %+v, %v", report, err)
	}
	// Single-use: the spent grant cannot authorize another job, and the failed
	// attempt leaves no dangling waiting placeholder.
	_, err = s.CreateJob(ctx, operator, model.JobRequest{Operation: model.Detect, ArtifactID: art.Identity.ID, ConsentID: res.Consent.ID})
	if status(err) != 403 {
		t.Fatalf("replayed grant status = %d, want 403", status(err))
	}
	waiting, err := s.Jobs(model.PageRequest{}, model.WaitingForConsent)
	if err != nil || len(waiting.Items) != 0 {
		t.Fatalf("dangling waiting jobs: %+v, %v", waiting.Items, err)
	}
	for _, format := range []string{FormatJSON, FormatSARIF, FormatMarkdown} {
		if out, eerr := s.ExportReport(job.ID, format); eerr != nil || len(out.Data) == 0 {
			t.Fatalf("export %s: %v", format, eerr)
		}
	}
	if _, err = s.ExportReport(job.ID, "xml"); status(err) != 400 {
		t.Fatalf("unknown format status = %d", status(err))
	}
}

func TestDiffRequiresBothGrantsAndConsumesBoth(t *testing.T) {
	s := newTestService(t, "")
	a := seedArtifact(t, s, "com.example.app", signerA)
	b := seedArtifact(t, s, "com.example.app", signerB)
	ctx := context.Background()
	ga, err := s.Consent(ctx, operator, consentFor(a, "diff"))
	if err != nil {
		t.Fatal(err)
	}
	gb, err := s.Consent(ctx, operator, consentFor(b, "diff"))
	if err != nil {
		t.Fatal(err)
	}
	base := model.JobRequest{Operation: model.Diff, ArtifactID: a.Identity.ID, CompareArtifactID: b.Identity.ID}
	only := base
	only.ConsentID = ga.Consent.ID
	if _, err = s.CreateJob(ctx, operator, only); status(err) != 400 {
		t.Fatalf("single grant status = %d, want 400", status(err))
	}
	same := only
	same.CompareConsentID = ga.Consent.ID
	if _, err = s.CreateJob(ctx, operator, same); status(err) != 403 {
		t.Fatalf("one grant for two artifacts status = %d, want 403", status(err))
	}
	if c, _ := s.ws.LoadConsent(ga.Consent.ID); c.UsesRemaining != 1 {
		t.Fatalf("rejected diff burned a grant: %d", c.UsesRemaining)
	}
	wrongArtifact := base
	wrongArtifact.ConsentID, wrongArtifact.CompareConsentID = gb.Consent.ID, ga.Consent.ID
	if _, err = s.CreateJob(ctx, operator, wrongArtifact); status(err) != 403 {
		t.Fatalf("swapped grants status = %d, want 403", status(err))
	}
	full := base
	full.ConsentID, full.CompareConsentID = ga.Consent.ID, gb.Consent.ID
	job, err := s.CreateJob(ctx, operator, full)
	if err != nil {
		t.Fatal(err)
	}
	final := waitTerminal(t, s, job.ID)
	if final.State != model.Succeeded {
		t.Fatalf("diff final = %+v", final)
	}
	for _, id := range []string{ga.Consent.ID, gb.Consent.ID} {
		if c, _ := s.ws.LoadConsent(id); c.UsesRemaining != 0 {
			t.Fatalf("grant %s not consumed", id)
		}
	}
	r, err := s.Report(job.ID)
	if err != nil || r.Operation != model.Diff {
		t.Fatalf("diff report = %+v, %v", r, err)
	}
	found := false
	for _, c := range r.Checks {
		if c.ID == "diff.inventory" && c.Outcome == model.Observed {
			found = true
		}
	}
	if !found {
		t.Fatalf("signer change between artifacts was not observed: %+v", r.Checks)
	}
}

func TestExecutorRefusesJobsWithoutDurableAuthorization(t *testing.T) {
	s := newTestService(t, "")
	art := seedArtifact(t, s, "com.example.app", signerA)
	job := model.Job{ID: strings.Repeat("a", 32), Request: model.JobRequest{Operation: model.Detect, ArtifactID: art.Identity.ID, ConsentID: "forged"}}
	err := s.verifyAuthorization(job)
	var ee *execError
	if !errors.As(err, &ee) || ee.exit != ExitAuthorization {
		t.Fatalf("err = %v, want authorization exit", err)
	}
}

func TestLimitedReaderStopsOneByteOverTheLimit(t *testing.T) {
	r := &limitedReader{r: strings.NewReader("12345"), n: 5}
	if b, err := io.ReadAll(r); err != nil || len(b) != 5 {
		t.Fatalf("at limit: %d bytes, %v", len(b), err)
	}
	r = &limitedReader{r: strings.NewReader("123456"), n: 5}
	if _, err := io.ReadAll(r); !errors.Is(err, errTooLarge) {
		t.Fatalf("over limit err = %v", err)
	}
	if status(errTooLarge) != 413 {
		t.Fatalf("status = %d", status(errTooLarge))
	}
}

func TestImportEnforcesApprovedRootsAndDiscardsInvalidContent(t *testing.T) {
	base := t.TempDir()
	approved := filepath.Join(base, "approved")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{approved, outside} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	secret := filepath.Join(outside, "secret.apk")
	if err := os.WriteFile(secret, []byte("not an artifact"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(approved, "link.apk")); err != nil {
		t.Skip("symlinks unavailable")
	}
	garbage := filepath.Join(approved, "garbage.apk")
	if err := os.WriteFile(garbage, []byte("not a zip"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{WorkspaceRoot: filepath.Join(base, "ws"), LabBackend: fakeLab{}, ApprovedImportRoots: []string{approved}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	ctx := context.Background()
	for name, p := range map[string]string{"outside": secret, "symlink escape": filepath.Join(approved, "link.apk"), "traversal": filepath.Join(approved, "..", "outside", "secret.apk")} {
		if _, err = s.Import(ctx, agent, ImportRequest{Path: p}); status(err) != 403 {
			t.Fatalf("%s status = %d (%v), want 403", name, status(err), err)
		}
	}
	if _, err = s.Import(ctx, operator, ImportRequest{Path: "relative.apk"}); status(err) != 400 {
		t.Fatalf("relative path status = %d", status(err))
	}
	if _, err = s.Import(ctx, Actor{}, ImportRequest{Path: garbage}); status(err) != 403 {
		t.Fatalf("unauthenticated import status = %d", status(err))
	}
	_, importErr := s.Import(ctx, operator, ImportRequest{Path: garbage})
	if status(importErr) != 422 {
		t.Fatalf("invalid content status = %d (%v), want 422", status(importErr), importErr)
	}
	if msg := AsError(importErr).Message; strings.Contains(msg, base) {
		t.Fatalf("error leaks a host path: %q", msg)
	}
	page, err := s.Artifacts(model.PageRequest{})
	if err != nil || len(page.Items) != 0 {
		t.Fatalf("failed import left an artifact: %+v, %v", page.Items, err)
	}
	if entries, _ := os.ReadDir(filepath.Join(base, "ws", "originals")); len(entries) != 0 {
		t.Fatalf("failed import left stored bytes: %d", len(entries))
	}
}

func TestSourceGateAppliesToEveryGeneratedFileSurface(t *testing.T) {
	s := newTestService(t, "")
	art := seedArtifact(t, s, "com.example.app", signerA)
	job, err := s.CreateJob(context.Background(), agent, model.JobRequest{Operation: model.Detect, ArtifactID: art.Identity.ID})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err = s.GeneratedFiles(agent, job.ID, model.PageRequest{}); status(err) != 403 {
		t.Fatalf("tree status = %d", status(err))
	}
	if _, err = s.ReadFile(ctx, agent, job.ID, "abc", 1, 10); status(err) != 403 {
		t.Fatalf("read status = %d", status(err))
	}
	if _, err = s.SearchFiles(ctx, agent, SearchRequest{JobID: job.ID, Query: "x"}); status(err) != 403 {
		t.Fatalf("search status = %d", status(err))
	}
	if _, err = s.SearchFiles(ctx, operator, SearchRequest{JobID: job.ID, Query: ""}); status(err) != 400 {
		t.Fatalf("empty query status = %d", status(err))
	}
	if _, err = s.SearchFiles(ctx, operator, SearchRequest{JobID: job.ID, Query: "x", Limit: 500}); status(err) != 400 {
		t.Fatalf("limit bound status = %d", status(err))
	}
	if _, err = s.ReadFile(ctx, operator, job.ID, "abc", 1, 201); status(err) != 400 {
		t.Fatalf("line bound status = %d", status(err))
	}
}

func TestPagingRejectsForgedCursorsAndBounds(t *testing.T) {
	items := []string{"a", "b", "c"}
	key := func(s string) string { return s }
	if _, err := pageByKey(items, model.PageRequest{Cursor: "zzz"}, key); status(err) != 400 {
		t.Fatalf("forged cursor status = %d", status(err))
	}
	if _, err := pageByKey(items, model.PageRequest{Limit: 201}, key); status(err) != 400 {
		t.Fatalf("limit status = %d", status(err))
	}
	page, err := pageByKey(items, model.PageRequest{Limit: 2}, key)
	if err != nil || len(page.Items) != 2 || page.NextCursor != "b" {
		t.Fatalf("page = %+v, %v", page, err)
	}
	next, err := pageByKey(items, model.PageRequest{Cursor: page.NextCursor, Limit: 2}, key)
	if err != nil || len(next.Items) != 1 || next.NextCursor != "" {
		t.Fatalf("next = %+v, %v", next, err)
	}
	if _, err = pageByIndex(items, model.PageRequest{Cursor: "9"}); status(err) != 400 {
		t.Fatalf("index cursor status = %d", status(err))
	}
}

func TestWorkspaceKeyIsPrivateStableAndLockedUntilClose(t *testing.T) {
	root := filepath.Join(t.TempDir(), "ws")
	s, err := New(Config{WorkspaceRoot: root, LabBackend: fakeLab{}})
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(root, "workspace.key"))
	if err != nil || st.Mode().Perm() != 0o600 || st.Size() != 32 {
		t.Fatalf("key file = %v, %v", st, err)
	}
	id := s.WorkspaceID()
	if _, err = New(Config{WorkspaceRoot: root, LabBackend: fakeLab{}}); err == nil {
		t.Fatal("a second owner opened a locked workspace")
	}
	h, err := s.Health(context.Background())
	if err != nil || h.Schema != HealthSchema || h.WorkspaceID != id || h.InstanceID == "" || h.PID != os.Getpid() {
		t.Fatalf("health = %+v, %v", h, err)
	}
	if err = s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	s2, err := New(Config{WorkspaceRoot: root, LabBackend: fakeLab{}})
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close(context.Background())
	if s2.WorkspaceID() != id {
		t.Fatal("workspace identity is not stable across restarts")
	}
	h2, _ := s2.Health(context.Background())
	if h2.InstanceID == h.InstanceID {
		t.Fatal("runtime instance identity must differ per process start")
	}
}

func TestRetentionProtectsActiveAndRecentWork(t *testing.T) {
	s := newTestService(t, "")
	art := seedArtifact(t, s, "com.example.app", signerA)
	if _, err := s.CleanupApply(context.Background(), operator, ""); status(err) != 400 {
		t.Fatalf("missing plan ID status = %d, want 400", status(err))
	}
	plan, err := s.CleanupPreview(operator)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range plan.Items {
		if it.Kind == "inspection" && it.ID == art.Identity.ID && it.Eligible {
			t.Fatal("a freshly used extraction was marked eligible")
		}
	}
	res, err := s.CleanupApply(context.Background(), operator, plan.PlanID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.CleanupApply(context.Background(), operator, plan.PlanID); status(err) != 409 {
		t.Fatalf("replayed cleanup plan status = %d, want 409", status(err))
	}
	if len(res.Removed) != 0 {
		t.Fatalf("retention removed fresh data: %+v", res.Removed)
	}
	if _, err = os.Stat(s.treePath(art.Identity.ID)); err != nil {
		t.Fatalf("retained extraction was removed: %v", err)
	}
}

type failedAfterVerifiedRestoreLab struct {
	fakeLab
	runErr        error
	outcome       string
	started       chan struct{}
	waitForCancel bool
}

func (failedAfterVerifiedRestoreLab) Devices(context.Context) ([]lab.DeviceInfo, error) {
	return []lab.DeviceInfo{{Handle: strings.Repeat("a", 32), Platform: "android", Connected: true}}, nil
}

func (failedAfterVerifiedRestoreLab) Preflight(context.Context, lab.Request) (lab.PreflightResult, error) {
	return lab.PreflightResult{Supported: true, Prerequisites: []string{"owned target ready"}}, nil
}

func (f failedAfterVerifiedRestoreLab) Run(ctx context.Context, req lab.Request) (lab.Result, error) {
	if f.started != nil {
		close(f.started)
	}
	if f.waitForCancel {
		<-ctx.Done()
	}
	lease := lab.Lease{JobID: req.JobID, DeviceHandle: req.DeviceHandle, Pending: true}
	if err := req.Hooks.Journal(req.JobID, lease); err != nil {
		return lab.Result{}, err
	}
	if err := req.Hooks.Phase(req.JobID, "restoring"); err != nil {
		return lab.Result{}, err
	}
	lease.Pending = false
	if err := req.Hooks.Journal(req.JobID, lease); err != nil {
		return lab.Result{}, err
	}
	outcome := f.outcome
	if outcome == "" {
		outcome = lab.OutcomeFailed
	}
	return lab.Result{JobID: req.JobID, Outcome: outcome, Restoration: "complete", Error: "adb install did not succeed"}, f.runErr
}

func startApprovedSimulation(t *testing.T, s *Service) (model.Job, string) {
	t.Helper()
	ctx := context.Background()
	art := seedArtifact(t, s, "com.example.app", signerA)
	deviceID := strings.Repeat("a", 32)
	job, err := s.CreateJob(ctx, agent, model.JobRequest{Operation: model.Simulate, ArtifactID: art.Identity.ID, DeviceID: deviceID, ScenarioID: "stock_control"})
	if err != nil {
		t.Fatal(err)
	}
	approval := consentFor(art, "simulate:stock_control")
	approval.JobID, approval.DeviceID = job.ID, deviceID
	if _, err = s.Consent(ctx, operator, approval); err != nil {
		t.Fatal(err)
	}
	return job, deviceID
}

func newSimulationService(t *testing.T, backend LabBackend) *Service {
	t.Helper()
	s, err := New(Config{WorkspaceRoot: filepath.Join(t.TempDir(), "ws"), LabBackend: backend})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = s.Close(ctx)
	})
	return s
}

func TestSimulationFailureAfterVerifiedRestorationIsNotRestorationFailure(t *testing.T) {
	s := newSimulationService(t, failedAfterVerifiedRestoreLab{runErr: errors.New("adb install did not succeed")})
	job, _ := startApprovedSimulation(t, s)
	final := waitTerminal(t, s, job.ID)
	if final.State != model.Failed || final.Result == nil || final.Result.ExitCode == nil || *final.Result.ExitCode != ExitToolchain {
		t.Fatalf("verified-restoration action failure was not classified as a lab failure: %+v", final)
	}
	journal, err := s.ws.LoadJournal(job.ID)
	if err != nil || journal.Pending {
		t.Fatalf("verified restoration left a pending journal: pending=%v err=%v", journal.Pending, err)
	}
	report, err := s.Report(job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(report.Limitations, " "), "adb install did not succeed") {
		t.Fatalf("report omitted the bounded action failure evidence: %+v", report.Limitations)
	}
}

func TestSimulationReportDebuggerPostDetachCoverage(t *testing.T) {
	s := newTestService(t, "")
	job, art := model.Job{}, model.Artifact{}
	base := lab.Result{Supported: true, ScenarioID: lab.ScenarioDebugger, ActionSucceeded: true, DetectionObserved: true}
	for _, tc := range []struct {
		name, status, restoration  string
		wantOverall, wantClearance model.Outcome
		wantEvidence               bool
	}{
		{name: "missing post-detach snapshot", status: "unavailable", restoration: "complete", wantOverall: model.Unavailable, wantClearance: model.Unavailable},
		{name: "fresh clear snapshot", status: "clear", restoration: "complete", wantOverall: model.Observed, wantClearance: model.NotDetected, wantEvidence: true},
		{name: "still attached", status: "not_clear", restoration: "pending", wantOverall: model.Error, wantClearance: model.Observed, wantEvidence: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := base
			res.DetachedDebugger = tc.status
			res.Restoration = tc.restoration
			if tc.wantEvidence {
				res.DetachedDebuggerSource = "actual_kit_snapshot"
				res.DetachedDebuggerObservedAt = "2026-11-09T01:58:14Z"
			}
			report := s.simulationReport(job, art, res)
			if report.Outcome != tc.wantOverall {
				t.Fatalf("coverage policy outcome = %q, want %q", report.Outcome, tc.wantOverall)
			}
			for _, check := range report.Checks {
				if check.ID != "lab.debugger.post_detach_clearance" {
					continue
				}
				if check.Outcome != tc.wantClearance {
					t.Fatalf("clearance outcome = %q, want %q", check.Outcome, tc.wantClearance)
				}
				if !tc.wantEvidence {
					if len(check.Evidence) != 0 {
						t.Fatalf("unavailable proof carried fabricated evidence: %+v", check)
					}
					return
				}
				if len(check.Evidence) != 1 {
					t.Fatalf("clearance must retain exactly one snapshot proof: %+v", check)
				}
				evidence := check.Evidence[0]
				if evidence.Kind != "post_detach_snapshot" || evidence.Source != res.DetachedDebuggerSource || evidence.Detail != "observed_at="+res.DetachedDebuggerObservedAt {
					t.Fatalf("clearance snapshot provenance changed: %+v", evidence)
				}
				return
			}
			t.Fatal("post-detach clearance check missing")
		})
	}
}

func TestSimulationOutcomeFailureAfterVerifiedRestorationIsFailed(t *testing.T) {
	s := newSimulationService(t, failedAfterVerifiedRestoreLab{})
	job, _ := startApprovedSimulation(t, s)
	final := waitTerminal(t, s, job.ID)
	if final.State != model.Failed || final.Error == nil || final.Error.Code == "restoration_failed" {
		t.Fatalf("verified-restoration action failure has incorrect terminal classification: %+v", final)
	}
	journal, err := s.ws.LoadJournal(job.ID)
	if err != nil || journal.Pending {
		t.Fatalf("verified restoration left a pending journal: pending=%v err=%v", journal.Pending, err)
	}
}

func TestSimulationReportWriteFailureAfterVerifiedRestorationFinalizesFailed(t *testing.T) {
	s := newSimulationService(t, failedAfterVerifiedRestoreLab{})
	ctx := context.Background()
	art := seedArtifact(t, s, "com.example.app", signerA)
	deviceID := strings.Repeat("a", 32)
	job, err := s.CreateJob(ctx, agent, model.JobRequest{Operation: model.Simulate, ArtifactID: art.Identity.ID, DeviceID: deviceID, ScenarioID: "stock_control"})
	if err != nil {
		t.Fatal(err)
	}
	reportPath := filepath.Join(s.root, "reports", "report-"+job.ID+".json")
	if err = os.Mkdir(reportPath, 0o700); err != nil {
		t.Fatal(err)
	}
	reportInfo, statErr := os.Stat(reportPath)
	if statErr != nil || !reportInfo.IsDir() {
		t.Fatalf("report fault-injection destination is not a directory: info=%v err=%v", reportInfo, statErr)
	}
	approval := consentFor(art, "simulate:stock_control")
	approval.JobID, approval.DeviceID = job.ID, deviceID
	if _, err = s.Consent(ctx, operator, approval); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	var final model.Job
	for time.Now().Before(deadline) {
		final, err = s.Job(job.ID)
		if err != nil {
			t.Fatal(err)
		}
		if IsTerminal(final.State) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	exitCode := 0
	if final.Result != nil && final.Result.ExitCode != nil {
		exitCode = *final.Result.ExitCode
	}
	if final.State != model.Failed || final.Result == nil || final.Result.ExitCode == nil || exitCode != ExitInternal {
		t.Fatalf("report publication failure did not finalize the restored job as failed: state=%q result=%+v exit_code=%d", final.State, final.Result, exitCode)
	}
	if !strings.Contains(final.Result.Summary, "report") {
		t.Fatalf("job result omitted report publication failure evidence: %+v", final.Result)
	}
	journal, err := s.ws.LoadJournal(job.ID)
	if err != nil || journal.Pending {
		t.Fatalf("verified restoration left a pending journal: pending=%v err=%v", journal.Pending, err)
	}
	if _, err = s.Report(job.ID); err == nil {
		t.Fatal("report unexpectedly exists after report publication failure")
	}
}

func TestCancelledSimulationRemainsCancelledAfterVerifiedRestoration(t *testing.T) {
	backend := failedAfterVerifiedRestoreLab{outcome: lab.OutcomeCancelled, started: make(chan struct{}), waitForCancel: true}
	s := newSimulationService(t, backend)
	job, _ := startApprovedSimulation(t, s)
	<-backend.started
	if _, err := s.mgr.Cancel(job.ID); err != nil {
		t.Fatal(err)
	}
	final := waitTerminal(t, s, job.ID)
	if final.State != model.Cancelled {
		t.Fatalf("cancelled simulation state = %q, want %q; error=%+v", final.State, model.Cancelled, final.Error)
	}
	journal, err := s.ws.LoadJournal(job.ID)
	if err != nil || journal.Pending {
		t.Fatalf("verified restoration left a pending journal: pending=%v err=%v", journal.Pending, err)
	}
}

func TestPendingRestorationBlocksOnlyItsDevice(t *testing.T) {
	s := newTestService(t, "")
	deviceID := strings.Repeat("a", 32)
	job, err := s.mgr.SubmitWaitingForConsent(context.Background(), model.JobRequest{
		Operation: model.Simulate, ArtifactID: strings.Repeat("b", 32), DeviceID: deviceID,
		ScenarioID: "stock_control",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.ws.SaveJournal(store.Journal{JobID: job.ID, DeviceID: deviceID, Pending: true, Data: []byte(`{"pending":true}`)}); err != nil {
		t.Fatal(err)
	}
	if !s.recoveryBlocked(deviceID) {
		t.Fatal("device with pending restoration was not blocked")
	}
	if s.recoveryBlocked(strings.Repeat("c", 32)) {
		t.Fatal("pending restoration blocked an unrelated device")
	}
}

type completingRecoveryLab struct{ fakeLab }

func (completingRecoveryLab) Recover(_ context.Context, leases []lab.Lease, _ lab.Hooks) ([]lab.Lease, error) {
	for i := range leases {
		leases[i].Pending = false
		leases[i].Error = ""
	}
	return leases, nil
}

func TestRecoverRestorationsFinalizesPendingStableJob(t *testing.T) {
	s, err := New(Config{WorkspaceRoot: filepath.Join(t.TempDir(), "ws"), LabBackend: completingRecoveryLab{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = s.Close(ctx)
	})
	id := strings.Repeat("d", 32)
	device := strings.Repeat("e", 32)
	job := model.Job{Schema: model.JobSchema, ID: id, Request: model.JobRequest{
		Operation: model.Simulate, ArtifactID: strings.Repeat("f", 32), DeviceID: device,
		ScenarioID: "stock_control",
	}, State: model.Restoring, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	if err = s.ws.SaveJob(job); err != nil {
		t.Fatal(err)
	}
	lease, err := json.Marshal(lab.Lease{JobID: id, DeviceHandle: device, Pending: true})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.ws.SaveJournal(store.Journal{JobID: id, DeviceID: device, Pending: true, Data: lease}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.RecoverRestorations(context.Background(), operator); err != nil {
		t.Fatal(err)
	}
	final, err := s.Job(id)
	if err != nil {
		t.Fatal(err)
	}
	if final.State != model.Failed {
		t.Fatalf("recovered job state = %q, want %q", final.State, model.Failed)
	}
	journal, err := s.ws.LoadJournal(id)
	if err != nil || journal.Pending {
		t.Fatalf("journal pending = %v, err = %v", journal.Pending, err)
	}
}

func TestStartupRecoveryRejectsInvalidClearedLease(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*store.Journal, *lab.Lease)
	}{
		{name: "malformed", mutate: func(journal *store.Journal, _ *lab.Lease) { journal.Data = []byte("[]") }},
		{name: "wrong_job", mutate: func(_ *store.Journal, lease *lab.Lease) { lease.JobID = strings.Repeat("c", 32) }},
		{name: "wrong_device", mutate: func(_ *store.Journal, lease *lab.Lease) { lease.DeviceHandle = strings.Repeat("d", 32) }},
		{name: "pending", mutate: func(_ *store.Journal, lease *lab.Lease) { lease.Pending = true }},
		{name: "error", mutate: func(_ *store.Journal, lease *lab.Lease) { lease.Error = "restoration verification failed" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "ws")
			id, device := strings.Repeat("a", 32), strings.Repeat("b", 32)
			seedInterruptedRestoration(t, root, id, device, false)
			ws, err := store.OpenWorkspace(root)
			if err != nil {
				t.Fatal(err)
			}
			journal, err := ws.LoadJournal(id)
			if err != nil {
				_ = ws.Close()
				t.Fatal(err)
			}
			lease := lab.Lease{JobID: id, DeviceHandle: device}
			tc.mutate(&journal, &lease)
			if tc.name != "malformed" {
				journal.Data, err = json.Marshal(lease)
				if err != nil {
					_ = ws.Close()
					t.Fatal(err)
				}
			}
			if err = ws.SaveJournal(journal); err != nil {
				_ = ws.Close()
				t.Fatal(err)
			}
			if err = ws.Close(); err != nil {
				t.Fatal(err)
			}
			s, err := New(Config{WorkspaceRoot: root, LabBackend: completingRecoveryLab{}})
			if err == nil {
				_ = s.Close(context.Background())
				t.Fatal("startup accepted an invalid cleared restoration lease")
			}
		})
	}
}

type invalidClearingRecoveryLab struct {
	fakeLab
	throughHook bool
	wrongJob    bool
	wrongDevice bool
}

func (f invalidClearingRecoveryLab) Recover(_ context.Context, leases []lab.Lease, hooks lab.Hooks) ([]lab.Lease, error) {
	for _, lease := range leases {
		if lease.JobID != strings.Repeat("a", 32) {
			continue
		}
		jobID := lease.JobID
		lease.Pending = false
		if f.wrongJob {
			lease.JobID = strings.Repeat("c", 32)
		}
		if f.wrongDevice {
			lease.DeviceHandle = strings.Repeat("d", 32)
		}
		if f.throughHook {
			return nil, hooks.Journal(jobID, lease)
		}
		return []lab.Lease{lease}, nil
	}
	return nil, errors.New("pending recovery fixture was not supplied")
}

func TestRecoveryRejectsMismatchedClearBeforePersisting(t *testing.T) {
	for _, path := range []string{"hook", "returned_lease"} {
		t.Run(path, func(t *testing.T) {
			for _, mismatch := range []string{"job", "device", "journal_device", "journal_lease_device"} {
				t.Run(mismatch, func(t *testing.T) {
					s := newTestService(t, "")
					ids := []string{strings.Repeat("a", 32), strings.Repeat("c", 32)}
					devices := []string{strings.Repeat("b", 32), strings.Repeat("d", 32)}
					for i, id := range ids {
						job := model.Job{
							Schema: model.JobSchema, ID: id, State: model.Interrupted,
							Request: model.JobRequest{Operation: model.Simulate, DeviceID: devices[i], ScenarioID: "stock_control"},
							Result: &model.JobResult{
								Outcome: model.Error, Summary: "target restoration is pending; recovery is pending",
								ExitCode: intPtr(ExitInternal), CoverageStatus: "unavailable",
							},
							CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
						}
						if err := s.ws.SaveJob(job); err != nil {
							t.Fatal(err)
						}
						lease := lab.Lease{JobID: id, DeviceHandle: devices[i], Pending: true}
						if i == 0 && mismatch == "journal_lease_device" {
							lease.DeviceHandle = devices[1]
						}
						data, err := json.Marshal(lease)
						if err != nil {
							t.Fatal(err)
						}
						journal := store.Journal{JobID: id, DeviceID: devices[i], Pending: true, Data: data}
						if i == 0 && mismatch == "journal_device" {
							journal.DeviceID = devices[1]
						}
						if err = s.ws.SaveJournal(journal); err != nil {
							t.Fatal(err)
						}
					}
					s.lab = invalidClearingRecoveryLab{
						throughHook: path == "hook", wrongJob: mismatch == "job", wrongDevice: mismatch == "device",
					}
					if _, err := s.RecoverRestorations(context.Background(), operator); err == nil {
						t.Error("recovery accepted a mismatched restoration clear")
					}
					for _, id := range ids {
						journal, err := s.ws.LoadJournal(id)
						if err != nil || !journal.Pending {
							t.Errorf("mismatched recovery cleared journal %s: pending=%v err=%v", id, journal.Pending, err)
						}
						job, err := s.Job(id)
						if err != nil {
							t.Fatal(err)
						}
						if job.State != model.Interrupted || job.Result == nil ||
							job.Result.Summary != "target restoration is pending; recovery is pending" ||
							job.Result.CoverageStatus != "unavailable" {
							t.Errorf("mismatched recovery rewrote original nonpass job: %+v", job)
						}
					}
					pending, err := s.Restorations(operator)
					if err != nil || len(pending) != 2 {
						t.Errorf("mismatched recovery hid pending restorations: %+v err=%v", pending, err)
					}
				})
			}
		})
	}
}

func TestStartupRecoveryPreservesSpecificGenericFailureDiagnostic(t *testing.T) {
	for _, summary := range []string{
		"simulation ended before restoration was verified",
		"restoration state could not be recorded",
	} {
		t.Run(summary, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "ws")
			id, device := strings.Repeat("a", 32), strings.Repeat("b", 32)
			seedInterruptedRestoration(t, root, id, device, false)
			ws, err := store.OpenWorkspace(root)
			if err != nil {
				t.Fatal(err)
			}
			job, err := ws.LoadJob(id)
			if err != nil {
				_ = ws.Close()
				t.Fatal(err)
			}
			job.Result.Summary = summary
			job.Result.Coverage = nil
			if err = ws.SaveJob(job); err != nil {
				_ = ws.Close()
				t.Fatal(err)
			}
			if err = ws.Close(); err != nil {
				t.Fatal(err)
			}
			s := newTestService(t, root)
			recovered, err := s.Job(id)
			if err != nil {
				t.Fatal(err)
			}
			if recovered.State != model.Interrupted || recovered.Result == nil {
				t.Fatalf("recovery lost interrupted nonpass result: %+v", recovered)
			}
			result := recovered.Result
			if result.Summary != summary {
				t.Errorf("recovery replaced specific diagnostic: got %q, want %q", result.Summary, summary)
			}
			if result.Outcome != model.Error || result.ExitCode == nil || *result.ExitCode != ExitInternal ||
				result.ReportID != "" || result.PolicyPassed != nil {
				t.Errorf("recovery changed original failure classification or fabricated report: %+v", result)
			}
			if len(result.Coverage) != 1 || result.Coverage[0] != "lab.restoration:observed" ||
				result.CoverageStatus != "incomplete" {
				t.Errorf("recovery fabricated coverage beyond verified restoration: %+v", result)
			}
		})
	}
}

type gatedRecoveryLab struct {
	completingRecoveryLab
	entered chan struct{}
	release chan struct{}
}

func (f gatedRecoveryLab) Recover(ctx context.Context, leases []lab.Lease, hooks lab.Hooks) ([]lab.Lease, error) {
	close(f.entered)
	select {
	case <-f.release:
		return f.completingRecoveryLab.Recover(ctx, leases, hooks)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestStartupRecoverySurfacesDurabilityFailureAndKeepsDeviceBlocked(t *testing.T) {
	for _, fault := range []string{"journal_write", "job_write", "event_append"} {
		t.Run(fault, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "ws")
			id, device := strings.Repeat("a", 32), strings.Repeat("b", 32)
			seedInterruptedRestoration(t, root, id, device, true)
			backend := gatedRecoveryLab{
				entered: make(chan struct{}), release: make(chan struct{}),
			}
			s, err := New(Config{WorkspaceRoot: root, LabBackend: backend})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				s.lifeCancel()
				s.children.Wait()
				_ = s.Close(context.Background())
				_ = s.ws.Close()
			})
			select {
			case <-backend.entered:
			case <-time.After(2 * time.Second):
				t.Fatal("startup recovery did not reach the lab")
			}
			var path string
			switch fault {
			case "journal_write":
				path = filepath.Join(root, "journals", id+".json")
			case "job_write":
				path = filepath.Join(root, "jobs", id+".json")
			case "event_append":
				path = filepath.Join(root, "events", id+".jsonl")
			}
			if fault != "event_append" {
				if err = os.Rename(path, path+".original"); err != nil {
					t.Fatal(err)
				}
			}
			if err = os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			close(backend.release)
			s.children.Wait()
			job, err := s.Job(id)
			if err != nil {
				t.Fatal(err)
			}
			if job.Error == nil || job.Error.Code == "" {
				t.Errorf("background recovery discarded durability failure: %+v", job)
			}
			if job.State == model.Succeeded || job.Result == nil || job.Result.Outcome != model.Error ||
				job.Result.ExitCode == nil || *job.Result.ExitCode != ExitInternal || job.Result.ReportID != "" {
				t.Errorf("background recovery lost original nonpass result: %+v", job)
			}
			if !s.recoveryBlocked(device) {
				t.Error("background durability failure left the device unblocked")
			}
		})
	}
}

func seedInterruptedRestoration(t *testing.T, root, id, device string, pending bool) {
	t.Helper()
	ws, err := store.OpenWorkspace(root)
	if err != nil {
		t.Fatal(err)
	}
	job := model.Job{
		Schema: model.JobSchema, ID: id, Request: model.JobRequest{
			Operation: model.Simulate, ArtifactID: strings.Repeat("f", 32), DeviceID: device, ScenarioID: "stock_control",
		},
		State: model.Restoring, Result: &model.JobResult{
			Outcome: model.Error, Summary: "target restoration is pending; recovery is pending",
			Coverage: []string{"lab.action.performed:unavailable"},
			ExitCode: intPtr(ExitInternal), CoverageStatus: "unavailable",
		},
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
	if err = ws.SaveJob(job); err != nil {
		_ = ws.Close()
		t.Fatal(err)
	}
	data, err := json.Marshal(lab.Lease{JobID: id, DeviceHandle: device, Pending: pending})
	if err != nil {
		_ = ws.Close()
		t.Fatal(err)
	}
	if err = ws.SaveJournal(store.Journal{JobID: id, DeviceID: device, Pending: pending, Data: data}); err != nil {
		_ = ws.Close()
		t.Fatal(err)
	}
	if err = ws.Close(); err != nil {
		t.Fatal(err)
	}
}

func intPtr(v int) *int { return &v }

func assertReconciledInterruptedResult(t *testing.T, job model.Job) {
	t.Helper()
	if job.State != model.Interrupted || job.Result == nil || job.Result.Outcome != model.Error ||
		job.Result.ExitCode == nil || *job.Result.ExitCode != ExitInternal || job.Result.CoverageStatus != "incomplete" {
		t.Fatalf("verified restoration did not preserve the interrupted nonpass result: state=%q result=%+v", job.State, job.Result)
	}
	actionCoverage, restorationCoverage := 0, 0
	for _, coverage := range job.Result.Coverage {
		switch coverage {
		case "lab.action.performed:unavailable":
			actionCoverage++
		case "lab.restoration:observed":
			restorationCoverage++
		}
	}
	if actionCoverage != 1 || restorationCoverage != 1 {
		t.Fatalf("reconciled coverage = %v, want action unavailable and one observed restoration", job.Result.Coverage)
	}
}

func TestMissingRestorationJournalStaysBlockedAcrossRestarts(t *testing.T) {
	root := filepath.Join(t.TempDir(), "ws")
	id, device := strings.Repeat("a", 32), strings.Repeat("b", 32)
	ws, err := store.OpenWorkspace(root)
	if err != nil {
		t.Fatal(err)
	}
	job := model.Job{
		Schema: model.JobSchema, ID: id, State: model.Restoring,
		Request: model.JobRequest{
			Operation: model.Simulate, ArtifactID: strings.Repeat("f", 32),
			DeviceID: device, ScenarioID: "stock_control",
		},
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
	if err = ws.SaveJob(job); err != nil {
		t.Fatal(err)
	}
	if err = ws.Close(); err != nil {
		t.Fatal(err)
	}

	for restart := 0; restart < 2; restart++ {
		s, err := New(Config{WorkspaceRoot: root, LabBackend: fakeLab{}})
		if err != nil {
			t.Fatal(err)
		}
		if !s.recoveryBlocked(device) {
			t.Fatalf("restart %d admitted device with missing restoration journal", restart+1)
		}
		pending, err := s.Restorations(operator)
		if err != nil {
			t.Fatal(err)
		}
		if len(pending) != 1 || pending[0].JobID != id || pending[0].DeviceID != device ||
			!pending[0].Pending || pending[0].Error == "" {
			t.Fatalf("restart %d did not surface missing restoration evidence: %+v", restart+1, pending)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		err = s.Close(ctx)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestQueuedAndWaitingSimulationsWithoutJournalDoNotBlockDevice(t *testing.T) {
	s := newTestService(t, "")
	device := strings.Repeat("c", 32)
	for i, state := range []model.JobState{model.Queued, model.WaitingForConsent} {
		job := model.Job{
			Schema: model.JobSchema, ID: strings.Repeat(string(rune('d'+i)), 32), State: state,
			Request: model.JobRequest{
				Operation: model.Simulate, ArtifactID: strings.Repeat("f", 32),
				DeviceID: device, ScenarioID: "stock_control",
			},
			CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
		}
		if err := s.ws.SaveJob(job); err != nil {
			t.Fatal(err)
		}
	}
	if s.recoveryBlocked(device) {
		t.Fatal("ordinary queued/waiting simulations without journals blocked the device")
	}
}
func TestLiveLostPendingJournalStaysBlocked(t *testing.T) {
	s := newTestService(t, "")
	id, device := strings.Repeat("d", 32), strings.Repeat("e", 32)
	job := model.Job{
		Schema: model.JobSchema, ID: id, State: model.Restoring,
		Request: model.JobRequest{
			Operation: model.Simulate, ArtifactID: strings.Repeat("f", 32),
			DeviceID: device, ScenarioID: "stock_control",
		},
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
	if err := s.ws.SaveJob(job); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(lab.Lease{JobID: id, DeviceHandle: device, Pending: true})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.ws.SaveJournal(store.Journal{JobID: id, DeviceID: device, Pending: true, Data: data}); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(filepath.Join(s.root, "journals", id+".json")); err != nil {
		t.Fatal(err)
	}
	if !s.recoveryBlocked(device) {
		t.Fatal("live restoration job became unblocked after its pending journal disappeared")
	}
	pending, err := s.Restorations(operator)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 || pending[0].JobID != id || !pending[0].Pending || pending[0].Error == "" {
		t.Fatalf("missing live restoration journal was not surfaced: %+v", pending)
	}
}

func TestStartupRecoveryReconcilesInterruptedPendingRestorationResult(t *testing.T) {
	root := filepath.Join(t.TempDir(), "ws")
	id, device := strings.Repeat("a", 32), strings.Repeat("b", 32)
	seedInterruptedRestoration(t, root, id, device, true)
	s, err := New(Config{WorkspaceRoot: root, LabBackend: completingRecoveryLab{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = s.Close(ctx)
	})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		recovering := s.recovering
		s.mu.Unlock()
		journal, jerr := s.ws.LoadJournal(id)
		if jerr != nil {
			t.Fatal(jerr)
		}
		if !recovering && !journal.Pending {
			job, gerr := s.Job(id)
			if gerr != nil {
				t.Fatal(gerr)
			}
			assertReconciledInterruptedResult(t, job)
			if _, err = s.RecoverRestorations(context.Background(), operator); err != nil {
				t.Fatal(err)
			}
			recovered, gerr := s.Job(id)
			if gerr != nil {
				t.Fatal(gerr)
			}
			assertReconciledInterruptedResult(t, recovered)
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("startup recovery did not settle the verified journal")
}

func TestStartupReconcilesClearedJournalWithStalePendingResult(t *testing.T) {
	root := filepath.Join(t.TempDir(), "ws")
	id, device := strings.Repeat("c", 32), strings.Repeat("d", 32)
	seedInterruptedRestoration(t, root, id, device, false)
	s, err := New(Config{WorkspaceRoot: root, LabBackend: completingRecoveryLab{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = s.Close(ctx)
	})
	job, err := s.Job(id)
	if err != nil {
		t.Fatal(err)
	}
	assertReconciledInterruptedResult(t, job)
	if _, err = s.RecoverRestorations(context.Background(), operator); err != nil {
		t.Fatal(err)
	}
	job, err = s.Job(id)
	if err != nil {
		t.Fatal(err)
	}
	assertReconciledInterruptedResult(t, job)
	journal, err := s.ws.LoadJournal(id)
	if err != nil || journal.Pending {
		t.Fatalf("cleared journal changed during reconciliation: pending=%v err=%v", journal.Pending, err)
	}
}
func TestBundletoolCapabilityAcceptsReadableNonExecutableJar(t *testing.T) {
	s := newTestService(t, "")
	dir := t.TempDir()
	jarPath := filepath.Join(dir, "bundletool.jar")
	file, err := os.Create(jarPath)
	if err != nil {
		t.Fatal(err)
	}
	archive := zip.NewWriter(file)
	entry, err := archive.Create("META-INF/MANIFEST.MF")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = entry.Write([]byte("Manifest-Version: 1.0\n")); err != nil {
		t.Fatal(err)
	}
	if err = archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err = file.Close(); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(jarPath, 0o400); err != nil {
		t.Fatal(err)
	}
	capability := s.hostCapability("host.bundletool", jarPath, []model.Platform{model.Android})
	if capability.Status != "ready" {
		t.Fatalf("readable non-executable JAR status = %q, want ready: %s", capability.Status, capability.Reason)
	}
	for name, path := range map[string]string{
		"absent":    filepath.Join(dir, "missing.jar"),
		"directory": dir,
	} {
		if capability = s.hostCapability("host.bundletool", path, []model.Platform{model.Android}); capability.Status == "ready" {
			t.Fatalf("%s path reported ready", name)
		}
	}
	symlink := filepath.Join(dir, "bundletool-link.jar")
	if err = os.Symlink(jarPath, symlink); err != nil {
		t.Fatal(err)
	}
	if capability = s.hostCapability("host.bundletool", symlink, []model.Platform{model.Android}); capability.Status == "ready" {
		t.Fatal("symlinked JAR reported ready")
	}
	if capability = s.hostCapability("host.java", jarPath, []model.Platform{model.Android}); capability.Status == "ready" {
		t.Fatal("non-executable Java path reported ready")
	}
}
func TestConfiguredJavaPathDrivesJarToolDoctorProbes(t *testing.T) {
	root := t.TempDir()
	toolPrefix := filepath.Join(root, "tools")
	for _, name := range []string{"apktool", "bundletool"} {
		dir := filepath.Join(toolPrefix, name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name+".jar"), []byte("jar fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	javaPath := filepath.Join(root, "java")
	if err := os.WriteFile(javaPath, []byte("#!/bin/sh\nprintf '3.0.3 1.18.3\\n'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	newConfigured := func(name, java string) *Service {
		t.Helper()
		s, err := New(Config{
			WorkspaceRoot: filepath.Join(root, name), ToolPrefix: toolPrefix, JavaPath: java,
			ToolPaths: map[string]string{
				"apktool":    filepath.Join(toolPrefix, "apktool", "apktool.jar"),
				"bundletool": filepath.Join(toolPrefix, "bundletool", "bundletool.jar"),
			},
			LabBackend: fakeLab{},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_ = s.Close(ctx)
		})
		return s
	}
	capability := func(t *testing.T, s *Service, name string) model.Capability {
		t.Helper()
		result, err := s.Capabilities(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range result.Capabilities {
			if c.ID == name {
				return c
			}
		}
		t.Fatalf("capability %q missing", name)
		return model.Capability{}
	}
	configured := newConfigured("configured", javaPath)
	for _, name := range []string{"tool.apktool", "tool.bundletool"} {
		if got := capability(t, configured, name); got.Status != "ready" {
			t.Fatalf("%s status = %q (%s), want ready", name, got.Status, got.Reason)
		}
	}
	unconfigured := newConfigured("unconfigured", "")
	if got := capability(t, unconfigured, "tool.bundletool"); got.Status != "missing" || got.Reason != "Java runtime is unavailable" {
		t.Fatalf("unconfigured Java status/reason = %q/%q", got.Status, got.Reason)
	}
}
func TestUploadUsesConfiguredJavaPathForBundletool(t *testing.T) {
	javaPath := filepath.Join(t.TempDir(), "java")
	bundletoolPath := filepath.Join(t.TempDir(), "bundletool.jar")
	var process jobs.ProcessSpec
	s, err := New(Config{
		WorkspaceRoot: filepath.Join(t.TempDir(), "ws"),
		JavaPath:      javaPath,
		ToolPaths:     map[string]string{"bundletool": bundletoolPath},
		Inspector: ingest.Options{Runner: func(_ context.Context, spec jobs.ProcessSpec) (jobs.ProcessResult, error) {
			process = spec
			return jobs.ProcessResult{Stdout: []byte(`<manifest package="com.example.fixture" versionName="1" versionCode="1"><application/></manifest>`)}, nil
		}},
		LabBackend: fakeLab{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = s.Close(ctx)
	})
	var artifact bytes.Buffer
	archive := zip.NewWriter(&artifact)
	for name, content := range map[string][]byte{
		"base/manifest/AndroidManifest.xml": []byte("compiled manifest"),
		"base/dex/classes.dex":              []byte("dex fixture"),
	} {
		entry, createErr := archive.Create(name)
		if createErr != nil {
			t.Fatal(createErr)
		}
		if _, writeErr := entry.Write(content); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	if err = archive.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Upload(context.Background(), operator, bytes.NewReader(artifact.Bytes()), "fixture.aab", nil); err != nil {
		t.Fatal(err)
	}
	if process.Executable != javaPath || len(process.Args) < 3 || process.Args[0] != "-jar" || process.Args[1] != bundletoolPath {
		t.Fatalf("bundletool process = %+v, Java path should be %q", process, javaPath)
	}
}
func TestJadxPartialOutputOnErrorIsStoredGatedAndFailed(t *testing.T) {
	jadx := filepath.Join(t.TempDir(), "jadx")
	if err := os.WriteFile(jadx, []byte("test runner target"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{
		WorkspaceRoot: filepath.Join(t.TempDir(), "ws"),
		Engine: engines.Config{
			Tools: map[string]string{"jadx": jadx},
			Runner: func(_ context.Context, spec jobs.ProcessSpec) (jobs.ProcessResult, error) {
				if err := os.MkdirAll(filepath.Join(spec.Dir, "sources", "com", "example"), 0o700); err != nil {
					return jobs.ProcessResult{}, err
				}
				if err := os.WriteFile(filepath.Join(spec.Dir, "sources", "com", "example", "Main.java"), []byte("package com.example;\nclass Main {}\n"), 0o600); err != nil {
					return jobs.ProcessResult{}, err
				}
				return jobs.ProcessResult{ExitCode: 3, Stderr: []byte("JADX: 7 errors")}, nil
			},
		},
		LabBackend: fakeLab{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = s.Close(ctx)
	})
	art := seedArtifact(t, s, "com.example.app", signerA)
	grant, err := s.Consent(context.Background(), operator, consentFor(art, "decompile"))
	if err != nil {
		t.Fatal(err)
	}
	job, err := s.CreateJob(context.Background(), operator, model.JobRequest{
		Operation: model.Decompile, ArtifactID: art.Identity.ID, ConsentID: grant.Consent.ID,
		Options: model.AnalysisOptions{Backend: "jadx"},
	})
	if err != nil {
		t.Fatal(err)
	}
	final := waitTerminal(t, s, job.ID)
	if final.State != model.Failed || final.Result == nil || final.Result.Outcome != model.Error ||
		final.Result.PolicyPassed == nil || *final.Result.PolicyPassed || final.Result.ExitCode == nil || *final.Result.ExitCode != ExitToolchain {
		t.Fatalf("partial backend job did not fail truthfully: %+v", final)
	}
	report, err := s.Report(job.ID)
	if err != nil || report.Outcome != model.Error || len(report.Limitations) == 0 {
		t.Fatalf("error report = %+v, err = %v", report, err)
	}
	if _, err = s.GeneratedFiles(agent, job.ID, model.PageRequest{}); status(err) != 403 {
		t.Fatalf("partial sources were not source-gated: status %d", status(err))
	}
	files, err := s.GeneratedFiles(operator, job.ID, model.PageRequest{})
	if err != nil || len(files.Items) != 1 || files.Items[0].Path != "sources/com/example/Main.java" {
		t.Fatalf("partial indexed files = %+v, err = %v", files.Items, err)
	}
	content, err := s.ReadFile(context.Background(), operator, job.ID, files.Items[0].ID, 1, 20)
	if err != nil || !strings.Contains(content.Text, "class Main") {
		t.Fatalf("partial source content = %+v, err = %v", content, err)
	}
}

func TestIOSFlutterAOTRefusalAndReadFailureHaveDistinctOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name      string
		encrypted bool
		missing   bool
		outcome   model.Outcome
		state     model.JobState
		exitCode  int
	}{
		{name: "encrypted selected image", encrypted: true, outcome: model.Unsupported, state: model.Succeeded, exitCode: 1},
		{name: "missing selected image", missing: true, outcome: model.Error, state: model.Failed, exitCode: ExitToolchain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestService(t, "")
			art, err := s.ws.ImportArtifact(strings.NewReader("retained iOS fixture:"+t.Name()), model.Artifact{
				Schema: model.ArtifactSchema, Kind: "ipa",
				Identity: model.ArtifactIdentity{AppID: "com.example.fixture", Platform: model.IOS,
					Signing: &model.SigningEvidence{SHA256: signerA, Status: "verified"}},
			})
			if err != nil {
				t.Fatal(err)
			}
			mainImage := "Payload/fixture.app/fixture"
			aotImage := "Payload/fixture.app/Frameworks/App.framework/App"
			for _, path := range []string{mainImage, aotImage} {
				if path == aotImage && tc.missing {
					continue
				}
				full := filepath.Join(s.treePath(art.Identity.ID), filepath.FromSlash(path))
				if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(full, []byte("static fixture"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			rec := &inspectionRecord{
				Schema: inspectionSchema, ArtifactID: art.Identity.ID, ArtifactSHA256: art.Identity.SHA256,
				InspectedAt: time.Now().UTC(),
				Inspection: ingest.Inspection{
					Kind: "ipa", Identity: ingest.Identity{AppID: art.Identity.AppID, Platform: "ios", SignerSHA256: signerA},
					IOS: &ingest.IOSMetadata{Executable: "fixture"},
					CodeImages: []ingest.CodeImage{
						{Path: mainImage, Architectures: []string{"arm64"}},
						{Path: aotImage, Architectures: []string{"arm64"}, Encrypted: tc.encrypted},
						{Path: "Payload/fixture.app/Frameworks/Other.framework/Other", Architectures: []string{"arm64"}, Encrypted: true},
					},
				},
			}
			if err := writeJSONAtomic(filepath.Join(s.inspectionDir(art.Identity.ID), "inspection.json"), rec); err != nil {
				t.Fatal(err)
			}
			grant, err := s.Consent(context.Background(), operator, consentFor(art, "decompile"))
			if err != nil {
				t.Fatal(err)
			}
			job, err := s.CreateJob(context.Background(), operator, model.JobRequest{
				Operation: model.Decompile, ArtifactID: art.Identity.ID, ConsentID: grant.Consent.ID,
				Options: model.AnalysisOptions{Backend: "r2flutter", ABI: "arm64"},
			})
			if err != nil {
				t.Fatal(err)
			}
			final := waitTerminal(t, s, job.ID)
			if final.State != tc.state || final.Result == nil || final.Result.Outcome != tc.outcome ||
				final.Result.CoverageStatus != "incomplete" || final.Result.PolicyPassed == nil || *final.Result.PolicyPassed ||
				final.Result.ExitCode == nil || *final.Result.ExitCode != tc.exitCode {
				t.Fatalf("decompile classification = %+v, result = %+v", final, final.Result)
			}
			report, err := s.Report(job.ID)
			if err != nil || report.Outcome != tc.outcome || len(report.Limitations) == 0 {
				t.Fatalf("decompile report = %+v, err = %v", report, err)
			}
			outputIndex := -1
			for i, check := range report.Checks {
				if check.ID == "decompile.output" {
					outputIndex = i
					break
				}
			}
			if outputIndex < 0 || report.Checks[outputIndex].Outcome != tc.outcome {
				t.Fatalf("decompile output classification = %+v", report.Checks)
			}
			if tc.encrypted && report.Checks[outputIndex].Reason != "encrypted_image" {
				t.Fatalf("encrypted refusal reason = %q", report.Checks[outputIndex].Reason)
			}
			files, err := s.GeneratedFiles(operator, job.ID, model.PageRequest{})
			if err != nil || len(files.Items) != 0 {
				t.Fatalf("refused input generated files = %+v, err = %v", files.Items, err)
			}
		})
	}
}
