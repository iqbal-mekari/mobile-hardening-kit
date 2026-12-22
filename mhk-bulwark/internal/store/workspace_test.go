package store

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

func TestImportUsesServerIdentityAndPersistsBytes(t *testing.T) {
	w, e := OpenWorkspace(filepath.Join(t.TempDir(), "ws"))
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	a, e := w.ImportArtifact(bytes.NewReader([]byte("private source")), model.Artifact{Identity: model.ArtifactIdentity{ID: "caller-path", SHA256: "caller-hash"}, Kind: "apk"})
	if e != nil {
		t.Fatal(e)
	}
	if a.Identity.ID == "caller-path" || len(a.Identity.SHA256) != 64 {
		t.Fatalf("identity not server-bound: %+v", a.Identity)
	}
	p, e := w.ArtifactPath(a.Identity.ID)
	if e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(p)
	if e != nil || string(b) != "private source" {
		t.Fatalf("stored bytes %q, %v", b, e)
	}
	if st, e := os.Stat(p); e != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("file mode: %v %v", st, e)
	}
	if e = w.Close(); e != nil {
		t.Fatal(e)
	}
	base := filepath.Dir(filepath.Dir(filepath.Dir(p)))
	w, e = OpenWorkspace(base)
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	got, e := w.Artifact(a.Identity.ID)
	if e != nil || got.Identity.SHA256 != a.Identity.SHA256 {
		t.Fatalf("restored artifact: %+v %v", got, e)
	}
}

func TestEnrichArtifactPreservesImportedIdentityAndSize(t *testing.T) {
	w, err := OpenWorkspace(filepath.Join(t.TempDir(), "ws"))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	original, err := w.ImportArtifact(bytes.NewReader([]byte("apk bytes")), model.Artifact{})
	if err != nil {
		t.Fatal(err)
	}
	enriched, err := w.EnrichArtifact(original.Identity.ID, model.Artifact{
		Identity: model.ArtifactIdentity{ID: "other", SHA256: "bad", AppID: "com.example.app", Platform: model.Android, Architecture: []string{"arm64-v8a"}, Version: "1.2.3", Build: "47"},
		Kind:     "apk", Size: 999,
	})
	if err != nil {
		t.Fatal(err)
	}
	if enriched.Identity.ID != original.Identity.ID || enriched.Identity.SHA256 != original.Identity.SHA256 || enriched.Size != original.Size || enriched.Kind != "apk" || enriched.Identity.AppID != "com.example.app" || enriched.Identity.Version != "1.2.3" || enriched.Identity.Build != "47" {
		t.Fatalf("unexpected enriched artifact: %+v", enriched)
	}
	path, err := w.ArtifactPath(original.Identity.ID)
	if err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil || string(contents) != "apk bytes" {
		t.Fatalf("imported bytes changed: %q, %v", contents, err)
	}
}

func TestConsumeConsentChecksScopeAndPreventsReplay(t *testing.T) {
	w, err := OpenWorkspace(filepath.Join(t.TempDir(), "ws"))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	now := time.Now().UTC()
	c := model.Consent{ID: "consent-1", AppID: "com.example.app", ArtifactSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", VariantSHA256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", SigningIdentity: "signer", DeviceID: "device-1", Actions: []string{"detect"}, ExpiresAt: now.Add(time.Hour), UsesRemaining: 1}
	if err := w.SaveConsent(c); err != nil {
		t.Fatal(err)
	}
	scope := ConsentScope{Action: "detect", AppID: c.AppID, ArtifactSHA256: c.ArtifactSHA256, VariantSHA256: c.VariantSHA256, SigningIdentity: c.SigningIdentity, DeviceID: c.DeviceID}
	invalidScopes := []ConsentScope{
		{Action: "decompile", AppID: c.AppID, ArtifactSHA256: c.ArtifactSHA256, VariantSHA256: c.VariantSHA256, SigningIdentity: c.SigningIdentity, DeviceID: c.DeviceID},
		{Action: "detect", AppID: "other-app", ArtifactSHA256: c.ArtifactSHA256, VariantSHA256: c.VariantSHA256, SigningIdentity: c.SigningIdentity, DeviceID: c.DeviceID},
		{Action: "detect", AppID: c.AppID, ArtifactSHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", VariantSHA256: c.VariantSHA256, SigningIdentity: c.SigningIdentity, DeviceID: c.DeviceID},
		{Action: "detect", AppID: c.AppID, ArtifactSHA256: c.ArtifactSHA256, VariantSHA256: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", SigningIdentity: c.SigningIdentity, DeviceID: c.DeviceID},
		{Action: "detect", AppID: c.AppID, ArtifactSHA256: c.ArtifactSHA256, VariantSHA256: c.VariantSHA256, SigningIdentity: "other-signer", DeviceID: c.DeviceID},
		{Action: "detect", AppID: c.AppID, ArtifactSHA256: c.ArtifactSHA256, VariantSHA256: c.VariantSHA256, SigningIdentity: c.SigningIdentity, DeviceID: "other-device"},
	}
	for _, invalid := range invalidScopes {
		if _, err := w.ConsumeConsent(c.ID, invalid, now); err == nil {
			t.Fatalf("accepted mismatched consent scope: %+v", invalid)
		}
	}
	if _, err := w.ConsumeConsent(c.ID, scope, c.ExpiresAt); err == nil {
		t.Fatal("accepted expired consent")
	}
	if _, err := w.ConsumeConsent(c.ID, scope, now); err != nil {
		t.Fatal(err)
	}
	if _, err := w.ConsumeConsent(c.ID, scope, now); err == nil {
		t.Fatal("replayed one-use consent")
	}
	if _, err := w.ConsumeConsent(c.ID, ConsentScope{Action: "decompile", AppID: c.AppID, ArtifactSHA256: c.ArtifactSHA256, SigningIdentity: c.SigningIdentity, DeviceID: c.DeviceID}, now); err == nil {
		t.Fatal("accepted out-of-scope action")
	}
	listed, err := w.ListConsents()
	if err != nil || len(listed) != 1 || listed[0].ID != c.ID {
		t.Fatalf("listed consents = %+v, %v", listed, err)
	}
	c.ID = "consent-race"
	c.UsesRemaining = 1
	if err := w.SaveConsent(c); err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			_, err := w.ConsumeConsent(c.ID, scope, now)
			results <- err
		}()
	}
	successes := 0
	for i := 0; i < 2; i++ {
		if err := <-results; err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("successful concurrent consumes = %d, want 1", successes)
	}

}

func TestWaitingForConsentSurvivesWorkspaceRestore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ws")
	w, err := OpenWorkspace(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	j := model.Job{Schema: model.JobSchema, ID: "waiting-job", Request: model.JobRequest{Operation: model.Detect, ArtifactID: "owned-artifact"}, State: model.WaitingForConsent, CreatedAt: now, UpdatedAt: now}
	if err := w.SaveJob(j); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	w, err = OpenWorkspace(path)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	got, err := w.LoadJob(j.ID)
	if err != nil || got.State != model.WaitingForConsent {
		t.Fatalf("restored waiting job = %+v, %v", got, err)
	}
}
func TestUnsafeWorkspaceAndMalformedJobRejected(t *testing.T) {
	base := filepath.Join(t.TempDir(), "ws")
	if e := os.Mkdir(base, 0755); e != nil {
		t.Fatal(e)
	}
	// Mkdir's mode is filtered by umask; make the intended unsafe mode explicit.
	if e := os.Chmod(base, 0755); e != nil {
		t.Fatal(e)
	}
	if _, e := OpenWorkspace(base); e == nil {
		t.Fatal("accepted permissive workspace")
	}
	base = filepath.Join(t.TempDir(), "ws")
	w, e := OpenWorkspace(base)
	if e != nil {
		t.Fatal(e)
	}
	_ = w.Close()
	if e = os.WriteFile(filepath.Join(base, "jobs", "bad.json"), []byte("{"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = OpenWorkspace(base); e == nil {
		t.Fatal("accepted malformed persisted job")
	}
}

func TestInterruptedJobKeepsRestorationJournal(t *testing.T) {
	base := filepath.Join(t.TempDir(), "ws")
	w, e := OpenWorkspace(base)
	if e != nil {
		t.Fatal(e)
	}
	j := model.Job{Schema: model.JobSchema, ID: "job1", Request: model.JobRequest{Operation: model.Simulate, DeviceID: "device", ScenarioID: "scenario", ConsentID: "consent"}, State: model.Restoring, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	if e = w.SaveJob(j); e != nil {
		t.Fatal(e)
	}
	if e = w.SaveJournal(Journal{JobID: j.ID, DeviceID: "device", Pending: true, Data: []byte(`{"original":"state"}`)}); e != nil {
		t.Fatal(e)
	}
	_ = w.Close()
	w, e = OpenWorkspace(base)
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	got, e := w.LoadJob(j.ID)
	if e != nil || got.State != model.Interrupted {
		t.Fatalf("state %+v %v", got, e)
	}
	journal, e := w.LoadJournal(j.ID)
	if e != nil || !journal.Pending {
		t.Fatalf("journal %+v %v", journal, e)
	}
}
