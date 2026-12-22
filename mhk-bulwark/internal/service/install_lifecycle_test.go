package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRestartMarksNonterminalInstallationInterrupted(t *testing.T) {
	root := filepath.Join(t.TempDir(), "workspace")
	prefix := filepath.Join(t.TempDir(), "private-tools")
	first, err := New(Config{WorkspaceRoot: root, ToolPrefix: prefix, LabBackend: fakeLab{}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	id := "install-restart-fixture"
	created := time.Now().UTC().Add(-time.Minute)
	st := installState{Installation: Installation{ID: id, Tool: "demo", State: InstallRunning}, CreatedAt: created, UpdatedAt: created}
	if err := os.MkdirAll(filepath.Join(root, "installs"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := writeJSONAtomic(first.installPath(id), st); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	if err := first.Close(ctx); err != nil {
		cancel()
		t.Fatalf("close first service: %v", err)
	}
	cancel()

	restarted, err := New(Config{WorkspaceRoot: root, ToolPrefix: prefix, LabBackend: fakeLab{}})
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = restarted.Close(ctx)
	})
	got, err := restarted.Installation(id)
	if err != nil {
		t.Fatalf("Installation: %v", err)
	}
	if got.State != InstallInterrupted || got.Error == nil || got.Error.Code != "interrupted" {
		t.Fatalf("installation after restart = %+v, want interrupted with interrupted error", got)
	}
	if _, err := os.Stat(filepath.Join(restarted.tools.Prefix, "demo")); !os.IsNotExist(err) {
		t.Fatalf("restart promoted a tool: stat err=%v", err)
	}
	var persisted installState
	b, err := os.ReadFile(restarted.installPath(id))
	if err != nil || json.Unmarshal(b, &persisted) != nil {
		t.Fatalf("read persisted interrupted record: %v", err)
	}
	if persisted.State != InstallInterrupted || persisted.Error == nil || persisted.Error.Code != "interrupted" {
		t.Fatalf("persisted installation = %+v", persisted.Installation)
	}
}

func TestConcurrentSameToolInstallReturnsInstallInProgress(t *testing.T) {
	payload := []byte("deterministic-install-payload")
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])
	entered := make(chan struct{})
	release := make(chan struct{})
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		select {
		case <-entered:
		default:
			close(entered)
		}
		<-release
		_, _ = w.Write(payload)
	}))
	defer server.Close()
	manifest := filepath.Join(t.TempDir(), "pins.json")
	manifestBytes := []byte(`{"schemaVersion":1,"tools":{"demo":{"kind":"jar","version":"1","revision":"rev-1","source":"` + server.URL + `","sha256":"` + digest + `","license":"test","platforms":["darwin"],"installable":true}}}`)
	if err := os.WriteFile(manifest, manifestBytes, 0600); err != nil {
		t.Fatal(err)
	}
	prefixBase, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{WorkspaceRoot: filepath.Join(t.TempDir(), "workspace"), ToolPrefix: filepath.Join(prefixBase, "private"), ToolManifest: manifest, LabBackend: fakeLab{}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer func() {
		unblock()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = s.Close(ctx)
	}()
	s.tools.Client = server.Client()
	first, err := s.InstallTool(context.Background(), operator, "demo")
	if err != nil || first.State != InstallQueued {
		t.Fatalf("first install = %+v, %v", first, err)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		unblock()
		got, statusErr := s.Installation(first.ID)
		if statusErr != nil {
			t.Fatalf("first installation did not reach download barrier; status lookup failed: %v", statusErr)
		}
		t.Fatalf("first installation did not reach download barrier; public status=%+v (install error=%+v)", got, got.Error)
	}
	_, err = s.InstallTool(context.Background(), operator, "demo")
	publicErr := AsError(err)
	if publicErr == nil || publicErr.Status != http.StatusConflict || publicErr.Code != "install_in_progress" {
		t.Fatalf("second install error = %v, want conflict/install_in_progress", err)
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("download requests = %d, want 1", got)
	}
	unblock()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		got, err := s.Installation(first.ID)
		if err == nil && installTerminal(got.State) {
			if got.State != InstallSucceeded {
				t.Fatalf("first installation ended in %q", got.State)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("first installation did not finish")
}
