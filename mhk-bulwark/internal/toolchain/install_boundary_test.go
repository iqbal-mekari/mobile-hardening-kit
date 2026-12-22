package toolchain

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestInstallRejectsSymlinkedPrivatePrefixWithoutTouchingForeignSentinel(t *testing.T) {
	payload := []byte("pinned-tool-bytes-for-boundary-test")
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])
	manifest := writeManifest(t, "https://example.invalid/tool.jar", digest, "revision-1")
	base := t.TempDir()
	foreign := filepath.Join(base, "foreign")
	if err := os.Mkdir(foreign, 0700); err != nil {
		t.Fatal(err)
	}
	sentinelPath := filepath.Join(foreign, "sentinel")
	sentinel := []byte("pre-existing foreign data\n")
	if err := os.WriteFile(sentinelPath, sentinel, 0600); err != nil {
		t.Fatal(err)
	}
	prefix := filepath.Join(base, "private")
	if err := os.Symlink(foreign, prefix); err != nil {
		t.Fatal(err)
	}
	m := NewManager(prefix, manifest)
	var requests int
	m.Client = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		requests++
		return nil, errors.New("unsafe prefix reached download")
	})}
	installConsent := consent("demo", "revision-1", digest)
	if err := m.Install(context.Background(), "demo", installConsent); err == nil {
		t.Fatal("accepted symlinked private prefix")
	}
	if requests != 0 {
		t.Fatalf("download requests = %d, want none", requests)
	}
	got, err := os.ReadFile(sentinelPath)
	if err != nil {
		t.Fatalf("foreign sentinel missing: %v", err)
	}
	if string(got) != string(sentinel) {
		t.Fatalf("foreign sentinel changed: got %q, want %q", got, sentinel)
	}
	entries, err := os.ReadDir(foreign)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "sentinel" {
		t.Fatalf("foreign directory contents after rejection = %v, want sentinel only", entries)
	}
}
func TestCanceledStartedInstallCleansStagingAndPreservesPriorTool(t *testing.T) {
	payload := []byte("new pinned tool bytes")
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])
	entered := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
		_, _ = w.Write(payload)
	}))
	defer server.Close()
	prefix := filepath.Join(canonicalTestRoot(t, t.TempDir()), "private")
	priorDir := filepath.Join(prefix, "demo")
	if err := os.MkdirAll(priorDir, 0700); err != nil {
		t.Fatal(err)
	}
	prior := []byte("previous installation")
	priorPath := filepath.Join(priorDir, "demo.jar")
	if err := os.WriteFile(priorPath, prior, 0600); err != nil {
		t.Fatal(err)
	}
	m := NewManager(prefix, writeManifest(t, server.URL, digest, ""))
	m.Client = server.Client()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Install(ctx, "demo", consent("demo", "", digest)) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		cancel()
		close(release)
		t.Fatal("installation did not reach download barrier")
	}
	cancel()
	close(release)
	if err := <-done; err == nil {
		t.Fatal("canceled started installation succeeded")
	}
	got, err := os.ReadFile(priorPath)
	if err != nil {
		t.Fatalf("prior installation missing: %v", err)
	}
	if string(got) != string(prior) {
		t.Fatalf("prior installation changed: got %q, want %q", got, prior)
	}
	entries, err := os.ReadDir(prefix)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "demo" {
		t.Fatalf("prefix entries after cancellation = %v, want prior tool only", entries)
	}
}
