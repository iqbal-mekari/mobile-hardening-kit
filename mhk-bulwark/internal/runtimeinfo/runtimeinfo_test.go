package runtimeinfo

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/client"
)

func newRoot(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "ws")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	return root
}

func descriptor(t *testing.T, root string) (Descriptor, string) {
	t.Helper()
	inst, _ := NewInstanceID()
	tok, _ := NewSecret()
	return Descriptor{
		Schema: Schema, BaseURL: "http://127.0.0.1:43210", InstanceID: inst,
		WorkspaceID: WorkspaceID(root), PID: os.Getpid(), StartedAt: time.Now().UTC(),
	}, tok
}

func publish(t *testing.T, root string) (Descriptor, string) {
	t.Helper()
	d, tok := descriptor(t, root)
	if err := Publish(RunDir(root), d, tok); err != nil {
		t.Fatal(err)
	}
	return d, tok
}

func TestPublishLoadRoundTripWithPrivateModesAndNoSecretInDescriptor(t *testing.T) {
	root := newRoot(t)
	d, tok := publish(t, root)
	dir := RunDir(root)
	for path, want := range map[string]os.FileMode{dir: 0o700, filepath.Join(dir, DescriptorFile): 0o600, filepath.Join(dir, TokenFile): 0o600} {
		fi, err := os.Stat(path)
		if err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s mode=%v err=%v want %v", filepath.Base(path), fi.Mode().Perm(), err, want)
		}
	}
	raw, _ := os.ReadFile(filepath.Join(dir, DescriptorFile))
	if strings.Contains(string(raw), tok) {
		t.Fatal("agent credential leaked into the descriptor")
	}
	got, gotTok, err := Load(dir)
	if err != nil || got.InstanceID != d.InstanceID || gotTok != tok {
		t.Fatalf("got=%+v err=%v", got, err)
	}
}

func TestLoadRejectsUnsafeFiles(t *testing.T) {
	cases := map[string]func(t *testing.T, root string){
		"group-readable token": func(t *testing.T, root string) {
			_ = os.Chmod(filepath.Join(RunDir(root), TokenFile), 0o640)
		},
		"world-readable descriptor": func(t *testing.T, root string) {
			_ = os.Chmod(filepath.Join(RunDir(root), DescriptorFile), 0o644)
		},
		"loose run dir":        func(t *testing.T, root string) { _ = os.Chmod(RunDir(root), 0o750) },
		"loose workspace root": func(t *testing.T, root string) { _ = os.Chmod(root, 0o755) },
		"symlinked descriptor": func(t *testing.T, root string) {
			p := filepath.Join(RunDir(root), DescriptorFile)
			real := filepath.Join(t.TempDir(), "elsewhere.json")
			b, _ := os.ReadFile(p)
			_ = os.WriteFile(real, b, 0o600)
			_ = os.Remove(p)
			_ = os.Symlink(real, p)
		},
		"symlinked run dir": func(t *testing.T, root string) {
			real := filepath.Join(t.TempDir(), "elsewhere")
			_ = os.Rename(RunDir(root), real)
			_ = os.Symlink(real, RunDir(root))
		},
		"non-loopback url": func(t *testing.T, root string) {
			p := filepath.Join(RunDir(root), DescriptorFile)
			b, _ := os.ReadFile(p)
			_ = os.WriteFile(p, []byte(strings.Replace(string(b), "127.0.0.1", "10.0.0.5", 1)), 0o600)
		},
		"unknown field": func(t *testing.T, root string) {
			p := filepath.Join(RunDir(root), DescriptorFile)
			b, _ := os.ReadFile(p)
			_ = os.WriteFile(p, []byte(strings.Replace(string(b), `{`, `{"extra":1,`, 1)), 0o600)
		},
		"malformed token": func(t *testing.T, root string) {
			_ = os.WriteFile(filepath.Join(RunDir(root), TokenFile), []byte("short\n"), 0o600)
		},
		"missing token": func(t *testing.T, root string) { _ = os.Remove(filepath.Join(RunDir(root), TokenFile)) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			root := newRoot(t)
			publish(t, root)
			mutate(t, root)
			if _, _, err := Load(RunDir(root)); !errors.Is(err, ErrUnsafe) {
				t.Fatalf("got %v, want ErrUnsafe", err)
			}
		})
	}
}

func TestLoadWithoutDescriptorIsNoDescriptor(t *testing.T) {
	root := newRoot(t)
	if _, _, err := Load(RunDir(root)); !errors.Is(err, ErrNoDescriptor) {
		t.Fatalf("no run dir: %v", err)
	}
	if err := EnsureDir(RunDir(root)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(RunDir(root)); !errors.Is(err, ErrNoDescriptor) {
		t.Fatalf("empty run dir: %v", err)
	}
}

func TestBootstrapURLCarriesSecretOnlyInFragment(t *testing.T) {
	secret, _ := NewSecret()
	u, err := BootstrapURL("http://127.0.0.1:5000", secret)
	if err != nil {
		t.Fatal(err)
	}
	before, frag, ok := strings.Cut(u, "#")
	if !ok || strings.Contains(before, secret) || frag != "bootstrap="+secret {
		t.Fatalf("bad URL shape")
	}
	if _, err := BootstrapURL("http://localhost:5000", secret); err == nil {
		t.Fatal("non-loopback base accepted")
	}
	if _, err := BootstrapURL("http://127.0.0.1:5000", "not hex"); err == nil {
		t.Fatal("malformed secret accepted")
	}
}

func probeReturning(h client.Health, err error) Probe {
	return func(context.Context, string, string) (client.Health, error) { return h, err }
}

func TestDiscoverRequiresAuthenticatedHealthNotAPid(t *testing.T) {
	root := newRoot(t)
	d, _ := publish(t, root) // PID is this live process
	ctx := context.Background()
	good := client.Health{Schema: client.HealthSchema, InstanceID: d.InstanceID, WorkspaceID: d.WorkspaceID}

	// Live PID but nothing answers: stale, not connected.
	if _, err := Discover(ctx, root, probeReturning(client.Health{}, client.ErrUnreachable)); !errors.Is(err, ErrStale) {
		t.Fatalf("live pid, dead port: %v", err)
	}
	// Something answers but rejects our credential.
	if _, err := Discover(ctx, root, probeReturning(client.Health{}, &client.APIError{Status: 401, Code: "unauthorized"})); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("401: %v", err)
	}
	// Answers with another instance or workspace.
	other := good
	other.InstanceID = strings.Repeat("0", 32)
	if _, err := Discover(ctx, root, probeReturning(other, nil)); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("foreign instance: %v", err)
	}
	other = good
	other.WorkspaceID = strings.Repeat("1", 32)
	if _, err := Discover(ctx, root, probeReturning(other, nil)); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("foreign workspace: %v", err)
	}
	// A server that is not speaking the contract.
	if _, err := Discover(ctx, root, probeReturning(client.Health{}, client.ErrInvalidResponse)); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("invalid response: %v", err)
	}
	// Proven identity.
	c, err := Discover(ctx, root, probeReturning(good, nil))
	if err != nil || c.Descriptor.InstanceID != d.InstanceID || c.Client == nil {
		t.Fatalf("good: %v", err)
	}
	c.Client.Close()
	// Discovery never deletes the descriptor; only a lock holder may purge.
	if _, _, err := Load(RunDir(root)); err != nil {
		t.Fatalf("discovery altered the descriptor: %v", err)
	}
}

func TestDiscoverUsesDescriptorHealthIdentityNotPathHash(t *testing.T) {
	root := newRoot(t)
	if _, err := Discover(context.Background(), root, nil); !errors.Is(err, ErrNoService) {
		t.Fatalf("got %v", err)
	}
	// A private descriptor may be found through a different path spelling; the
	// authenticated service identity, not a second root-derived hash, is trusted.
	other := newRoot(t)
	d, _ := publish(t, other)
	if err := os.Rename(RunDir(other), RunDir(root)); err != nil {
		t.Fatal(err)
	}
	health := client.Health{Schema: client.HealthSchema, InstanceID: d.InstanceID, WorkspaceID: d.WorkspaceID}
	c, err := Discover(context.Background(), root, probeReturning(health, nil))
	if err != nil {
		t.Fatalf("descriptor-matching service identity rejected: %v", err)
	}
	c.Client.Close()
}

func TestRemoveOnlyDeletesOwnInstance(t *testing.T) {
	root := newRoot(t)
	d, _ := publish(t, root)
	dir := RunDir(root)
	if err := Remove(dir, strings.Repeat("f", 32)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(dir); err != nil {
		t.Fatalf("successor's descriptor was removed: %v", err)
	}
	if err := Remove(dir, d.InstanceID); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{DescriptorFile, TokenFile} {
		if _, err := os.Lstat(filepath.Join(dir, n)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s still present", n)
		}
	}
}

func TestPurgeRemovesStaleFilesButNeverFollowsSymlinks(t *testing.T) {
	root := newRoot(t)
	publish(t, root)
	if err := Purge(RunDir(root)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(RunDir(root)); !errors.Is(err, ErrNoDescriptor) {
		t.Fatalf("got %v", err)
	}
	// A symlink in the descriptor slot is left alone and reported.
	victim := filepath.Join(t.TempDir(), "victim")
	_ = os.WriteFile(victim, []byte("keep"), 0o600)
	_ = os.Symlink(victim, filepath.Join(RunDir(root), DescriptorFile))
	if err := Purge(RunDir(root)); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("got %v", err)
	}
	if b, err := os.ReadFile(victim); err != nil || string(b) != "keep" {
		t.Fatal("symlink target was touched")
	}
	if err := Purge(filepath.Join(root, "absent")); err != nil {
		t.Fatalf("absent dir: %v", err)
	}
}

type fakeHTTP struct {
	log *[]string
	err error
}

func (f fakeHTTP) Shutdown(context.Context) error { *f.log = append(*f.log, "http"); return f.err }

type fakeSvc struct {
	log   *[]string
	err   error
	dirOK func() bool
}

func (f fakeSvc) Close(context.Context) error {
	*f.log = append(*f.log, "service")
	if f.dirOK != nil && !f.dirOK() {
		*f.log = append(*f.log, "descriptor-removed-too-early")
	}
	return f.err
}

func TestOwnerShutdownOrderAndDescriptorCleanup(t *testing.T) {
	root := newRoot(t)
	d, _ := publish(t, root)
	var log []string
	o := &Owner{
		Dir: RunDir(root), InstanceID: d.InstanceID,
		HTTP:    fakeHTTP{log: &log},
		Service: fakeSvc{log: &log, dirOK: func() bool { _, _, err := Load(RunDir(root)); return err == nil }},
	}
	if err := o.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Join(log, ",") != "http,service" {
		t.Fatalf("order: %v", log)
	}
	if _, _, err := Load(RunDir(root)); !errors.Is(err, ErrNoDescriptor) {
		t.Fatalf("descriptor not removed: %v", err)
	}
}

func TestOwnerIncompleteCleanupIsAnErrorAndStillDropsDescriptor(t *testing.T) {
	root := newRoot(t)
	d, _ := publish(t, root)
	var log []string
	o := &Owner{
		Dir: RunDir(root), InstanceID: d.InstanceID,
		HTTP:    fakeHTTP{log: &log},
		Service: fakeSvc{log: &log, err: errors.New("restoration pending at /Users/x/y")},
	}
	err := o.Shutdown(context.Background())
	if !errors.Is(err, ErrIncompleteCleanup) {
		t.Fatalf("clean exit reported despite failed close: %v", err)
	}
	if strings.Contains(err.Error(), "/Users/x") {
		t.Fatal("underlying path leaked")
	}
	if _, _, lerr := Load(RunDir(root)); !errors.Is(lerr, ErrNoDescriptor) {
		t.Fatal("descriptor of a dead server must not remain")
	}
	// HTTP shutdown failure must not skip the service close.
	log = nil
	o2 := &Owner{HTTP: fakeHTTP{log: &log, err: context.DeadlineExceeded}, Service: fakeSvc{log: &log}}
	if err := o2.Shutdown(context.Background()); !errors.Is(err, ErrIncompleteCleanup) || strings.Join(log, ",") != "http,service" {
		t.Fatalf("err=%v log=%v", err, log)
	}
	// Idempotent: the second call reports the same outcome and does not re-run.
	n := len(log)
	if err2 := o2.Shutdown(context.Background()); !errors.Is(err2, ErrIncompleteCleanup) || len(log) != n {
		t.Fatal("shutdown not idempotent")
	}
}

func TestReadPrivateConfigRequiresPrivateOwnedFilesAndParent(t *testing.T) {
	temp := t.TempDir()
	dir := filepath.Join(temp, "private")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "lab.json")
	if err := os.WriteFile(file, []byte(`{"schema":"bulwark/lab-config@1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPrivateConfig(file); err != nil {
		t.Fatalf("private config rejected: %v", err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPrivateConfig(link); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("symlink config accepted: %v", err)
	}
	loose := filepath.Join(dir, "loose")
	if err := os.Mkdir(loose, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o755); err != nil {
		t.Fatal(err)
	}
	looseFile := filepath.Join(loose, "lab.json")
	if err := os.WriteFile(looseFile, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(looseFile, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPrivateConfig(looseFile); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("config in non-private parent accepted: %v", err)
	}
	if err := os.Chmod(file, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPrivateConfig(file); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("group/world-readable config accepted: %v", err)
	}
}
