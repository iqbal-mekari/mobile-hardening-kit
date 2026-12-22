package lab

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIOSCommandInboxPublishIsAtomicAndNoReplace(t *testing.T) {
	data, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	session := strings.Repeat("a", 32)
	root, dir, err := iosInbox(data, session, true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	payload := []byte(`{"schema":"bulwark/lab-command@1","session_id":"` + session + `","artifact_sha256":"` + strings.Repeat("b", 64) + `","command":"report"}`)
	if err := publishIOSCommand(context.Background(), root, dir, payload); err != nil {
		t.Fatal(err)
	}
	final := dir + ".command.json"
	f, err := root.Open(final)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(f)
	f.Close()
	if err != nil || string(got) != string(payload) {
		t.Fatalf("published command = %q, err = %v", got, err)
	}
	info, err := root.Lstat(final)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("published mode = %v", info.Mode())
	}
	if _, err := root.Lstat(filepath.Join(filepath.Dir(dir), "."+session+".command.tmp")); !os.IsNotExist(err) {
		t.Fatalf("temporary file remains: %v", err)
	}
	if err := publishIOSCommand(context.Background(), root, dir, []byte("replacement")); err == nil {
		t.Fatal("a pending final command was overwritten")
	}
	f, err = root.Open(final)
	if err == nil {
		got, err = io.ReadAll(f)
		f.Close()
	}
	if err != nil || string(got) != string(payload) {
		t.Fatalf("pending command changed: %q, err = %v", got, err)
	}
}

func TestIOSCommandInboxRejectsSymlinkedDirectory(t *testing.T) {
	data := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(data, "Documents")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := iosInbox(data, strings.Repeat("c", 32), true); err == nil {
		t.Fatal("symlinked inbox parent was accepted")
	}
}

func TestIOSCommandInboxRejectsMalformedOversizedAndWrongBinding(t *testing.T) {
	session := strings.Repeat("d", 32)
	hash := strings.Repeat("e", 64)
	for name, raw := range map[string][]byte{
		"malformed":      []byte("{"),
		"oversized":      make([]byte, iosCommandInboxLimit+1),
		"wrong session":  []byte(`{"schema":"bulwark/lab-command@1","session_id":"` + strings.Repeat("f", 32) + `","artifact_sha256":"` + hash + `","command":"report"}`),
		"wrong artifact": []byte(`{"schema":"bulwark/lab-command@1","session_id":"` + session + `","artifact_sha256":"` + strings.Repeat("f", 64) + `","command":"report"}`),
	} {
		t.Run(name, func(t *testing.T) {
			if err := validateIOSCommandInbox(raw, session, hash); err == nil {
				t.Fatal("invalid inbox command was accepted")
			}
		})
	}
}

func TestIOSCommandInboxHonorsCancellationBeforeFilesystemAccess(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	driver := iosSimDriver{}
	if err := driver.writeCommandInbox(ctx, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled inbox write error = %v", err)
	}
}

func TestIOSCommandInboxBoundsPathAndSession(t *testing.T) {
	if _, _, err := iosInbox(t.TempDir(), "../escape", true); err == nil {
		t.Fatal("invalid session path was accepted")
	}
}
