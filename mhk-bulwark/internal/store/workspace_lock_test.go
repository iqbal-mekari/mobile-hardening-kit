package store

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWorkspaceLockExcludesConcurrentOwnerAndReopens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "workspace")
	first, err := OpenWorkspace(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = first.Close() })
	lockPath := filepath.Join(path, ".lock")
	before, err := os.Stat(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	if before.Mode().Perm() != 0600 {
		t.Fatalf("lock permissions = %04o", before.Mode().Perm())
	}

	const contenders = 8
	results := make(chan error, contenders)
	for i := 0; i < contenders; i++ {
		go func() {
			other, err := OpenWorkspace(path)
			if other != nil {
				_ = other.Close()
			}
			results <- err
		}()
	}
	for i := 0; i < contenders; i++ {
		if err := <-results; err == nil {
			t.Error("concurrent workspace owner was accepted")
		}
	}

	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(lockPath)
	if err != nil {
		t.Fatalf("lock file removed on close: %v", err)
	}
	if !os.SameFile(before, after) {
		t.Fatal("lock inode changed on close")
	}
	second, err := OpenWorkspace(path)
	if err != nil {
		t.Fatalf("reopen after close: %v", err)
	}
	t.Cleanup(func() { _ = second.Close() })
	reopened, err := os.Stat(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, reopened) {
		t.Fatal("lock inode changed on reopen")
	}
	if reopened.Mode().Perm() != 0600 {
		t.Fatalf("reopened lock permissions = %04o", reopened.Mode().Perm())
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestWorkspaceLockRejectsUnsafeLockPath(t *testing.T) {
	for _, setup := range []struct {
		name string
		make func(string) error
	}{
		{"dangling_symlink", func(p string) error { return os.Symlink("elsewhere", p) }},
		{"symlink", func(p string) error {
			target := filepath.Join(filepath.Dir(p), "target")
			if err := os.WriteFile(target, nil, 0600); err != nil {
				return err
			}
			return os.Symlink(target, p)
		}},
		{"hardlink", func(p string) error {
			target := filepath.Join(filepath.Dir(p), "target")
			if err := os.WriteFile(target, nil, 0600); err != nil {
				return err
			}
			return os.Link(target, p)
		}},
		{"directory", func(p string) error { return os.Mkdir(p, 0700) }},
	} {
		t.Run(setup.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "workspace")
			if err := os.Mkdir(root, 0700); err != nil {
				t.Fatal(err)
			}
			if err := setup.make(filepath.Join(root, ".lock")); err != nil {
				t.Fatal(err)
			}
			w, err := OpenWorkspace(root)
			if w != nil {
				_ = w.Close()
			}
			if err == nil {
				t.Fatal("unsafe lock path accepted")
			}
		})
	}
}

func TestWorkspaceLockReusesExistingEmptyFile(t *testing.T) {
	root := filepath.Join(t.TempDir(), "workspace")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(root, ".lock")
	if err := os.WriteFile(lockPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	w, err := OpenWorkspace(root)
	if err != nil {
		t.Fatalf("open existing empty lock: %v", err)
	}
	t.Cleanup(func() { _ = w.Close() })
	after, err := os.Stat(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) {
		t.Fatal("existing lock inode replaced")
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("repeated close: %v", err)
	}
}

func TestWorkspaceLockRejectsOtherPermissionsWithoutChangingMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits are not a Windows access-control contract")
	}
	for _, test := range []struct {
		name string
		mode os.FileMode
	}{
		{"no_access", 0000},
		{"read_only", 0400},
		{"write_only", 0200},
		{"owner_execute", 0700},
		{"group_read", 0640},
		{"world_write", 0666},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "workspace")
			if err := os.Mkdir(root, 0700); err != nil {
				t.Fatal(err)
			}
			lockPath := filepath.Join(root, ".lock")
			if err := os.WriteFile(lockPath, nil, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(lockPath, test.mode); err != nil {
				t.Fatal(err)
			}
			w, err := OpenWorkspace(root)
			if w != nil {
				_ = w.Close()
			}
			if err == nil {
				t.Error("lock with non-private or incomplete permissions accepted")
			}
			after, err := os.Stat(lockPath)
			if err != nil {
				t.Fatal(err)
			}
			if after.Mode().Perm() != test.mode {
				t.Fatalf("lock permissions changed from %04o to %04o", test.mode, after.Mode().Perm())
			}
		})
	}
}

func TestWorkspaceLockPreventsReplacementWhileHeldOnWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows handle sharing prevents rename and unlink")
	}
	lockPath := filepath.Join(t.TempDir(), ".lock")
	lock, err := acquireWorkspaceLock(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lock.Close() })
	if err := os.Rename(lockPath, lockPath+".moved"); err == nil {
		t.Fatal("held lock file renamed")
	}
	if err := os.Remove(lockPath); err == nil {
		t.Fatal("held lock file removed")
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(lockPath); err != nil {
		t.Fatalf("remove lock after closing handle: %v", err)
	}
}
