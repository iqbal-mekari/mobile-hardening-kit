// Package runtimeinfo manages the private runtime descriptor that lets the CLI
// and MCP gateway find an already-running Bulwark service, and the ordered
// shutdown owned by whichever process started it.
//
// The descriptor is a hint, never an authority: a connection is only accepted
// after authenticated health proves the instance and workspace identity. A PID
// alone is never sufficient.
package runtimeinfo

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/client"
)

const (
	Schema         = "bulwark/runtime@1"
	RunDirName     = "run"
	DescriptorFile = "runtime.json"
	TokenFile      = "agent.token"
	maxFileBytes   = 4096
	maxConfigBytes = 256 << 10
)

var (
	// ErrNoDescriptor means no service has published a descriptor.
	ErrNoDescriptor = errors.New("no runtime descriptor")
	// ErrUnsafe means the descriptor location or files failed ownership,
	// permission or symlink checks. Such a descriptor is never used or deleted.
	ErrUnsafe = errors.New("runtime descriptor failed safety checks")

	hex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Descriptor is the non-secret half of the runtime hint. It deliberately
// carries no user name, hostname or host path.
type Descriptor struct {
	Schema      string    `json:"schema"`
	BaseURL     string    `json:"base_url"`
	InstanceID  string    `json:"instance_id"`
	WorkspaceID string    `json:"workspace_id"`
	PID         int       `json:"pid"`
	StartedAt   time.Time `json:"started_at"`
}

// Validate checks every field, including the exact loopback URL.
func (d Descriptor) Validate() error {
	if d.Schema != Schema || !hex32.MatchString(d.InstanceID) || !hex32.MatchString(d.WorkspaceID) || d.PID <= 0 || d.StartedAt.IsZero() {
		return errors.New("invalid runtime descriptor")
	}
	if _, err := client.ParseLoopbackURL(d.BaseURL); err != nil {
		return errors.New("invalid runtime descriptor URL")
	}
	return nil
}

// WorkspaceID derives a stable non-reversible identifier for a workspace root.
func WorkspaceID(root string) string {
	sum := sha256.Sum256([]byte("mhk-bulwark/workspace/v1\x00" + filepath.Clean(root)))
	return hex.EncodeToString(sum[:16])
}

// NewInstanceID returns a fresh 128-bit instance identifier.
func NewInstanceID() (string, error) { return randomHex(16) }

// NewSecret returns a fresh 256-bit hex secret (agent credential or one-use
// bootstrap secret).
func NewSecret() (string, error) { return randomHex(32) }

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", errors.New("secure randomness unavailable")
	}
	return hex.EncodeToString(b), nil
}

// RunDir is the private descriptor directory inside a workspace root.
func RunDir(root string) string { return filepath.Join(root, RunDirName) }

// BootstrapURL builds the browser URL. The one-use secret travels only in the
// fragment (never sent to the server, never logged).
func BootstrapURL(baseURL, secret string) (string, error) {
	u, err := client.ParseLoopbackURL(baseURL)
	if err != nil {
		return "", err
	}
	if !hex64.MatchString(secret) {
		return "", errors.New("bootstrap secret malformed")
	}
	return u.String() + "/#bootstrap=" + secret, nil
}

func checkDir(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 || fi.Mode().Perm()&0o077 != 0 || !ownedByCurrentUser(fi) {
		return ErrUnsafe
	}
	return nil
}

// EnsureDir creates (if needed) and verifies the private run directory. The
// workspace root itself must already exist and be private.
func EnsureDir(dir string) error {
	if err := checkDir(filepath.Dir(dir)); err != nil {
		return fmt.Errorf("workspace root: %w", unsafeOr(err))
	}
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return errors.New("run directory unavailable")
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return errors.New("run directory unavailable")
		}
	}
	if err := checkDir(dir); err != nil {
		return fmt.Errorf("run directory: %w", unsafeOr(err))
	}
	return nil
}

func unsafeOr(err error) error {
	if errors.Is(err, ErrUnsafe) {
		return ErrUnsafe
	}
	return errors.New("unavailable")
}

// ReadPrivateConfig reads a bounded owner configuration file from a private,
// current-user-owned directory without following symlinks.
func ReadPrivateConfig(path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, ErrUnsafe
	}
	path = filepath.Clean(path)
	if err := checkDir(filepath.Dir(path)); err != nil {
		return nil, ErrUnsafe
	}
	return readPrivateBounded(path, maxConfigBytes)
}

// readPrivate reads the runtime descriptor/token with their smaller fixed bound.
func readPrivate(path string) ([]byte, error) {
	return readPrivateBounded(path, maxFileBytes)
}

func readPrivateBounded(path string, maxBytes int64) ([]byte, error) {
	li, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrNoDescriptor
		}
		return nil, ErrUnsafe
	}
	if !li.Mode().IsRegular() || li.Mode().Perm()&^0o600 != 0 || !ownedByCurrentUser(li) || li.Size() > maxBytes {
		return nil, ErrUnsafe
	}
	f, err := openNoFollow(path)
	if err != nil {
		return nil, ErrUnsafe
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !os.SameFile(li, fi) || !fi.Mode().IsRegular() || fi.Mode().Perm()&^0o600 != 0 || !ownedByCurrentUser(fi) || fi.Size() > maxBytes {
		return nil, ErrUnsafe
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(b)) > maxBytes {
		return nil, ErrUnsafe
	}
	return b, nil
}

// Load reads and validates the descriptor and agent credential. Any symlink,
// foreign owner or group/other permission yields ErrUnsafe.
func Load(dir string) (Descriptor, string, error) {
	if err := checkDir(dir); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Descriptor{}, "", ErrNoDescriptor
		}
		return Descriptor{}, "", ErrUnsafe
	}
	if err := checkDir(filepath.Dir(dir)); err != nil {
		return Descriptor{}, "", ErrUnsafe
	}
	raw, err := readPrivate(filepath.Join(dir, DescriptorFile))
	if err != nil {
		return Descriptor{}, "", err
	}
	var d Descriptor
	dec := json.NewDecoder(bytesReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil || dec.More() || d.Validate() != nil {
		return Descriptor{}, "", ErrUnsafe
	}
	tok, err := readPrivate(filepath.Join(dir, TokenFile))
	if err != nil {
		if errors.Is(err, ErrNoDescriptor) {
			return Descriptor{}, "", ErrUnsafe
		}
		return Descriptor{}, "", err
	}
	t := trimNewline(string(tok))
	if !hex64.MatchString(t) {
		return Descriptor{}, "", ErrUnsafe
	}
	return d, t, nil
}

// Publish atomically writes the agent credential and then the descriptor
// (descriptor presence means ready). Callers must hold the workspace lock.
func Publish(dir string, d Descriptor, token string) error {
	if err := d.Validate(); err != nil {
		return err
	}
	if !hex64.MatchString(token) {
		return errors.New("agent credential malformed")
	}
	if err := EnsureDir(dir); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, TokenFile), []byte(token+"\n")); err != nil {
		return err
	}
	b, err := json.Marshal(d)
	if err != nil {
		return errors.New("descriptor could not be encoded")
	}
	if err := writeAtomic(filepath.Join(dir, DescriptorFile), append(b, '\n')); err != nil {
		_ = os.Remove(filepath.Join(dir, TokenFile))
		return err
	}
	return nil
}

func writeAtomic(path string, data []byte) error {
	suffix, err := randomHex(8)
	if err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(path), ".tmp-"+suffix)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("runtime file unavailable")
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return errors.New("runtime file unavailable")
	}
	if err := os.Rename(tmp, path); err != nil {
		return errors.New("runtime file unavailable")
	}
	ok = true
	return nil
}

// Purge removes descriptor files left by a previous owner. It is only valid
// for the process that just acquired the workspace lock (the lock proves any
// existing descriptor is stale). Only regular files owned by this user that
// match the fixed names are removed; anything else is left and reported.
func Purge(dir string) error {
	if err := checkDir(dir); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return ErrUnsafe
	}
	var bad bool
	for _, name := range []string{DescriptorFile, TokenFile} {
		p := filepath.Join(dir, name)
		fi, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil || !fi.Mode().IsRegular() || !ownedByCurrentUser(fi) {
			bad = true
			continue
		}
		if err := os.Remove(p); err != nil {
			bad = true
		}
	}
	if bad {
		return ErrUnsafe
	}
	return nil
}

// Remove deletes the descriptor and credential only if the descriptor still
// names instanceID, so an exiting owner never deletes a successor's files.
func Remove(dir, instanceID string) error {
	d, _, err := Load(dir)
	if errors.Is(err, ErrNoDescriptor) {
		return nil
	}
	if err != nil {
		return err
	}
	if d.InstanceID != instanceID {
		return nil
	}
	// Descriptor first: readers stop finding the service before the token goes.
	if err := os.Remove(filepath.Join(dir, DescriptorFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errors.New("descriptor could not be removed")
	}
	if err := os.Remove(filepath.Join(dir, TokenFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errors.New("credential could not be removed")
	}
	return nil
}
