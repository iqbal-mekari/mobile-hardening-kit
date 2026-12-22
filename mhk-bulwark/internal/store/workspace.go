package store

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

var ErrNotFound = errors.New("stored item not found")
var ErrUnsafePath = errors.New("unsafe workspace path")

type Workspace struct {
	mu        sync.Mutex
	root      string
	lock      *os.File
	artifacts map[string]model.Artifact
	jobs      map[string]model.Job
	reports   map[string]model.Report
	readers   map[string]int
	pins      map[string]int
}

func OpenWorkspace(path string) (*Workspace, error) {
	if path == "" {
		p, e := os.UserConfigDir()
		if e != nil {
			return nil, e
		}
		path = filepath.Join(p, "mhk-bulwark")
	}
	abs, e := filepath.Abs(path)
	if e != nil {
		return nil, e
	}
	if e = os.MkdirAll(abs, 0700); e != nil {
		return nil, e
	}
	if e = secureDir(abs); e != nil {
		return nil, e
	}
	for _, d := range []string{"artifacts", "originals", "outputs", "jobs", "reports", "files", "consents", "journals", "events", "tmp"} {
		p := filepath.Join(abs, d)
		if e = os.Mkdir(p, 0700); e != nil && !errors.Is(e, os.ErrExist) {
			return nil, e
		}
		if e = secureDir(p); e != nil {
			return nil, e
		}
	}
	lf, e := acquireWorkspaceLock(filepath.Join(abs, ".lock"))
	if e != nil {
		return nil, fmt.Errorf("workspace already locked or unsafe: %w", e)
	}
	w := &Workspace{root: abs, lock: lf, artifacts: map[string]model.Artifact{}, jobs: map[string]model.Job{}, reports: map[string]model.Report{}, readers: map[string]int{}, pins: map[string]int{}}
	if e = w.restore(); e != nil {
		w.Close()
		return nil, e
	}
	return w, nil
}
func secureDir(p string) error {
	st, e := os.Lstat(p)
	if e != nil {
		return e
	}
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return ErrUnsafePath
	}
	if st.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("unsafe directory permissions: %s", p)
	}
	return nil
}
func (w *Workspace) Close() error {
	if w.lock == nil {
		return nil
	}
	e := w.lock.Close()
	w.lock = nil
	return e
}
func (w *Workspace) path(parts ...string) (string, error) {
	p := filepath.Join(append([]string{w.root}, parts...)...)
	rel, e := filepath.Rel(w.root, p)
	if e != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", ErrUnsafePath
	}
	return p, nil
}
func NewID() (string, error) { return randID() }

func randID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", fmt.Errorf("generate identifier: %w", err)
	}
	return hex.EncodeToString(value[:]), nil
}
func (w *Workspace) atomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if e := secureDir(dir); e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, ".write-")
	if e != nil {
		return e
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(data)
	}
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	return os.Rename(tmp, path)
}
func putJSON[T any](w *Workspace, dir, id string, v T) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	p, e := w.path(dir, id+".json")
	if e != nil {
		return e
	}
	return w.atomic(p, b)
}
func getJSON[T any](w *Workspace, dir, id string) (T, error) {
	var v T
	p, e := w.path(dir, id+".json")
	if e != nil {
		return v, e
	}
	st, e := os.Lstat(p)
	if e != nil {
		return v, e
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return v, ErrUnsafePath
	}
	b, e := os.ReadFile(p)
	if e != nil {
		return v, e
	}
	if e = json.Unmarshal(b, &v); e != nil {
		return v, e
	}
	return v, nil
}
func (w *Workspace) restore() error {
	entries, e := os.ReadDir(filepath.Join(w.root, "jobs"))
	if e != nil {
		return e
	}
	for _, x := range entries {
		if x.IsDir() || filepath.Ext(x.Name()) != ".json" {
			continue
		}
		id := strings.TrimSuffix(x.Name(), ".json")
		j, e := getJSON[model.Job](w, "jobs", id)
		if e != nil {
			return fmt.Errorf("malformed job %s: %w", id, e)
		}
		if j.ID != id {
			return fmt.Errorf("job ID mismatch")
		}
		switch j.State {
		case model.Queued, model.Running, model.Cancelling, model.Restoring:
			if j.State == model.Restoring && j.Request.Operation == model.Simulate {
				journalPath, pathErr := w.path("journals", id+".json")
				if pathErr != nil {
					return pathErr
				}
				if _, statErr := os.Lstat(journalPath); errors.Is(statErr, os.ErrNotExist) {
					if j.Error == nil {
						j.Error = &model.JobError{
							Code:    "restoration_journal_missing",
							Message: "restoration state is unresolved because its journal is missing",
						}
					}
					if j.Error.Details == nil {
						j.Error.Details = make(map[string]string)
					}
					j.Error.Details["restoration_journal_missing"] = "true"
				} else if statErr != nil {
					return statErr
				}
			}
			j.State = model.Interrupted
			j.UpdatedAt = time.Now().UTC()
			if e = putJSON(w, "jobs", id, j); e != nil {
				return e
			}
		}
		w.jobs[id] = j
	}
	es, e := os.ReadDir(filepath.Join(w.root, "artifacts"))
	if e != nil {
		return e
	}
	for _, x := range es {
		if x.IsDir() || filepath.Ext(x.Name()) != ".json" {
			continue
		}
		id := strings.TrimSuffix(x.Name(), ".json")
		a, e := getJSON[model.Artifact](w, "artifacts", id)
		if e != nil {
			return e
		}
		if a.Identity.ID != id {
			return errors.New("artifact ID mismatch")
		}
		w.artifacts[id] = a
	}
	return nil
}
func (w *Workspace) ImportArtifact(r io.Reader, a model.Artifact) (model.Artifact, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	id, e := randID()
	if e != nil {
		return a, e
	}
	a.Identity.ID = id
	a.Identity.SHA256 = ""
	p, e := w.path("originals", id)
	if e != nil {
		return a, e
	}
	if e = os.Mkdir(p, 0700); e != nil {
		return a, e
	}
	f, e := os.OpenFile(filepath.Join(p, "blob"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return a, e
	}
	h := sha256.New()
	n, e := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, (2<<30)+1))
	ce := f.Sync()
	_ = f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return a, e
	}
	if n > 2<<30 {
		return a, fmt.Errorf("artifact exceeds 2 GiB limit")
	}
	a.Size = n
	a.Identity.SHA256 = hex.EncodeToString(h.Sum(nil))
	a.ImportedAt = time.Now().UTC()
	if e = putJSON(w, "artifacts", id, a); e != nil {
		return a, e
	}
	w.artifacts[id] = a
	return a, nil
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// EnrichArtifact stores inspected metadata without changing server-owned
// identity or byte-derived size and import timestamp.
func (w *Workspace) EnrichArtifact(id string, inspected model.Artifact) (model.Artifact, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	current, ok := w.artifacts[id]
	if !ok {
		return model.Artifact{}, ErrNotFound
	}
	if inspected.Identity.VariantSHA256 != "" {
		if len(inspected.Identity.VariantSHA256) != 64 {
			return model.Artifact{}, fmt.Errorf("invalid inspected selection fingerprint")
		}
		if _, err := hex.DecodeString(inspected.Identity.VariantSHA256); err != nil || strings.ToLower(inspected.Identity.VariantSHA256) != inspected.Identity.VariantSHA256 {
			return model.Artifact{}, fmt.Errorf("invalid inspected selection fingerprint")
		}
	}
	if (inspected.Identity.VariantSHA256 == "") != (len(inspected.SelectedAPKs) == 0) {
		return model.Artifact{}, fmt.Errorf("incoherent inspected APK selection")
	}
	if current.Identity.VariantSHA256 != "" && (current.Identity.VariantSHA256 != inspected.Identity.VariantSHA256 || !equalStrings(current.SelectedAPKs, inspected.SelectedAPKs)) {
		return model.Artifact{}, fmt.Errorf("artifact selection is immutable")
	}
	if inspected.Identity.AppID != "" {
		current.Identity.AppID = inspected.Identity.AppID
	}
	if inspected.Identity.Platform != "" {
		current.Identity.Platform = inspected.Identity.Platform
	}
	if len(inspected.Identity.Architecture) != 0 {
		current.Identity.Architecture = append([]string(nil), inspected.Identity.Architecture...)
	}
	if inspected.Identity.Version != "" {
		current.Identity.Version = inspected.Identity.Version
	}
	if inspected.Identity.Build != "" {
		current.Identity.Build = inspected.Identity.Build
	}
	if inspected.Identity.Signing != nil {
		signing := *inspected.Identity.Signing
		current.Identity.Signing = &signing
	}
	current.Identity.VariantSHA256 = inspected.Identity.VariantSHA256
	current.SelectedAPKs = append([]string(nil), inspected.SelectedAPKs...)
	switch inspected.Kind {
	case "apk", "aab", "apks", "xapk", "ipa", "app":
		current.Kind = inspected.Kind
	}
	if err := putJSON(w, "artifacts", id, current); err != nil {
		return model.Artifact{}, err
	}
	w.artifacts[id] = current
	return current, nil
}
func (w *Workspace) Artifact(id string) (model.Artifact, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	a, ok := w.artifacts[id]
	if !ok {
		return a, ErrNotFound
	}
	return a, nil
}
func (w *Workspace) ListArtifacts() []model.Artifact {
	w.mu.Lock()
	defer w.mu.Unlock()
	r := make([]model.Artifact, 0, len(w.artifacts))
	for _, a := range w.artifacts {
		r = append(r, a)
	}
	return r
}
func (w *Workspace) ArtifactPath(id string) (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, ok := w.artifacts[id]; !ok {
		return "", ErrNotFound
	}
	p, e := w.path("originals", id, "blob")
	if e != nil {
		return "", e
	}
	return p, nil
}
