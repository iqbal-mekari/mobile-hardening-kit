package store

import (
	"bufio"
	"encoding/json"
	"fmt"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
	"os"
	"path/filepath"
	"sort"
	"time"
)

const MaxEvents = 10000

type Journal struct {
	JobID     string          `json:"job_id"`
	DeviceID  string          `json:"device_id,omitempty"`
	Pending   bool            `json:"pending"`
	Data      json.RawMessage `json:"data,omitempty"`
	UpdatedAt time.Time       `json:"updated_at"`
}
type CleanupItem struct {
	JobID    string `json:"job_id"`
	Bytes    int64  `json:"bytes"`
	Eligible bool   `json:"eligible"`
	Reason   string `json:"reason"`
}
type Reader struct {
	*os.File
	close func()
}

func (r *Reader) Close() error { e := r.File.Close(); r.close(); return e }
func cloneStoredJob(j model.Job) model.Job {
	if j.Progress != nil {
		progress := *j.Progress
		j.Progress = &progress
	}
	if j.Result != nil {
		result := *j.Result
		result.Coverage = append([]string(nil), result.Coverage...)
		j.Result = &result
	}
	if j.Error != nil {
		jobError := *j.Error
		if j.Error.Details != nil {
			jobError.Details = make(map[string]string, len(j.Error.Details))
			for key, value := range j.Error.Details {
				jobError.Details[key] = value
			}
		}
		j.Error = &jobError
	}
	return j
}
func (w *Workspace) SaveJob(j model.Job) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	j = cloneStoredJob(j)
	if e := putJSON(w, "jobs", j.ID, j); e != nil {
		return e
	}
	w.jobs[j.ID] = j
	return nil
}
func (w *Workspace) LoadJob(id string) (model.Job, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	j, ok := w.jobs[id]
	if !ok {
		return j, ErrNotFound
	}
	return cloneStoredJob(j), nil
}
func (w *Workspace) ListJobs() []model.Job {
	w.mu.Lock()
	defer w.mu.Unlock()
	r := make([]model.Job, 0, len(w.jobs))
	for _, j := range w.jobs {
		r = append(r, cloneStoredJob(j))
	}
	sort.Slice(r, func(i, j int) bool { return r[i].CreatedAt.Before(r[j].CreatedAt) })
	return r
}
func (w *Workspace) AppendEvent(ev model.JobEvent) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	p, e := w.path("events", ev.JobID+".jsonl")
	if e != nil {
		return e
	}
	f, e := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return e
	}
	const maxEventLogBytes int64 = 4 << 20
	if st.Size() > maxEventLogBytes {
		return fmt.Errorf("event log limit exceeded")
	}
	b, e := json.Marshal(ev)
	if e != nil {
		return e
	}
	if st.Size()+int64(len(b))+1 > maxEventLogBytes {
		return fmt.Errorf("event log limit exceeded")
	}
	if _, e = f.Write(append(b, '\n')); e != nil {
		return e
	}
	return f.Sync()
}
func (w *Workspace) ListEvents(id string) ([]model.JobEvent, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	p, e := w.path("events", id+".jsonl")
	if e != nil {
		return nil, e
	}
	f, e := os.Open(p)
	if os.IsNotExist(e) {
		return []model.JobEvent{}, nil
	}
	if e != nil {
		return nil, e
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 4096), 1<<20)
	var out []model.JobEvent
	for s.Scan() {
		if len(out) >= MaxEvents {
			out = out[1:]
		}
		var v model.JobEvent
		if e = json.Unmarshal(s.Bytes(), &v); e != nil {
			return nil, e
		}
		if v.JobID != id {
			return nil, fmt.Errorf("event job mismatch")
		}
		out = append(out, v)
	}
	return out, s.Err()
}
func (w *Workspace) SaveReport(r model.Report) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if e := putJSON(w, "reports", r.ID, r); e != nil {
		return e
	}
	w.reports[r.ID] = r
	return nil
}
func (w *Workspace) LoadReport(id string) (model.Report, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	r, ok := w.reports[id]
	if !ok {
		v, e := getJSON[model.Report](w, "reports", id)
		if e != nil {
			return r, e
		}
		w.reports[id] = v
		return v, nil
	}
	return r, nil
}
func (w *Workspace) SaveFiles(jobID string, files []model.FileMetadata) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return putJSON(w, "files", jobID, files)
}
func (w *Workspace) LoadFiles(jobID string) ([]model.FileMetadata, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return getJSON[[]model.FileMetadata](w, "files", jobID)
}
func (w *Workspace) SaveConsent(c model.Consent) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return putJSON(w, "consents", c.ID, c)
}
func (w *Workspace) LoadConsent(id string) (model.Consent, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return getJSON[model.Consent](w, "consents", id)
}

type ConsentScope struct {
	Action, AppID, ArtifactSHA256, VariantSHA256, SigningIdentity, DeviceID string
}

func (w *Workspace) ListConsents() ([]model.Consent, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	dir, err := w.path("consents")
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := make([]model.Consent, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		c, err := getJSON[model.Consent](w, "consents", entry.Name()[:len(entry.Name())-5])
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// ConsumeConsent validates the complete execution scope and decrements one use
// while holding the workspace lock, preventing concurrent replay.
func (w *Workspace) ConsumeConsent(id string, scope ConsentScope, now time.Time) (model.Consent, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	c, err := getJSON[model.Consent](w, "consents", id)
	if err != nil {
		return model.Consent{}, err
	}
	if err = c.Validate(now, scope.Action); err != nil ||
		c.AppID != scope.AppID || c.ArtifactSHA256 != scope.ArtifactSHA256 || c.VariantSHA256 != scope.VariantSHA256 ||
		c.SigningIdentity != scope.SigningIdentity || c.DeviceID != scope.DeviceID {
		return model.Consent{}, fmt.Errorf("consent scope mismatch")
	}
	c.UsesRemaining--
	if err = putJSON(w, "consents", id, c); err != nil {
		return model.Consent{}, err
	}
	return c, nil
}
func (w *Workspace) SaveJournal(j Journal) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	j.UpdatedAt = time.Now().UTC()
	return putJSON(w, "journals", j.JobID, j)
}
func (w *Workspace) LoadJournal(id string) (Journal, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return getJSON[Journal](w, "journals", id)
}
func (w *Workspace) OpenArtifactReader(id string) (*Reader, error) {
	w.mu.Lock()
	if _, ok := w.artifacts[id]; !ok {
		w.mu.Unlock()
		return nil, ErrNotFound
	}
	p, e := w.path("originals", id, "blob")
	if e != nil {
		w.mu.Unlock()
		return nil, e
	}
	f, e := os.Open(p)
	if e != nil {
		w.mu.Unlock()
		return nil, e
	}
	w.readers[id]++
	w.mu.Unlock()
	return &Reader{File: f, close: func() { w.mu.Lock(); w.readers[id]--; w.mu.Unlock() }}, nil
}
func (w *Workspace) Pin(id string) { w.mu.Lock(); w.pins[id]++; w.mu.Unlock() }
func (w *Workspace) Unpin(id string) {
	w.mu.Lock()
	if w.pins[id] > 0 {
		w.pins[id]--
	}
	w.mu.Unlock()
}
func (w *Workspace) CleanupPreview(now time.Time) []CleanupItem {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []CleanupItem
	entries, _ := os.ReadDir(filepath.Join(w.root, "jobs"))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		id := e.Name()[:len(e.Name())-5]
		j, ok := w.jobs[id]
		if !ok || now.Sub(j.UpdatedAt) < 14*24*time.Hour || j.State == model.Queued || j.State == model.Running || j.State == model.Restoring || w.readers[id] > 0 || w.pins[id] > 0 {
			out = append(out, CleanupItem{JobID: id, Reason: "retained, active, or protected"})
			continue
		}
		bytes := int64(0)
		_ = filepath.WalkDir(filepath.Join(w.root, "outputs", id), func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				if info, x := d.Info(); x == nil {
					bytes += info.Size()
				}
			}
			return nil
		})
		out = append(out, CleanupItem{JobID: id, Bytes: bytes, Eligible: true})
	}
	return out
}
func (w *Workspace) Clean(now time.Time) ([]string, error) {
	items := w.CleanupPreview(now)
	var done []string
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, it := range items {
		if !it.Eligible {
			continue
		}
		p, e := w.path("outputs", it.JobID)
		if e != nil {
			return done, e
		}
		if e = os.RemoveAll(p); e != nil {
			return done, e
		}
		done = append(done, it.JobID)
	}
	return done, nil
}
func (w *Workspace) PurgeJob(id string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.readers[id] > 0 || w.pins[id] > 0 {
		return fmt.Errorf("job is in use")
	}
	for _, d := range []string{"outputs", "jobs", "events", "reports", "files", "journals"} {
		p, e := w.path(d, id)
		if e != nil {
			return e
		}
		if e = os.RemoveAll(p); e != nil {
			return e
		}
		p, e = w.path(d, id+".json")
		if e != nil {
			return e
		}
		if e = os.Remove(p); e != nil && !os.IsNotExist(e) {
			return e
		}
	}
	delete(w.jobs, id)
	return nil
}
