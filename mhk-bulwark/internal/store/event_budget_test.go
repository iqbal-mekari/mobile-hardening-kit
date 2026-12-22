package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

const eventLogLimit = 4 << 20

func TestAppendEventRejectsOversizedSingleRecordWithoutChangingLog(t *testing.T) {
	w, err := OpenWorkspace(filepath.Join(t.TempDir(), "ws"))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	ev := model.JobEvent{JobID: "job", Type: strings.Repeat("x", eventLogLimit), At: time.Unix(1, 0).UTC()}
	if err := w.AppendEvent(ev); err == nil {
		t.Fatal("oversized event was accepted")
	}
	path, err := w.path("events", ev.JobID+".jsonl")
	if err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if len(contents) != 0 {
		t.Fatalf("rejected append changed log: %d bytes", len(contents))
	}
}

func TestAppendEventEnforcesExactSerializedLogBoundary(t *testing.T) {
	w, err := OpenWorkspace(filepath.Join(t.TempDir(), "ws"))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	path, err := w.path("events", "job.jsonl")
	if err != nil {
		t.Fatal(err)
	}

	// Seed a valid JSONL history whose size leaves exactly one event line of room.
	first := model.JobEvent{JobID: "job", Type: "history", At: time.Unix(1, 0).UTC()}
	firstLine, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	second := model.JobEvent{JobID: "job", Type: "boundary", At: time.Unix(2, 0).UTC()}
	secondLine, err := json.Marshal(second)
	if err != nil {
		t.Fatal(err)
	}
	filler := model.JobEvent{JobID: "job", At: time.Unix(1, 0).UTC()}
	emptyFillerLine, err := json.Marshal(filler)
	if err != nil {
		t.Fatal(err)
	}
	filler.Type = strings.Repeat("f", eventLogLimit-len(emptyFillerLine)-len(firstLine)-len(secondLine)-3)
	fillerLine, err := json.Marshal(filler)
	if err != nil {
		t.Fatal(err)
	}
	if len(fillerLine)+1+len(firstLine)+1+len(secondLine)+1 != eventLogLimit {
		t.Fatalf("test fixture does not reach exact boundary: got %d bytes", len(fillerLine)+1+len(firstLine)+1+len(secondLine)+1)
	}
	initial := append(append(append(fillerLine, '\n'), firstLine...), '\n')
	if err := os.WriteFile(path, initial, 0600); err != nil {
		t.Fatal(err)
	}
	if err := w.AppendEvent(second); err != nil {
		t.Fatalf("append at exact limit failed: %v", err)
	}
	atBoundary, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(atBoundary) != eventLogLimit {
		t.Fatalf("boundary log size = %d, want %d", len(atBoundary), eventLogLimit)
	}

	next := model.JobEvent{JobID: "job", Type: "rejected", At: time.Unix(3, 0).UTC()}
	if err := w.AppendEvent(next); err == nil {
		t.Fatal("append beyond exact limit was accepted")
	}
	afterReject, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterReject) != string(atBoundary) {
		t.Fatal("rejected append changed valid stored history")
	}
}

func TestAppendEventConcurrentWritersRespectSharedSizeLimit(t *testing.T) {
	w, err := OpenWorkspace(filepath.Join(t.TempDir(), "ws"))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	path, err := w.path("events", "job.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	ev := model.JobEvent{JobID: "job", Type: "one", At: time.Unix(1, 0).UTC()}
	line, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, eventLogLimit-len(line)-1)
	for i := range seed {
		seed[i] = ' '
	}
	if err := os.WriteFile(path, seed, 0600); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	successes := 0
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := w.AppendEvent(ev); err == nil {
				mu.Lock()
				successes++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if successes != 1 {
		t.Fatalf("successful appends = %d, want exactly 1", successes)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(contents) != eventLogLimit {
		t.Fatalf("concurrent log size = %d, want %d", len(contents), eventLogLimit)
	}
}
