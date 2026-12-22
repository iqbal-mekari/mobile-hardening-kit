package jobs

import (
	"context"
	"errors"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/store"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestExecutorNilReturnsSucceededNotCancelled(t *testing.T) {
	ws, err := store.OpenWorkspace(filepath.Join(t.TempDir(), "ws"))
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	manager := NewManager(ws, func(context.Context, *Execution) error { return nil })
	job, err := manager.Submit(context.Background(), model.JobRequest{Operation: model.Detect, ArtifactID: "owned-artifact"})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		job, err = manager.Get(job.ID)
		if err != nil {
			t.Fatal(err)
		}
		if terminal(job.State) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if job.State != model.Succeeded {
		t.Fatalf("state = %q, want %q", job.State, model.Succeeded)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := manager.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestStaticJobsRunTwoAtOnce(t *testing.T) {
	ws, err := store.OpenWorkspace(filepath.Join(t.TempDir(), "ws"))
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	started := make(chan struct{}, 3)
	release := make(chan struct{})
	manager := NewManager(ws, func(context.Context, *Execution) error { started <- struct{}{}; <-release; return nil })
	for i := 0; i < 3; i++ {
		if _, err := manager.Submit(context.Background(), model.JobRequest{Operation: model.Detect, ArtifactID: "owned-artifact"}); err != nil {
			t.Fatal(err)
		}
	}
	<-started
	<-started
	select {
	case <-started:
		t.Fatal("more than two static jobs executed concurrently")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := manager.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestSimulationsSerializePerDevice(t *testing.T) {
	ws, err := store.OpenWorkspace(filepath.Join(t.TempDir(), "ws"))
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	manager := NewManager(ws, func(context.Context, *Execution) error { started <- struct{}{}; <-release; return nil })
	request := model.JobRequest{Operation: model.Simulate, ArtifactID: "owned-artifact", DeviceID: "device", ScenarioID: "scenario", ConsentID: "consent"}
	for i := 0; i < 2; i++ {
		if _, err := manager.Submit(context.Background(), request); err != nil {
			t.Fatal(err)
		}
	}
	<-started
	select {
	case <-started:
		t.Fatal("two simulations on one device ran concurrently")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := manager.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestQueuedCancellationDoesNotExecute(t *testing.T) {
	ws, err := store.OpenWorkspace(filepath.Join(t.TempDir(), "ws"))
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	started := make(chan struct{}, 1)
	manager := NewManager(ws, func(context.Context, *Execution) error { started <- struct{}{}; return nil })
	job, err := manager.Submit(context.Background(), model.JobRequest{Operation: model.Detect, ArtifactID: "owned-artifact"})
	if err != nil {
		t.Fatal(err)
	}
	cancelled, err := manager.Cancel(job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cancelled.State != model.Cancelled {
		t.Fatalf("state %s", cancelled.State)
	}
	select {
	case <-started:
		t.Fatal("cancelled queued operation executed")
	case <-time.After(20 * time.Millisecond):
	}
}

func TestSimulationRestorationBlocksTerminalSuccess(t *testing.T) {
	ws, err := store.OpenWorkspace(filepath.Join(t.TempDir(), "ws"))
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	entered := make(chan *Execution, 1)
	release := make(chan struct{})
	manager := NewManager(ws, func(_ context.Context, execution *Execution) error {
		if err := execution.BeginRestoration([]byte(`{"undo":true}`)); err != nil {
			return err
		}
		entered <- execution
		<-release
		return execution.FinishRestoration(true)
	})
	job, err := manager.Submit(context.Background(), model.JobRequest{Operation: model.Simulate, ArtifactID: "owned-artifact", DeviceID: "device1", ScenarioID: "scenario1", ConsentID: "consent1"})
	if err != nil {
		t.Fatal(err)
	}
	execution := <-entered
	during, err := manager.Get(job.ID)
	if err != nil || during.State != model.Restoring {
		t.Fatalf("restoring state %+v %v", during, err)
	}
	if err := execution.SetResult(model.JobResult{Summary: "done"}); err != nil {
		t.Fatalf("persist result during restoration: %v", err)
	}
	during, err = manager.Get(job.ID)
	if err != nil || during.Result == nil || during.Result.Summary != "done" || during.State != model.Restoring {
		t.Fatalf("restoration result was not durably visible before finish: %+v %v", during, err)
	}
	close(release)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		got, _ := manager.Get(job.ID)
		if got.State == model.Succeeded {
			if got.Result == nil || got.Result.Summary != "done" {
				t.Fatalf("succeeded without persisted result: %+v", got)
			}
			return
		}
		time.Sleep(time.Millisecond)
	}
	got, _ := manager.Get(job.ID)
	t.Fatalf("did not complete restoration: %s", got.State)
}

func TestRequestValidationPrecedesQueue(t *testing.T) {
	ws, err := store.OpenWorkspace(filepath.Join(t.TempDir(), "ws"))
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	manager := NewManager(ws, func(context.Context, *Execution) error { return errors.New("unexpected") })
	if _, err := manager.Submit(context.Background(), model.JobRequest{Operation: "shell"}); err == nil {
		t.Fatal("accepted arbitrary operation")
	}
	if len(manager.List()) != 0 {
		t.Fatal("invalid request persisted")
	}
}

func TestShutdownWaitsAndRejectsSubmissions(t *testing.T) {
	ws, err := store.OpenWorkspace(filepath.Join(t.TempDir(), "ws"))
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	entered := make(chan struct{})
	release := make(chan struct{})
	manager := NewManager(ws, func(ctx context.Context, _ *Execution) error { close(entered); <-release; return ctx.Err() })
	job, err := manager.Submit(context.Background(), model.JobRequest{Operation: model.Detect, ArtifactID: "owned-artifact"})
	if err != nil {
		t.Fatal(err)
	}
	<-entered
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := manager.Shutdown(ctx); err == nil {
		t.Fatal("shutdown returned while executor remained active")
	}
	if _, err := manager.Submit(context.Background(), model.JobRequest{Operation: model.Detect, ArtifactID: "owned-artifact"}); err == nil {
		t.Fatal("accepted submission after shutdown")
	}
	close(release)
	if err := manager.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, err := manager.Get(job.ID)
	if err != nil || got.State != model.Cancelled || got.Error != nil {
		t.Fatalf("ordinary cancellation should remain clean: job=%+v error=%v", got, err)
	}
}

func TestWaitingForConsentResumesSameJobAfterAuthorization(t *testing.T) {
	ws, err := store.OpenWorkspace(filepath.Join(t.TempDir(), "ws"))
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	started := make(chan struct{}, 1)
	manager := NewManager(ws, func(context.Context, *Execution) error {
		started <- struct{}{}
		return nil
	})
	job, err := manager.SubmitWaitingForConsent(context.Background(), model.JobRequest{Operation: model.Detect, ArtifactID: "owned-artifact"})
	if err != nil {
		t.Fatal(err)
	}
	if job.State != model.WaitingForConsent {
		t.Fatalf("initial state = %q", job.State)
	}
	resumed, err := manager.ResumeAuthorized(job.ID, "consent-1", "")
	if err != nil {
		t.Fatal(err)
	}
	if resumed.ID != job.ID || resumed.Request.ConsentID != "consent-1" || resumed.State != model.Queued {
		t.Fatalf("resumed job = %+v", resumed)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("authorized job did not execute")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := manager.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	events, err := manager.Events(job.ID)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i < len(events); i++ {
		if events[i].Sequence <= events[i-1].Sequence {
			t.Fatalf("event sequences are not increasing: %+v", events)
		}
	}
}

func TestSubmitReturnsQueueFullAtBound(t *testing.T) {
	ws, err := store.OpenWorkspace(filepath.Join(t.TempDir(), "ws"))
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	release := make(chan struct{})
	started := make(chan struct{}, 2)
	manager := NewManager(ws, func(context.Context, *Execution) error {
		started <- struct{}{}
		<-release
		return nil
	})
	manager.queueCapacity = 1
	if _, err := manager.Submit(context.Background(), model.JobRequest{Operation: model.Detect, ArtifactID: "owned-artifact"}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("first static execution slot did not start")
	}
	if _, err := manager.Submit(context.Background(), model.JobRequest{Operation: model.Detect, ArtifactID: "owned-artifact"}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("second static execution slot did not start")
	}
	if _, err := manager.Submit(context.Background(), model.JobRequest{Operation: model.Detect, ArtifactID: "owned-artifact"}); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Submit(context.Background(), model.JobRequest{Operation: model.Detect, ArtifactID: "owned-artifact"}); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("fourth submission error = %v, want ErrQueueFull", err)
	}
	close(release)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := manager.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestWaitingForConsentResumesAfterWorkspaceRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ws")
	ws, err := store.OpenWorkspace(path)
	if err != nil {
		t.Fatal(err)
	}
	waitingManager := NewManager(ws, nil)
	job, err := waitingManager.SubmitWaitingForConsent(context.Background(), model.JobRequest{Operation: model.Detect, ArtifactID: "owned-artifact"})
	if err != nil {
		t.Fatal(err)
	}
	waitingManager.Close()
	if err := ws.Close(); err != nil {
		t.Fatal(err)
	}
	ws, err = store.OpenWorkspace(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	started := make(chan struct{}, 1)
	manager := NewManager(ws, func(context.Context, *Execution) error { started <- struct{}{}; return nil })
	resumed, err := manager.ResumeAuthorized(job.ID, "consent-1", "")
	if err != nil {
		t.Fatal(err)
	}
	if resumed.ID != job.ID {
		t.Fatalf("resumed ID %q, want %q", resumed.ID, job.ID)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("restored authorized job did not execute")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := manager.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestShutdownWaitsForRestoration(t *testing.T) {
	ws, err := store.OpenWorkspace(filepath.Join(t.TempDir(), "ws"))
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	entered := make(chan struct{})
	release := make(chan struct{})
	manager := NewManager(ws, func(_ context.Context, execution *Execution) error {
		if err := execution.BeginRestoration([]byte(`{"original":true}`)); err != nil {
			return err
		}
		close(entered)
		<-release
		return execution.FinishRestoration(true)
	})
	job, err := manager.Submit(context.Background(), model.JobRequest{Operation: model.Simulate, ArtifactID: "owned-artifact", DeviceID: "device", ScenarioID: "scenario", ConsentID: "consent"})
	if err != nil {
		t.Fatal(err)
	}
	<-entered
	done := make(chan error, 1)
	go func() { done <- manager.Shutdown(context.Background()) }()
	select {
	case err := <-done:
		t.Fatalf("shutdown did not wait for restoration: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	got, err := manager.Get(job.ID)
	if err != nil || got.State != model.Succeeded {
		t.Fatalf("state %+v %v", got, err)
	}
}

func TestConcurrentProgressEventsHaveMonotonicSequences(t *testing.T) {
	ws, err := store.OpenWorkspace(filepath.Join(t.TempDir(), "ws"))
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	started := make(chan struct{})
	finished := make(chan error, 1)
	manager := NewManager(ws, func(_ context.Context, execution *Execution) error {
		close(started)
		var group sync.WaitGroup
		progressErrors := make(chan error, 8)
		for i := 0; i < cap(progressErrors); i++ {
			group.Add(1)
			go func(index int) {
				defer group.Done()
				progressErrors <- execution.Progress(model.Progress{Phase: "parallel", Completed: int64(index)})
			}(i)
		}
		group.Wait()
		close(progressErrors)
		for progressErr := range progressErrors {
			if progressErr != nil {
				finished <- progressErr
				return progressErr
			}
		}
		finished <- nil
		return nil
	})
	job, err := manager.Submit(context.Background(), model.JobRequest{Operation: model.Detect, ArtifactID: "owned-artifact"})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("executor did not start")
	}
	select {
	case err := <-finished:
		if err != nil {
			t.Fatalf("concurrent progress failed: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("concurrent progress did not finish")
	}
	deadline := time.Now().Add(time.Second)
	for {
		job, err = manager.Get(job.ID)
		if err != nil {
			t.Fatal(err)
		}
		if terminal(job.State) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("executor did not reach terminal state")
		}
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := manager.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	events, err := manager.Events(job.ID)
	if err != nil {
		t.Fatal(err)
	}
	progressEvents := 0
	for i := range events {
		if i > 0 && events[i].Sequence <= events[i-1].Sequence {
			t.Fatalf("non-monotonic event sequence: %+v", events)
		}
		if events[i].Type == "progress" {
			progressEvents++
		}
	}
	if progressEvents != 8 {
		t.Fatalf("progress event count = %d, want 8", progressEvents)
	}
}
func TestCancellationDuringRestorationRemainsCancelled(t *testing.T) {
	ws, err := store.OpenWorkspace(filepath.Join(t.TempDir(), "ws"))
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	entered := make(chan struct{})
	release := make(chan struct{})
	manager := NewManager(ws, func(_ context.Context, execution *Execution) error {
		close(entered)
		<-release
		if err := execution.BeginRestoration([]byte(`{"undo":true}`)); err != nil {
			return err
		}
		return execution.FinishRestoration(true)
	})
	job, err := manager.Submit(context.Background(), model.JobRequest{Operation: model.Simulate, ArtifactID: "owned-artifact", DeviceID: "device", ScenarioID: "scenario", ConsentID: "consent"})
	if err != nil {
		t.Fatal(err)
	}
	<-entered
	if _, err = manager.Cancel(job.ID); err != nil {
		t.Fatal(err)
	}
	close(release)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		job, err = manager.Get(job.ID)
		if err != nil {
			t.Fatal(err)
		}
		if terminal(job.State) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if job.State != model.Cancelled {
		t.Fatalf("restored job state = %q, want %q after cancellation", job.State, model.Cancelled)
	}
}
func TestRecoveredRestorationFinalizesJobAsFailed(t *testing.T) {
	ws, err := store.OpenWorkspace(filepath.Join(t.TempDir(), "ws"))
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	manager := NewManager(ws, func(_ context.Context, execution *Execution) error {
		if err := execution.BeginRestoration([]byte(`{"undo":true}`)); err != nil {
			return err
		}
		return errors.New("restoration pending")
	})
	job, err := manager.Submit(context.Background(), model.JobRequest{Operation: model.Simulate, ArtifactID: "owned-artifact", DeviceID: "device", ScenarioID: "scenario", ConsentID: "consent"})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		job, err = manager.Get(job.ID)
		if err != nil {
			t.Fatal(err)
		}
		if job.State == model.Restoring {
			break
		}
		time.Sleep(time.Millisecond)
	}
	journal, err := ws.LoadJournal(job.ID)
	if err != nil {
		t.Fatal(err)
	}
	journal.Pending = false
	if err = ws.SaveJournal(journal); err != nil {
		t.Fatal(err)
	}
	if err = manager.FinishRecoveredRestoration(job.ID, nil); err != nil {
		t.Fatal(err)
	}
	job, err = manager.Get(job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if job.State != model.Failed {
		t.Fatalf("recovered job state = %q, want %q", job.State, model.Failed)
	}
}
func TestShutdownPreservesUnapprovedJobsAcrossWorkspaceRestart(t *testing.T) {
	for _, tc := range []struct {
		name string
		req  model.JobRequest
	}{
		{name: "static", req: model.JobRequest{Operation: model.Detect, ArtifactID: "owned-artifact"}},
		{name: "simulation", req: model.JobRequest{Operation: model.Simulate, ArtifactID: "owned-artifact", DeviceID: "device1", ScenarioID: "scenario1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "ws")
			ws, err := store.OpenWorkspace(path)
			if err != nil {
				t.Fatal(err)
			}
			manager := NewManager(ws, nil)
			job, err := manager.SubmitWaitingForConsent(context.Background(), tc.req)
			if err != nil {
				t.Fatal(err)
			}
			if err = manager.Shutdown(context.Background()); err != nil {
				t.Fatal(err)
			}
			if err = ws.Close(); err != nil {
				t.Fatal(err)
			}
			ws, err = store.OpenWorkspace(path)
			if err != nil {
				t.Fatal(err)
			}
			manager = NewManager(ws, nil)
			got, err := manager.Get(job.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.ID != job.ID || got.State != model.WaitingForConsent {
				t.Fatalf("reopened unapproved job = (%s, %s), want (%s, %s)", got.ID, got.State, job.ID, model.WaitingForConsent)
			}
			if err = ws.Close(); err != nil {
				t.Fatal(err)
			}
			terminalPath := filepath.Join(t.TempDir(), "ws")
			ws, err = store.OpenWorkspace(terminalPath)
			if err != nil {
				t.Fatal(err)
			}
			cancelManager := NewManager(ws, nil)
			cancelled, err := cancelManager.SubmitWaitingForConsent(context.Background(), tc.req)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = cancelManager.Cancel(cancelled.ID); err != nil {
				t.Fatal(err)
			}
			if err = cancelManager.Shutdown(context.Background()); err != nil {
				t.Fatal(err)
			}
			if err = ws.Close(); err != nil {
				t.Fatal(err)
			}
			ws, err = store.OpenWorkspace(terminalPath)
			if err != nil {
				t.Fatal(err)
			}
			defer ws.Close()
			got, err = NewManager(ws, nil).Get(cancelled.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.State != model.Cancelled {
				t.Fatalf("terminal cancellation reopened as %s", got.State)
			}
		})
	}
}
