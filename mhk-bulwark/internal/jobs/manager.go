package jobs

import (
	"context"
	"errors"
	"fmt"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/store"
	"sync"
	"time"
)

var ErrQueueFull = errors.New("job queue full")

const QueueCapacity = 128

type Executor func(context.Context, *Execution) error
type Manager struct {
	mu            sync.Mutex
	ws            *store.Workspace
	execute       Executor
	jobs          map[string]*managed
	static        chan struct{}
	devices       map[string]chan struct{}
	closed        bool
	seq           map[string]uint64
	durabilityErr error
	queueCapacity int
}
type managed struct {
	job                  model.Job
	cancel               context.CancelFunc
	done                 chan struct{}
	stop                 chan struct{}
	launched             bool
	terminalAfterRestore model.JobState
}
type Execution struct {
	manager *Manager
	id      string
}

func NewManager(ws *store.Workspace, execute Executor) *Manager {
	return &Manager{ws: ws, execute: execute, jobs: map[string]*managed{}, static: make(chan struct{}, 2), devices: map[string]chan struct{}{}, seq: map[string]uint64{}, queueCapacity: QueueCapacity}
}
func (m *Manager) Submit(ctx context.Context, r model.JobRequest) (model.Job, error) {
	return m.submit(ctx, r, model.Queued)
}

func (m *Manager) SubmitWaitingForConsent(ctx context.Context, r model.JobRequest) (model.Job, error) {
	return m.submit(ctx, r, model.WaitingForConsent)
}

func (m *Manager) submit(_ context.Context, r model.JobRequest, initial model.JobState) (model.Job, error) {
	if e := r.Validate(); e != nil {
		return model.Job{}, e
	}
	if initial == model.Queued && m.execute == nil {
		return model.Job{}, errors.New("job executor unavailable")
	}
	id, e := newJobID()
	if e != nil {
		return model.Job{}, e
	}
	now := time.Now().UTC()
	j := model.Job{Schema: model.JobSchema, ID: id, Request: r, State: initial, CreatedAt: now, UpdatedAt: now}
	x := &managed{job: j, done: make(chan struct{}), stop: make(chan struct{}), launched: initial == model.Queued}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return j, errors.New("manager closed")
	}
	queued := 0
	for _, existing := range m.jobs {
		if existing.job.State == model.Queued {
			queued++
		}
	}
	if queued >= m.queueCapacity {
		m.mu.Unlock()
		return model.Job{}, ErrQueueFull
	}
	m.jobs[id] = x
	m.mu.Unlock()
	if e = m.ws.SaveJob(j); e != nil {
		m.mu.Lock()
		delete(m.jobs, id)
		m.mu.Unlock()
		return j, e
	}
	if e = m.emit(x, "state"); e != nil {
		m.mu.Lock()
		x.job.State = model.Failed
		x.job.Error = &model.JobError{Code: "durability_failure", Message: "job event could not be persisted"}
		if saveErr := m.ws.SaveJob(x.job); saveErr != nil {
			m.durabilityErr = fmt.Errorf("persist failed job %s after event failure: %w", id, saveErr)
		}
		m.mu.Unlock()
		return model.Job{}, e
	}
	if initial == model.Queued {

		go func() { defer close(x.done); m.run(context.Background(), x) }()
	}
	return j, nil
}
func newJobID() (string, error) { return store.NewID() }

// ResumeAuthorized moves a stable waiting job back to the queue after the
// service has consumed and validated its scoped consent.
func (m *Manager) ResumeAuthorized(id, consentID, compareConsentID string) (model.Job, error) {
	if consentID == "" || m.execute == nil {
		return model.Job{}, errors.New("authorization or executor unavailable")
	}
	m.mu.Lock()
	x := m.jobs[id]
	if x == nil {
		j, err := m.ws.LoadJob(id)
		if err != nil {
			m.mu.Unlock()
			return model.Job{}, err
		}
		if j.State != model.WaitingForConsent {
			m.mu.Unlock()
			return model.Job{}, errors.New("job is not waiting for consent")
		}
		events, err := m.ws.ListEvents(id)
		if err != nil {
			m.mu.Unlock()
			return model.Job{}, err
		}
		for _, event := range events {
			if event.Sequence > m.seq[id] {
				m.seq[id] = event.Sequence
			}
		}
		x = &managed{job: j, done: make(chan struct{}), stop: make(chan struct{})}
		m.jobs[id] = x
	}
	if x.job.State != model.WaitingForConsent || x.launched {
		m.mu.Unlock()
		return model.Job{}, errors.New("job is not waiting for consent")
	}
	queued := 0
	for _, current := range m.jobs {
		if current.job.State == model.Queued {
			queued++
		}
	}
	if queued >= m.queueCapacity {
		m.mu.Unlock()
		return model.Job{}, ErrQueueFull
	}
	previousRequest := x.job.Request
	authorizedRequest := previousRequest
	authorizedRequest.ConsentID = consentID
	authorizedRequest.CompareConsentID = compareConsentID
	if (authorizedRequest.Operation == model.Diff) != (compareConsentID != "") {
		m.mu.Unlock()
		return model.Job{}, errors.New("comparison consent must match the diff request")
	}
	if err := authorizedRequest.Validate(); err != nil {
		m.mu.Unlock()
		return model.Job{}, err
	}
	x.job.Request = authorizedRequest
	x.job.State = model.Queued
	x.job.UpdatedAt = time.Now().UTC()
	if err := m.ws.SaveJob(x.job); err != nil {
		x.job.Request = previousRequest
		x.job.State = model.WaitingForConsent
		m.mu.Unlock()
		return model.Job{}, err
	}
	x.launched = true
	j := cloneJob(x.job)
	err := m.emitLocked(x, "state")
	if err != nil {
		x.job.Request = previousRequest
		x.job.State = model.WaitingForConsent
		x.launched = false
		if rollbackErr := m.ws.SaveJob(x.job); rollbackErr != nil {
			m.durabilityErr = fmt.Errorf("rollback authorization for job %s: %w", id, rollbackErr)
		}
	}
	m.mu.Unlock()
	if err != nil {
		return model.Job{}, err
	}
	go func() { defer close(x.done); m.run(context.Background(), x) }()
	return j, nil
}
func (m *Manager) run(parent context.Context, x *managed) {
	r := x.job.Request
	var sem chan struct{}
	if r.Operation == model.Simulate {
		m.mu.Lock()
		sem = m.devices[r.DeviceID]
		if sem == nil {
			sem = make(chan struct{}, 1)
			m.devices[r.DeviceID] = sem
		}
		m.mu.Unlock()
	} else {
		sem = m.static
	}
	select {
	case sem <- struct{}{}:
	case <-x.stop:
		return
	case <-parent.Done():
		m.transition(x, model.Cancelled)
		return
	}
	defer func() { <-sem }()
	m.mu.Lock()
	if terminal(x.job.State) {
		m.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(parent)
	x.cancel = cancel
	if x.job.State == model.Cancelling {
		cancel()
	}
	if x.job.State != model.Cancelling {
		x.job.State = model.Running
	}
	if err := m.persistJobLocked(x); err != nil {
		cancel()
		m.mu.Unlock()
		return
	}
	if err := m.emitLocked(x, "state"); err != nil {
		cancel()
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()
	exec := &Execution{manager: m, id: x.job.ID}
	err := m.execute(ctx, exec)
	cancelledByContext := errors.Is(ctx.Err(), context.Canceled)
	cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	wasCancelled := x.job.State == model.Cancelling || cancelledByContext
	if terminal(x.job.State) || x.job.State == model.Restoring {
		return
	}
	var cleanupErr *model.OutputCleanupError
	if wasCancelled {
		x.job.State = model.Cancelled
		if errors.As(err, &cleanupErr) {
			x.job.Error = &model.JobError{Code: "output_cleanup_failed", Message: cleanupErr.Error()}
		}
	} else if err != nil {
		x.job.State = model.Failed
		x.job.Error = &model.JobError{Code: "execution_failed", Message: err.Error()}
	} else {
		x.job.State = model.Succeeded
	}
	x.job.UpdatedAt = time.Now().UTC()
	if err := m.persistJobLocked(x); err != nil {
		return
	}
	if err := m.emitLocked(x, "state"); err != nil {
		x.job.State = model.Failed
		x.job.Error = &model.JobError{Code: "durability_failure", Message: "job event could not be persisted"}
		if persistErr := m.persistJobLocked(x); persistErr != nil {
			m.durabilityErr = fmt.Errorf("persist failure state after event error: %w", persistErr)
		}
	}
}
func terminal(s model.JobState) bool {
	return s == model.Succeeded || s == model.Failed || s == model.Cancelled || s == model.Interrupted
}
func (m *Manager) transition(x *managed, s model.JobState) {
	m.mu.Lock()
	x.job.State = s
	x.job.UpdatedAt = time.Now().UTC()
	err := m.persistJobLocked(x)
	if err == nil {
		err = m.emitLocked(x, "state")
	}
	if err != nil {
		m.durabilityErr = err
	}
	m.mu.Unlock()
}
func (m *Manager) emit(x *managed, typ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.emitLocked(x, typ)
}

func (m *Manager) emitLocked(x *managed, typ string) error {
	m.seq[x.job.ID]++
	var progress *model.Progress
	if x.job.Progress != nil {
		p := *x.job.Progress
		progress = &p
	}
	ev := model.JobEvent{Sequence: m.seq[x.job.ID], JobID: x.job.ID, Type: typ, At: time.Now().UTC(), State: x.job.State, Progress: progress}
	if err := m.ws.AppendEvent(ev); err != nil {
		m.durabilityErr = fmt.Errorf("append job event %s: %w", x.job.ID, err)
		return m.durabilityErr
	}
	return nil
}

func (m *Manager) persistJobLocked(x *managed) error {
	if err := m.ws.SaveJob(x.job); err != nil {
		m.durabilityErr = fmt.Errorf("persist job %s: %w", x.job.ID, err)
		x.job.State = model.Failed
		x.job.Error = &model.JobError{Code: "durability_failure", Message: "job state could not be persisted"}
		return m.durabilityErr
	}
	return nil
}

func cloneJob(j model.Job) model.Job {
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
func (e *Execution) Progress(p model.Progress) error {
	m := e.manager
	m.mu.Lock()
	x := m.jobs[e.id]
	if x == nil || terminal(x.job.State) {
		m.mu.Unlock()
		return errors.New("job is not active")
	}
	x.job.Progress = &p
	x.job.UpdatedAt = time.Now().UTC()
	err := m.persistJobLocked(x)
	if err == nil {
		err = m.emitLocked(x, "progress")
	}
	m.mu.Unlock()
	return err
}
func (e *Execution) BeginRestoration(data []byte) error {
	m := e.manager
	m.mu.Lock()
	x := m.jobs[e.id]
	if x == nil {
		m.mu.Unlock()
		return store.ErrNotFound
	}
	if x.job.Request.Operation != model.Simulate {
		m.mu.Unlock()
		return errors.New("restoration is simulation-only")
	}
	if err := m.ws.SaveJournal(store.Journal{JobID: e.id, DeviceID: x.job.Request.DeviceID, Pending: true, Data: data}); err != nil {
		m.mu.Unlock()
		return err
	}
	if x.job.State == model.Cancelling {
		x.terminalAfterRestore = model.Cancelled
		x.job.Error = &model.JobError{Code: "cancelled", Message: "job was cancelled before restoration"}
	} else if x.terminalAfterRestore == "" {
		x.terminalAfterRestore = model.Failed
	}
	x.job.State = model.Restoring
	x.job.UpdatedAt = time.Now().UTC()
	if err := m.persistJobLocked(x); err != nil {
		m.mu.Unlock()
		return err
	}
	err := m.emitLocked(x, "state")
	m.mu.Unlock()
	return err
}

func (e *Execution) Job() (model.Job, error) {
	return e.manager.Get(e.id)
}
func (e *Execution) SetResult(r model.JobResult) error {
	m := e.manager
	m.mu.Lock()
	defer m.mu.Unlock()
	x := m.jobs[e.id]
	if x == nil {
		return store.ErrNotFound
	}
	if terminal(x.job.State) || x.job.State == model.Cancelling || x.job.State == model.WaitingForConsent || x.job.State == model.Queued {
		return errors.New("job is not active")
	}
	x.job.Result = &r
	return m.persistJobLocked(x)
}
func (m *Manager) Cancel(id string) (model.Job, error) {
	m.mu.Lock()
	x := m.jobs[id]
	if x == nil {
		m.mu.Unlock()
		return m.ws.LoadJob(id)
	}
	if terminal(x.job.State) || x.job.State == model.Restoring {
		j := cloneJob(x.job)
		m.mu.Unlock()
		return j, nil
	}
	if x.job.State == model.Queued || x.job.State == model.WaitingForConsent {
		x.job.State = model.Cancelled
		if x.launched {
			close(x.stop)
		} else {
			close(x.done)
		}
	} else {
		x.job.State = model.Cancelling
		if x.cancel != nil {
			x.cancel()
		}
	}
	x.job.UpdatedAt = time.Now().UTC()
	err := m.persistJobLocked(x)
	if err == nil {
		err = m.emitLocked(x, "state")
	}
	j := cloneJob(x.job)
	m.mu.Unlock()
	if err != nil {
		return j, err
	}
	return j, nil
}
func (m *Manager) Get(id string) (model.Job, error) {
	m.mu.Lock()
	x := m.jobs[id]
	if x != nil {
		j := cloneJob(x.job)
		m.mu.Unlock()
		return j, nil
	}
	m.mu.Unlock()
	return m.ws.LoadJob(id)
}
func (m *Manager) List() []model.Job                          { return m.ws.ListJobs() }
func (m *Manager) Events(id string) ([]model.JobEvent, error) { return m.ws.ListEvents(id) }

// Close stops admission and requests cancellation without waiting. Use Shutdown
// before closing the workspace when executor completion must be guaranteed.
func (m *Manager) Close() {
	m.mu.Lock()
	m.closed = true
	for _, x := range m.jobs {
		if x.cancel != nil {
			x.cancel()
		}
	}
	m.mu.Unlock()
}

// Shutdown stops admission, cancels queued/running work, and waits for all
// executor callbacks to return. A deadline leaves durable job/journal state intact.
func (m *Manager) Shutdown(ctx context.Context) error {
	m.mu.Lock()
	m.closed = true
	pending := make([]*managed, 0, len(m.jobs))
	for _, x := range m.jobs {
		if x.job.State == model.WaitingForConsent {
			continue
		}
		if !terminal(x.job.State) {
			pending = append(pending, x)
			if x.job.State == model.Queued {
				x.job.State = model.Cancelled
				x.job.UpdatedAt = time.Now().UTC()
				if err := m.persistJobLocked(x); err != nil {
					m.durabilityErr = err
				}
				if x.launched {
					close(x.stop)
				} else {
					close(x.done)
				}
			} else if x.job.State != model.Restoring {
				x.job.State = model.Cancelling
				x.job.UpdatedAt = time.Now().UTC()
				if err := m.persistJobLocked(x); err != nil {
					m.durabilityErr = err
				}
				if x.cancel != nil {
					x.cancel()
				}
			}
			if x.job.State == model.Cancelled || x.job.State == model.Cancelling {
				if err := m.emitLocked(x, "state"); err != nil {
					m.durabilityErr = err
				}
			}
		}
	}
	m.mu.Unlock()
	for _, x := range pending {
		select {
		case <-x.done:
		case <-ctx.Done():
			return fmt.Errorf("shutdown incomplete; job %s may require cleanup: %w", x.job.ID, ctx.Err())
		}
	}
	m.mu.Lock()
	durabilityErr := m.durabilityErr
	m.mu.Unlock()
	if durabilityErr != nil {
		return fmt.Errorf("job manager durability failure: %w", durabilityErr)
	}
	return nil
}
func (e *Execution) FinishRestoration(success bool) error {
	m := e.manager
	m.mu.Lock()
	defer m.mu.Unlock()
	x := m.jobs[e.id]
	if x == nil {
		return store.ErrNotFound
	}
	if x.job.State != model.Restoring {
		return fmt.Errorf("job is not restoring")
	}
	j, err := m.ws.LoadJournal(e.id)
	if err != nil {
		return err
	}
	j.Pending = false
	if err := m.ws.SaveJournal(j); err != nil {
		return err
	}
	if success {
		if x.terminalAfterRestore == model.Cancelled {
			x.job.State = model.Cancelled
		} else if x.job.Result != nil && x.job.Result.Outcome == model.Error {
			x.job.State = model.Failed
			x.job.Error = &model.JobError{Code: "simulation_failed", Message: "simulation did not complete successfully"}
		} else {
			x.job.State = model.Succeeded
		}
	} else {
		x.job.State = model.Failed
		x.job.Error = &model.JobError{Code: "restoration_failed", Message: "target restoration failed"}
	}
	x.job.UpdatedAt = time.Now().UTC()
	if err := m.persistJobLocked(x); err != nil {
		return err
	}
	return m.emitLocked(x, "state")
}

// FinishRecoveredRestoration finalizes a job only after its matching journal
// is cleared. It preserves interruption and cancellation rather than reporting
// recovered work as successful.
func (m *Manager) FinishRecoveredRestoration(id string, result *model.JobResult) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	x := m.jobs[id]
	if x == nil {
		j, err := m.ws.LoadJob(id)
		if err != nil {
			return err
		}
		x = &managed{job: j, done: make(chan struct{}), stop: make(chan struct{}), terminalAfterRestore: model.Failed}
		m.jobs[id] = x
	}
	if x.job.Request.Operation != model.Simulate ||
		(x.job.State != model.Restoring && x.job.State != model.Interrupted) {
		return errors.New("job is not an interrupted simulation restoration")
	}
	j, err := m.ws.LoadJournal(id)
	if err != nil {
		return err
	}
	if j.JobID != id || j.DeviceID != x.job.Request.DeviceID || j.Pending {
		return errors.New("restoration journal is not cleared for this job")
	}
	if result != nil {
		if result.Outcome == model.Observed || result.Outcome == model.NotDetected {
			return errors.New("recovered restoration result cannot report successful simulation")
		}
		resultCopy := *result
		resultCopy.Coverage = append([]string(nil), result.Coverage...)
		x.job.Result = &resultCopy
	}
	cancelled := x.terminalAfterRestore == model.Cancelled ||
		(x.job.Error != nil && x.job.Error.Code == "cancelled")
	if x.job.State == model.Restoring {
		if cancelled {
			x.job.State = model.Cancelled
		} else {
			x.job.State = model.Failed
		}
	} else if cancelled {
		x.job.State = model.Cancelled
	}
	x.job.UpdatedAt = time.Now().UTC()
	if err = m.persistJobLocked(x); err != nil {
		return err
	}
	return m.emitLocked(x, "state")
}

// MarkRecoveryDurabilityFailure keeps a job and its device fail-closed when
// recovery could not durably record ownership or completion.
func (m *Manager) MarkRecoveryDurabilityFailure(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	x := m.jobs[id]
	if x == nil {
		job, err := m.ws.LoadJob(id)
		if err != nil {
			return err
		}
		x = &managed{job: job, done: make(chan struct{}), stop: make(chan struct{}), terminalAfterRestore: model.Failed}
		m.jobs[id] = x
	}
	if x.job.Error == nil {
		x.job.Error = &model.JobError{Code: "durability_failure", Message: "restoration recovery could not be durably recorded"}
	}
	if x.job.Error.Details == nil {
		x.job.Error.Details = make(map[string]string)
	}
	x.job.Error.Details["recovery_durability_failure"] = "true"
	x.job.UpdatedAt = time.Now().UTC()
	if err := m.ws.SaveJob(cloneJob(x.job)); err != nil {
		m.durabilityErr = fmt.Errorf("persist recovery failure %s: %w", id, err)
		return m.durabilityErr
	}
	return nil
}
