package client

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

func validJobState(s model.JobState) bool {
	switch s {
	case model.Queued, model.WaitingForConsent, model.Running, model.Succeeded, model.Failed,
		model.Cancelling, model.Restoring, model.Cancelled, model.Interrupted:
		return true
	}
	return false
}

// checkJob rejects jobs with an unknown schema, ID or state. An unknown state
// is an invalid response and is never interpreted as completion.
func checkJob(j model.Job) (model.Job, error) {
	if j.Schema != model.JobSchema || !ValidID(j.ID) || !validJobState(j.State) {
		return model.Job{}, fmt.Errorf("%w: job state", ErrInvalidResponse)
	}
	return j, nil
}

// Terminal reports whether the persisted state is final. Restoring and
// cancelling are NOT final: restoration may still be pending.
func Terminal(s model.JobState) bool {
	switch s {
	case model.Succeeded, model.Failed, model.Cancelled, model.Interrupted:
		return true
	}
	return false
}

// WaitJob polls the authoritative stored state until the job is terminal or
// is waiting for human consent. It never spins on waiting_for_consent: the
// same job ID is returned immediately so the caller can report the refusal.
func (c *Client) WaitJob(ctx context.Context, id string, interval time.Duration) (model.Job, error) {
	if interval < 100*time.Millisecond {
		interval = 100 * time.Millisecond
	}
	delay := interval
	for {
		job, err := c.Job(ctx, id)
		if err != nil {
			return model.Job{}, err
		}
		if Terminal(job.State) || job.State == model.WaitingForConsent {
			return job, nil
		}
		select {
		case <-ctx.Done():
			return job, ctx.Err()
		case <-time.After(delay):
		}
		if delay < 5*interval {
			delay += interval / 2
		}
	}
}

// JobExit maps a stored job to the process exit code. A waiting job is a
// refusal (5), never success; error/unavailable outcomes never map to 0.
func JobExit(j model.Job) int {
	switch j.State {
	case model.WaitingForConsent:
		return ExitRefused
	case model.Succeeded:
		if j.Result == nil {
			return ExitToolchain // succeeded without a result is incomplete evidence
		}
		if j.Result.ExitCode != nil {
			if ValidExit(*j.Result.ExitCode) {
				return *j.Result.ExitCode
			}
			return ExitInternal
		}
		if j.Result.PolicyPassed != nil && !*j.Result.PolicyPassed {
			return ExitPolicyFailed
		}
		switch j.Result.Outcome {
		case model.Observed, model.NotDetected, model.Unsupported, model.NotConfigured:
			return ExitOK
		default: // error, unavailable, unknown
			return ExitToolchain
		}
	case model.Failed:
		if j.Error == nil {
			return ExitToolchain
		}
		if code := StatusExit(0, j.Error.Code); code != ExitInternal {
			return code
		}
		if strings.HasPrefix(strings.ToLower(j.Error.Code), "internal") {
			return ExitInternal
		}
		return ExitToolchain // unclassified analysis failure
	case model.Cancelled:
		return ExitToolchain
	case model.Interrupted:
		return ExitInternal
	default:
		return ExitInternal // non-terminal: not a completed run
	}
}
