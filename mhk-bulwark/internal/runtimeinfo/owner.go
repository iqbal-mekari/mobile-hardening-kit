package runtimeinfo

import (
	"context"
	"errors"
	"sync"
)

// HTTPServer is the part of *http.Server the owner needs.
type HTTPServer interface {
	Shutdown(ctx context.Context) error
}

// Closer is the application service: Close drains the job manager and tool
// children, completes or journals restoration, and only then releases the
// workspace lock.
type Closer interface {
	Close(ctx context.Context) error
}

// ErrIncompleteCleanup marks a shutdown that could not prove clean teardown.
// Durable state (restoration journals, waiting jobs) remains on disk; the
// process must exit non-zero rather than report a clean exit.
var ErrIncompleteCleanup = errors.New("shutdown incomplete: durable state preserved")

// Owner sequences shutdown for the single process that owns a workspace.
type Owner struct {
	Dir        string // run directory
	InstanceID string
	HTTP       HTTPServer
	Service    Closer

	once sync.Once
	err  error
}

// Shutdown stops accepting requests, closes the service (waiting for manager,
// tool and restoration work BEFORE the lock is released), then removes this
// instance's descriptor. Calls after the first return the same result.
func (o *Owner) Shutdown(ctx context.Context) error {
	o.once.Do(func() {
		var errs []error
		if o.HTTP != nil {
			if err := o.HTTP.Shutdown(ctx); err != nil {
				errs = append(errs, errors.New("http shutdown incomplete"))
			}
		}
		// Even if HTTP did not drain, the service must still be closed; its
		// error is what decides whether the workspace lock was released.
		if o.Service != nil {
			if err := o.Service.Close(ctx); err != nil {
				errs = append(errs, errors.New("service close incomplete"))
			}
		}
		// The server no longer answers, so the descriptor is stale either way.
		if o.Dir != "" {
			if err := Remove(o.Dir, o.InstanceID); err != nil {
				errs = append(errs, errors.New("runtime descriptor not removed"))
			}
		}
		if len(errs) > 0 {
			o.err = errors.Join(append([]error{ErrIncompleteCleanup}, errs...)...)
		}
	})
	return o.err
}
