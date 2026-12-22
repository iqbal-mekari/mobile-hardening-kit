package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/client"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/runtimeinfo"
)

// linked is the connection a command uses: either an existing service found
// through the private descriptor (verified by authenticated health), or a
// service this process started and therefore owns.
type linked struct {
	cli   *client.Client
	base  string
	owned *ownedRuntime // nil for an existing service
}

// link finds the one shared service or becomes its owner. The workspace lock
// (taken inside service.New) is what prevents two owners; the descriptor is
// only a hint that must pass authenticated health.
func (a *app) link(ctx context.Context, ro *runtimeOpts) (*linked, error) {
	var lastErr error
	for attempt := 0; attempt < 6; attempt++ {
		conn, err := runtimeinfo.Discover(ctx, ro.root, a.probe)
		if err == nil {
			if ro.labConfigPath != "" {
				conn.Client.Close()
				return nil, client.Refusal("--lab-config applies only when this process starts the service; an existing service's policy cannot be changed")
			}
			return &linked{cli: conn.Client, base: conn.Descriptor.BaseURL}, nil
		}
		switch {
		case errors.Is(err, runtimeinfo.ErrNoService), errors.Is(err, runtimeinfo.ErrStale), errors.Is(err, runtimeinfo.ErrIdentityMismatch):
			// Try to own it; if a live owner holds the lock this fails and
			// we re-discover (it may simply still be starting).
		default:
			return nil, err
		}
		rt, serr := startOwned(ctx, ro, a.log)
		if serr == nil {
			return &linked{cli: rt.cli, base: rt.baseURL, owned: rt}, nil
		}
		lastErr = serr
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(400 * time.Millisecond):
		}
	}
	return nil, fmt.Errorf("workspace is held by a process that is not serving verified health, or could not be started: %w", lastErr)
}

// close tears down an owned service in order (manager, tool children and
// restoration before the lock is released). Incomplete cleanup is an error.
func (l *linked) close() error {
	if l.owned != nil {
		return l.owned.shutdown()
	}
	l.cli.Close()
	return nil
}

// finish combines a command result with cleanup: a clean exit requires clean
// teardown.
func (a *app) finish(l *linked, cmdErr error) error {
	cerr := l.close()
	if cerr == nil {
		return cmdErr
	}
	fmt.Fprintf(a.stderr, "mhk-bulwark: cleanup incomplete: %s\n", client.Redact(cerr.Error()))
	if cmdErr != nil {
		return cmdErr
	}
	return &client.ExitError{Code: client.ExitInternal, Err: cerr}
}

// withLink resolves options, links, runs fn and finishes.
func (a *app) withLink(ctx context.Context, ro *runtimeOpts, allowEnvRoots bool, fn func(*linked) error) error {
	if err := ro.resolve(a.getenv, allowEnvRoots); err != nil {
		return err
	}
	l, err := a.link(ctx, ro)
	if err != nil {
		return err
	}
	return a.finish(l, fn(l))
}

func (a *app) printJSON(v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return &client.ExitError{Code: client.ExitInternal, Err: errors.New("result could not be encoded")}
	}
	_, err = fmt.Fprintln(a.stdout, string(b))
	return err
}

// writeNewFile writes private output without overwriting existing files or
// following symlinks.
func writeNewFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return client.Usage("output file must not already exist and must be writable")
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
		return &client.ExitError{Code: client.ExitInternal, Err: errors.New("output could not be written")}
	}
	return nil
}

func isTTY(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
