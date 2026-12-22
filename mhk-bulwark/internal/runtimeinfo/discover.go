package runtimeinfo

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/client"
)

var (
	// ErrNoService: no usable descriptor; the caller may start its own service.
	ErrNoService = errors.New("no running bulwark service")
	// ErrStale: a descriptor exists but nothing answers on its loopback port.
	// The CLI does not delete it; the next lock holder purges it.
	ErrStale = errors.New("runtime descriptor is stale")
	// ErrIdentityMismatch: something answered but did not prove the expected
	// instance/workspace (or rejected our credential). It is never used.
	ErrIdentityMismatch = errors.New("service identity could not be verified")
)

// Probe asks a candidate service for authenticated health.
type Probe func(ctx context.Context, baseURL, token string) (client.Health, error)

// DefaultProbe uses the real typed client.
func DefaultProbe(ctx context.Context, baseURL, token string) (client.Health, error) {
	c, err := client.New(baseURL, token)
	if err != nil {
		return client.Health{}, err
	}
	defer c.Close()
	return c.Health(ctx)
}

// Connection is a verified link to the service owning a workspace.
type Connection struct {
	Descriptor Descriptor
	Health     client.Health
	Client     *client.Client
}

// Discover loads the private descriptor and verifies it with authenticated
// health. Acceptance requires safe files, exact loopback URL, a valid
// credential, health schema and identities matching the descriptor. Service
// owns workspace identity; deriving another ID from the caller's spelling of
// the workspace path would create a second, incompatible identity authority.
func Discover(ctx context.Context, root string, probe Probe) (*Connection, error) {
	if probe == nil {
		probe = DefaultProbe
	}
	d, token, err := Load(RunDir(root))
	switch {
	case errors.Is(err, ErrNoDescriptor):
		return nil, ErrNoService
	case err != nil:
		return nil, err
	}
	// The descriptor is private and the service health endpoint authenticates
	// its identity with the descriptor's agent token; do not derive an identity
	// from the caller's spelling of the workspace path.
	pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	h, err := probe(pctx, d.BaseURL, token)
	if err != nil {
		var ae *client.APIError
		switch {
		case errors.Is(err, client.ErrUnreachable):
			return nil, ErrStale
		case errors.As(err, &ae) && (ae.Status == http.StatusUnauthorized || ae.Status == http.StatusForbidden):
			return nil, ErrIdentityMismatch
		case errors.Is(err, client.ErrInvalidResponse):
			return nil, ErrIdentityMismatch
		case pctx.Err() != nil && ctx.Err() == nil:
			return nil, ErrStale
		}
		return nil, fmt.Errorf("service health failed: %w", err)
	}
	if h.Schema != client.HealthSchema || h.InstanceID != d.InstanceID || h.WorkspaceID != d.WorkspaceID {
		return nil, ErrIdentityMismatch
	}
	c, err := client.New(d.BaseURL, token)
	if err != nil {
		return nil, ErrIdentityMismatch
	}
	return &Connection{Descriptor: d, Health: h, Client: c}, nil
}
