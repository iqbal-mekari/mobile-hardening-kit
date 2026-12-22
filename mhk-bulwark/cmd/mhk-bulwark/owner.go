package main

// owner.go is the ONLY file that depends on the application service, HTTP
// adapter and access guard constructors. It starts the single shared
// application/HTTP stack, publishes the private runtime descriptor, and owns
// ordered shutdown.

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/access"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/client"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/httpapi"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/runtimeinfo"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/service"
)

// ownedRuntime is the application stack started by this process.
type ownedRuntime struct {
	owner      *runtimeinfo.Owner
	baseURL    string
	agentToken string
	instanceID string
	cli        *client.Client // agent client for this process's own use

	bootstrapSecret string // one-use; zeroed once redeemed or handed to a browser
	operator        *client.Client
	serveErr        chan error
}

func startOwned(ctx context.Context, ro *runtimeOpts, log *slog.Logger) (*ownedRuntime, error) {
	svc, err := service.New(service.Config{
		WorkspaceRoot:       ro.root,
		ToolPrefix:          filepath.Join(ro.root, "tools"),
		ToolPaths:           ro.tools,
		GoRoot:              ro.goRoot,
		JavaPath:            ro.java,
		AndroidSDK:          ro.androidSDK,
		DeveloperDir:        ro.developerDir,
		ApprovedImportRoots: ro.importRoots,
		SourceAccess:        ro.allowAgentSource,
		OperatorLabel:       ro.operatorLabel,
		ExpectedSigners:     ro.expectedSigners,
		Baselines:           ro.baselines,
	})
	if err != nil {
		return nil, err // workspace lock not acquired (or invalid configuration)
	}
	// From here on this process holds the workspace lock, so any descriptor
	// left behind by a previous owner is stale by definition.
	rt := &ownedRuntime{}
	fail := func(cause error) (*ownedRuntime, error) {
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if rt.owner != nil {
			_ = rt.owner.Shutdown(sctx)
		} else {
			_ = svc.Close(sctx)
		}
		return nil, cause
	}
	runDir := runtimeinfo.RunDir(ro.root)
	if err := runtimeinfo.Purge(runDir); err != nil {
		return fail(errors.New("stale runtime descriptor could not be cleaned"))
	}
	health, err := svc.Health(ctx)
	if err != nil {
		return fail(errors.New("service identity unavailable"))
	}
	instance := health.InstanceID
	agentToken, err := runtimeinfo.NewSecret()
	if err != nil {
		return fail(err)
	}
	bootstrap, err := runtimeinfo.NewSecret()
	if err != nil {
		return fail(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return fail(errors.New("loopback listener unavailable"))
	}
	host := ln.Addr().String()
	base := "http://" + host
	guard, err := access.New(access.Config{
		ExpectedHost:     host,
		AgentToken:       agentToken,
		BootstrapSecret:  bootstrap,
		AllowAgentSource: ro.allowAgentSource,
	})
	if err != nil {
		_ = ln.Close()
		return fail(err)
	}
	handler, err := httpapi.New(svc, guard, httpapi.Options{
		AgentToken:   agentToken,
		ExpectedHost: host,
		Assets:       nil,
	})
	if err != nil {
		_ = ln.Close()
		return fail(err)
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	rt.owner = &runtimeinfo.Owner{Dir: runDir, InstanceID: instance, HTTP: srv, Service: svc}
	rt.serveErr = make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			rt.serveErr <- err
		}
		close(rt.serveErr)
	}()
	if err := runtimeinfo.Publish(runDir, runtimeinfo.Descriptor{
		Schema:      runtimeinfo.Schema,
		BaseURL:     base,
		InstanceID:  health.InstanceID,
		WorkspaceID: health.WorkspaceID,
		PID:         health.PID,
		StartedAt:   health.StartedAt,
	}, agentToken); err != nil {
		return fail(errors.New("runtime descriptor could not be published"))
	}
	cli, err := client.New(base, agentToken)
	if err != nil {
		return fail(err)
	}
	rt.baseURL, rt.agentToken, rt.instanceID, rt.cli, rt.bootstrapSecret = base, agentToken, instance, cli, bootstrap
	// Prove the stack answers its own authenticated health before use.
	hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	h, err := cli.Health(hctx)
	if err != nil || h.InstanceID != health.InstanceID || h.WorkspaceID != health.WorkspaceID || h.Schema != health.Schema || !h.StartedAt.Equal(health.StartedAt) {
		return fail(errors.New("service did not prove its own identity"))
	}
	return rt, nil
}

// takeBootstrapSecret hands the one-use secret out exactly once.
func (r *ownedRuntime) takeBootstrapSecret() (string, bool) {
	s := r.bootstrapSecret
	r.bootstrapSecret = ""
	return s, s != ""
}

// operatorClient redeems the bootstrap secret (once) for an operator session.
// It is only available in the process that owns the service; callers must
// have obtained explicit human review before using it to mint anything.
func (r *ownedRuntime) operatorClient(ctx context.Context) (*client.Client, error) {
	if r.operator != nil {
		return r.operator, nil
	}
	secret, ok := r.takeBootstrapSecret()
	if !ok {
		return nil, client.Refusal("the one-use operator bootstrap secret is no longer available in this process")
	}
	op, err := client.NewOperator(r.baseURL)
	if err != nil {
		return nil, err
	}
	if err := op.Bootstrap(ctx, secret); err != nil {
		return nil, err
	}
	r.operator = op
	return op, nil
}

func (r *ownedRuntime) shutdown() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if r.cli != nil {
		r.cli.Close()
	}
	if r.operator != nil {
		r.operator.Close()
	}
	return r.owner.Shutdown(ctx)
}
