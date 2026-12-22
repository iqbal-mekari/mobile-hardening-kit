// Package mcpgateway exposes a deliberately restricted agent surface over MCP
// stdio using the official Go SDK. It is an adapter over the same stored jobs
// and results as the HTTP API and CLI: every call goes through the typed
// client with the restricted agent credential, so the service's own
// authorization applies.
//
// There are intentionally NO tools for approval/consent, tool installation,
// approved-root expansion, source-policy changes, arbitrary commands or raw
// host file reads. stdout belongs to the protocol; diagnostics go to a
// redacting stderr logger only.
package mcpgateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/client"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

// Backend is the subset of *client.Client the gateway may use. It contains no
// operator methods (consent, tool install, cleanup, bootstrap), so the
// gateway cannot reach them even by mistake.
type Backend interface {
	Session(ctx context.Context) (client.Session, error)
	Capabilities(ctx context.Context) (client.Capabilities, error)
	Catalog(ctx context.Context) (client.CatalogList, error)
	CatalogEntry(ctx context.Context, id string) (client.CatalogEntry, error)
	Scenarios(ctx context.Context) (client.ScenarioList, error)
	ImportArtifact(ctx context.Context, path string, selectedAPKs []string) (model.Artifact, error)
	Artifacts(ctx context.Context, cursor string, limit int) (model.Page[model.Artifact], error)
	SubmitJob(ctx context.Context, req model.JobRequest) (model.Job, error)
	Jobs(ctx context.Context, cursor string, limit int) (model.Page[model.Job], error)
	Job(ctx context.Context, id string) (model.Job, error)
	Cancel(ctx context.Context, id string) (model.Job, error)
	Events(ctx context.Context, id string, after uint64, max int, window time.Duration) ([]model.JobEvent, error)
	Report(ctx context.Context, id string) (model.Report, error)
	Findings(ctx context.Context, id, cursor string, limit int) (model.Page[model.Finding], error)
	JobArtifacts(ctx context.Context, id, cursor string, limit int) (model.Page[model.FileMetadata], error)
	ReadFile(ctx context.Context, fileID string, startLine, maxLines int) (client.FileSlice, error)
	SearchFiles(ctx context.Context, req client.SearchRequest) (model.Page[client.SearchMatch], error)
}

var _ Backend = (*client.Client)(nil)

// Options configures a Gateway.
type Options struct {
	Backend Backend
	Version string
	Logger  *slog.Logger // must write to stderr via a redacting writer
	// Source requests the source tools. They are registered only if the
	// service ALSO reports that this agent principal has source access under
	// trusted operator policy. The gateway can never enable it itself.
	Source bool
}

// Gateway owns the MCP server.
type Gateway struct {
	b      Backend
	log    *slog.Logger
	server *mcp.Server
	names  []string
}

// New verifies the backend credential is an agent principal, decides whether
// source tools may exist, and registers the tool set.
func New(ctx context.Context, o Options) (*Gateway, error) {
	if o.Backend == nil {
		return nil, errors.New("mcp gateway requires a backend")
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.NewTextHandler(discard{}, nil))
	}
	s, err := o.Backend.Session(ctx)
	if err != nil {
		return nil, fmt.Errorf("agent session check failed: %w", err)
	}
	// Refuse to run with anything but the restricted agent role: an operator
	// session must never be reachable from an agent-driven protocol.
	if !s.Authenticated || s.Role != "agent" {
		return nil, errors.New("mcp gateway requires the restricted agent credential")
	}
	version := o.Version
	if version == "" {
		version = "dev"
	}
	g := &Gateway{
		b:      o.Backend,
		log:    o.Logger,
		server: mcp.NewServer(&mcp.Implementation{Name: "mhk-bulwark", Version: version}, nil),
	}
	g.registerCore()
	switch {
	case o.Source && s.SourceAccess:
		g.registerSource()
	case o.Source:
		g.log.Warn("source tools requested but the service has source access disabled for agents; not exposed")
	}
	return g, nil
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

// ToolNames returns the registered tool names, sorted.
func (g *Gateway) ToolNames() []string {
	out := append([]string(nil), g.names...)
	sort.Strings(out)
	return out
}

// Run serves MCP over stdio until the peer disconnects or ctx ends. Only
// protocol frames are written to stdout by the SDK transport.
func (g *Gateway) Run(ctx context.Context) error {
	return g.server.Run(ctx, &mcp.StdioTransport{})
}

func register[In any](g *Gateway, name, desc string, fn func(ctx context.Context, in In) (any, error)) {
	mcp.AddTool(g.server, &mcp.Tool{Name: name, Description: desc},
		func(ctx context.Context, _ *mcp.CallToolRequest, in In) (*mcp.CallToolResult, any, error) {
			out, err := fn(ctx, in)
			if err != nil {
				g.log.Info("tool failed", "tool", name, "error", err.Error())
				return errorResult(err), nil, nil
			}
			return nil, out, nil
		})
	g.names = append(g.names, name)
}

// errorResult reports a tool failure with a redacted, classified message. The
// code family mirrors the CLI exit classification so the two surfaces agree.
func errorResult(err error) *mcp.CallToolResult {
	msg := fmt.Sprintf("%s (exit class %d)", client.Redact(err.Error()), client.ExitCode(err))
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: msg}}}
}
