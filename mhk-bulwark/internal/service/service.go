// Package service is the Bulwark application boundary. Transport adapters
// (HTTP, CLI, MCP) call it and never duplicate its operations.
package service

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/engines"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/jobs"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/lab"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/store"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/toolchain"
)

const (
	// HealthSchema identifies the authenticated runtime health document.
	HealthSchema    = "bulwark/health@1"
	retentionWindow = 14 * 24 * time.Hour
	maxUploadBytes  = int64(2 << 30)
	defaultOperator = "local-operator"
)

var operatorLabelPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`)

// Role is the authenticated caller class. Role separation is restricted-client
// safety, not proof that a click was human.
type Role string

const (
	RoleOperator Role = "operator"
	RoleAgent    Role = "agent"
)

// Actor is the caller identity supplied by a transport. Service methods check
// it independently of the transport.
type Actor struct {
	Role         Role
	SourceAccess bool
}

func (a Actor) valid() bool    { return a.Role == RoleOperator || a.Role == RoleAgent }
func (a Actor) operator() bool { return a.Role == RoleOperator }

// LabBackend is the subset of lab.Service the application consumes.
type LabBackend interface {
	Scenarios() []lab.Scenario
	Preflight(context.Context, lab.Request) (lab.PreflightResult, error)
	Run(context.Context, lab.Request) (lab.Result, error)
}

type labDeviceLister interface {
	Devices(context.Context) ([]lab.DeviceInfo, error)
}

type labRecoverer interface {
	Recover(context.Context, []lab.Lease, lab.Hooks) ([]lab.Lease, error)
}

// Config contains only explicit host paths and policy. Tool paths are never
// resolved through PATH.
type Config struct {
	// WorkspaceRoot defaults to <user config dir>/mhk-bulwark (0700).
	WorkspaceRoot string
	// ToolPrefix/ToolManifest: private pinned-tool prefix and pin manifest.
	ToolPrefix   string
	ToolManifest string
	// ToolPaths are explicit absolute host tools. Keys used: aapt, apksigner,
	// bundletool, codesign, xcrun, otool, nm, adb, devicectl, jdb, lldb,
	// instrument_client.
	ToolPaths    map[string]string
	GoRoot       string
	JavaPath     string
	AndroidSDK   string
	DeveloperDir string
	// ApprovedImportRoots are the only roots Import may read from.
	ApprovedImportRoots []string
	// SourceAccess lets the executor hand transient engine strings to secret
	// analysis. It never persists or exports those values.
	SourceAccess bool
	// OperatorLabel is an opaque local label stamped on minted grants.
	OperatorLabel string
	// ExpectedSigners maps app ID to the operator-configured expected signer
	// SHA-256. Without an entry the signer check stays not_configured.
	ExpectedSigners map[string]string
	// Baselines maps app ID to an explicit consumer baseline for lab scenarios.
	Baselines map[string]lab.Baseline
	Inspector ingest.Options
	Engine    engines.Config
	Lab       lab.Config
	// LabBackend overrides lab construction (tests, embedding).
	LabBackend LabBackend
	Now        func() time.Time
}

// Service owns the workspace, the shared job executor and every application
// operation.
type Service struct {
	cfg        Config
	root       string
	key        []byte
	ws         *store.Workspace
	mgr        *jobs.Manager
	tools      *toolchain.Manager
	lab        LabBackend
	now        func() time.Time
	instanceID string
	started    time.Time

	lifeCtx    context.Context
	lifeCancel context.CancelFunc
	children   sync.WaitGroup
	ops        sync.WaitGroup
	importSem  chan struct{}
	inspectMu  sync.Mutex
	roots      []string

	mu              sync.Mutex
	restorationGate sync.RWMutex
	closing         bool
	closed          bool
	records         map[string]*inspectionRecord
	discarded       map[string]bool
	activeArt       map[string]int
	readers         map[string]int
	retiring        map[string]bool
	installs        map[string]*installState
	recovering      bool
	deviceCache     deviceSnapshot
	cleanupPlans    map[string]cleanupSelection
}

// New opens the private workspace and constructs the application.
func New(c Config) (*Service, error) {
	if c.WorkspaceRoot == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return nil, errors.New("private workspace location unavailable")
		}
		c.WorkspaceRoot = filepath.Join(base, "mhk-bulwark")
	}
	for name, p := range map[string]string{"workspace root": c.WorkspaceRoot, "tool prefix": c.ToolPrefix, "tool manifest": c.ToolManifest, "Java path": c.JavaPath, "GOROOT": c.GoRoot, "Android SDK": c.AndroidSDK, "developer directory": c.DeveloperDir} {
		if p != "" && !filepath.IsAbs(p) {
			return nil, errors.New(name + " must be absolute")
		}
	}
	for name, p := range c.ToolPaths {
		if !filepath.IsAbs(p) {
			return nil, errors.New("tool path for " + name + " must be absolute")
		}
	}
	if c.OperatorLabel == "" {
		c.OperatorLabel = defaultOperator
	}
	if !operatorLabelPattern.MatchString(c.OperatorLabel) {
		return nil, errors.New("operator label is invalid")
	}
	for appID, sig := range c.ExpectedSigners {
		if appID == "" || !validHex(sig, 64) {
			return nil, errors.New("expected signer configuration is invalid")
		}
	}
	if c.Now == nil {
		c.Now = func() time.Time { return time.Now().UTC() }
	}
	roots, err := resolveRoots(c.ApprovedImportRoots)
	if err != nil {
		return nil, err
	}
	ws, err := store.OpenWorkspace(c.WorkspaceRoot)
	if err != nil {
		return nil, errors.New("private workspace unavailable or already in use")
	}
	root, err := filepath.Abs(c.WorkspaceRoot)
	if err != nil {
		_ = ws.Close()
		return nil, errors.New("private workspace unavailable")
	}
	fail := func(e error) (*Service, error) {
		_ = ws.Close()
		return nil, e
	}
	for _, d := range []string{"inspections", "authorizations", "installs"} {
		if err = ensurePrivateDir(filepath.Join(root, d)); err != nil {
			return fail(errors.New("private workspace unavailable"))
		}
	}
	key, err := loadOrCreateKey(root)
	if err != nil {
		return fail(err)
	}
	instance := make([]byte, 16)
	if _, err = rand.Read(instance); err != nil {
		return fail(errors.New("random source unavailable"))
	}
	tools := toolchain.NewManager(c.ToolPrefix, c.ToolManifest)
	tools.DeveloperDir = c.DeveloperDir
	toolPaths := make(map[string]string, len(c.ToolPaths)+1)
	for name, path := range c.ToolPaths {
		toolPaths[name] = path
	}
	if c.JavaPath != "" {
		toolPaths["java"] = c.JavaPath
	}
	tools.ToolPaths = toolPaths
	tools.GoRoot = c.GoRoot
	backend := c.LabBackend
	if backend == nil {
		lc := c.Lab
		if lc.DeveloperDir == "" {
			lc.DeveloperDir = c.DeveloperDir
		}
		lc.WorkspaceKey = append([]byte(nil), key...)
		for field, name := range map[*string]string{&lc.ADB: "adb", &lc.Xcrun: "xcrun", &lc.Devicectl: "devicectl", &lc.JDB: "jdb", &lc.LLDB: "lldb", &lc.InstrumentClient: "instrument_client"} {
			if *field == "" {
				*field = c.ToolPaths[name]
			}
		}
		l, lerr := lab.New(lc)
		if lerr != nil {
			return fail(errors.New("lab configuration invalid"))
		}
		backend = l
	}
	life, cancel := context.WithCancel(context.Background())
	s := &Service{
		cfg: c, root: root, key: key, ws: ws, tools: tools, lab: backend, now: c.Now,
		instanceID: hex.EncodeToString(instance), started: c.Now(),
		lifeCtx: life, lifeCancel: cancel, importSem: make(chan struct{}, 2), roots: roots,
		records: map[string]*inspectionRecord{}, discarded: map[string]bool{}, activeArt: map[string]int{},
		readers: map[string]int{}, retiring: map[string]bool{}, installs: map[string]*installState{}, cleanupPlans: map[string]cleanupSelection{},
	}
	s.mgr = jobs.NewManager(ws, s.execute)
	if err = s.recoverStartup(); err != nil {
		cancel()
		return fail(errors.New("workspace recovery state could not be reconciled"))
	}
	return s, nil
}

// Close stops admission, waits for jobs, tool installs, recovery and in-flight
// operations to finish, and only then releases the workspace lock. When the
// context expires first the lock is kept and Close may be retried.
func (s *Service) Close(ctx context.Context) error {
	if ctx == nil {
		return errors.New("nil close context")
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closing = true
	s.mu.Unlock()
	s.lifeCancel()
	if err := s.mgr.Shutdown(ctx); err != nil {
		return errors.New("shutdown incomplete: jobs are still stopping")
	}
	done := make(chan struct{})
	go func() {
		s.children.Wait()
		s.ops.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		return errors.New("shutdown incomplete: background work is still stopping")
	}
	if err := s.ws.Close(); err != nil {
		return errors.New("workspace lock could not be released")
	}
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	return nil
}

// enter admits one API operation and returns its completion func.
func (s *Service) enter() (func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing || s.closed {
		return nil, newError(503, "shutting_down", "service is shutting down")
	}
	s.ops.Add(1)
	return s.ops.Done, nil
}

// Health is the authenticated runtime identity document. Clients verify the
// workspace and instance identity, not only the process ID.
type Health struct {
	Schema      string    `json:"schema"`
	Status      string    `json:"status"`
	WorkspaceID string    `json:"workspace_id"`
	InstanceID  string    `json:"instance_id"`
	PID         int       `json:"pid"`
	StartedAt   time.Time `json:"started_at"`
}

// Health reports runtime ownership. WorkspaceID is a keyed digest and reveals
// neither the workspace path nor the key.
func (s *Service) Health(ctx context.Context) (Health, error) {
	if ctx == nil {
		return Health{}, invalid("nil context")
	}
	s.mu.Lock()
	closing := s.closing
	s.mu.Unlock()
	status := "ok"
	if closing {
		status = "shutting_down"
	}
	return Health{Schema: HealthSchema, Status: status, WorkspaceID: s.WorkspaceID(), InstanceID: s.instanceID, PID: os.Getpid(), StartedAt: s.started}, nil
}

// WorkspaceID is the stable public identity of this workspace.
func (s *Service) WorkspaceID() string {
	m := hmac.New(sha256.New, s.key)
	_, _ = m.Write([]byte("mhk-bulwark/workspace-id@1"))
	return hex.EncodeToString(m.Sum(nil))[:32]
}

// WorkspaceKey returns a copy of the private key for same-process consumers
// (secret fingerprints, opaque handles). It must never be serialized.
func (s *Service) workspaceKey() []byte { return append([]byte(nil), s.key...) }

// OperatorLabel is the server-set opaque label on minted grants.
func (s *Service) OperatorLabel() string { return s.cfg.OperatorLabel }

func validHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func resolveRoots(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	for _, r := range in {
		if !filepath.IsAbs(r) {
			return nil, errors.New("approved import roots must be absolute")
		}
		real, err := filepath.EvalSymlinks(filepath.Clean(r))
		if err != nil {
			return nil, errors.New("approved import root unavailable")
		}
		st, err := os.Stat(real)
		if err != nil || !st.IsDir() {
			return nil, errors.New("approved import root must be a directory")
		}
		out = append(out, real)
	}
	return out, nil
}

func ensurePrivateDir(p string) error {
	if err := os.Mkdir(p, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	st, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm()&0o077 != 0 {
		return errors.New("unsafe workspace directory")
	}
	return nil
}

// loadOrCreateKey returns the stable private 32-byte workspace key.
func loadOrCreateKey(root string) ([]byte, error) {
	path := filepath.Join(root, "workspace.key")
	st, err := os.Lstat(path)
	if err == nil {
		if !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 || st.Size() != 32 {
			return nil, errors.New("workspace key is unsafe or corrupt")
		}
		b, rerr := os.ReadFile(path)
		if rerr != nil || len(b) != 32 {
			return nil, errors.New("workspace key unreadable")
		}
		return b, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("workspace key unavailable")
	}
	key := make([]byte, 32)
	if _, err = rand.Read(key); err != nil {
		return nil, errors.New("random source unavailable")
	}
	f, err := os.CreateTemp(root, ".key-")
	if err != nil {
		return nil, errors.New("workspace key could not be created")
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = f.Chmod(0o600); err == nil {
		_, err = f.Write(key)
	}
	if err == nil {
		err = f.Sync()
	}
	if ce := f.Close(); err == nil {
		err = ce
	}
	if err != nil {
		return nil, errors.New("workspace key could not be created")
	}
	if err = os.Rename(tmp, path); err != nil {
		return nil, errors.New("workspace key could not be created")
	}
	return key, nil
}

func cleanText(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if len(s) > limit {
		s = s[:limit]
	}
	return strings.TrimSpace(s)
}
