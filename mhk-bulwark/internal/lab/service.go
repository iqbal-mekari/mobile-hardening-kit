package lab

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/jobs"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

// Lab platform names (distinct from model.Platform: the lab distinguishes simulators from devices).
const (
	PlatformAndroid      = "android"
	PlatformIOSSimulator = "ios_simulator"
	PlatformIOSDevice    = "ios_device"
)

// Run outcomes. Action success is never kit detection; DetectionObserved is reported separately.
const (
	OutcomeObserved           = "observed"            // action ran, the actual kit reported the scenario's signals/checks
	OutcomeNotObserved        = "not_observed"        // action ran, the actual kit reported nothing of interest
	OutcomeUnsupported        = "unsupported"         // prerequisite missing; nothing was mutated
	OutcomeNoObservation      = "observation_timeout" // action ran but the expected rows never arrived; never clean
	OutcomeFailed             = "failed"
	OutcomeCancelled          = "cancelled"
	OutcomeRestorationPending = "restoration_pending"
	OutcomeRestorationFailed  = "restoration_failed"
)

// Runner executes one bounded host-tool invocation. The default is jobs.RunProcess.
type Runner func(context.Context, jobs.ProcessSpec) (jobs.ProcessResult, error)

// Config carries explicit absolute tool paths. An empty path means the tool is unavailable.
type Config struct {
	ADB, Xcrun, Devicectl, JDB, LLDB, InstrumentClient string
	// InstrumentClientVersion is the exact trimmed `--version` output the instrumentation client must print.
	InstrumentClientVersion string
	DeveloperDir            string
	// ToolHome is the HOME given to host tools (adb keeps its authorization keys there). Default: user home.
	ToolHome string
	// ScratchDir is a private 0700 working directory. Default: a fresh private temp directory removed by Close.
	ScratchDir string
	// WorkspaceKey is the stable private 32-byte workspace secret used for opaque device handles.
	WorkspaceKey                      []byte
	MaxCommandBytes, MaxEvidenceBytes int64
	MaxLines                          int
	// ObservationWindow bounds each wait for app evidence (default 15s, max 30s).
	ObservationWindow time.Duration
	PollInterval      time.Duration
	// EnablePhysicalIOS permits listing physical iOS devices. It is off by default; physical iOS lab
	// execution is reported unsupported either way until it has been exercised with authorization.
	EnablePhysicalIOS bool
	// Labs adds operator-reviewed owned lab descriptors. The application ID must end in ".lab".
	Labs []Descriptor
	// Runner, Now and Random are test seams.
	Runner Runner
	Now    func() time.Time
	Random io.Reader
}

// Baseline is the explicit consumer-supplied expectation. It is never learned from runtime output.
type Baseline struct {
	AndroidInstallerPackages    []string          `json:"androidInstallerPackages,omitempty"`
	AndroidNativeLibraryDigests map[string]string `json:"androidNativeLibraryDigests,omitempty"`
	IOSBundledImages            []string          `json:"iosBundledImages,omitempty"`
	IOSTeamIdentifiers          []string          `json:"iosTeamIdentifiers,omitempty"`
}

// Hooks integrate durable job/workspace state supplied by the application service.
type Hooks struct {
	Progress func(jobID, phase, message string)
	// Journal MUST durably persist the cleanup lease before the supplied mutation is attempted.
	Journal func(jobID string, lease Lease) error
	// Phase receives lifecycle phases, including "restoring". An error before mutation aborts the run.
	Phase func(jobID, phase string) error
}

// Lease is the durable cleanup record. It never contains raw device identifiers: recovery re-resolves
// DeviceHandle through discovery.
type Lease struct {
	JobID, ScenarioID, DeviceHandle, SessionID, TargetID, TargetDigest string
	// Platform is android or ios_simulator.
	Platform, AppID string
	// OriginalState is "absent" or "present:<sha256 of the unchanged original base package>".
	OriginalState string
	// CreatedResource is a comma-separated set of job-owned resource tokens intended or created so far:
	// app_install, app_launch, session_file, port_forward, debugger, instrument.
	CreatedResource string
	// BundleDigest binds the iOS install tree independently of the canonical IPA/.app archive digest.
	BundleDigest string
	// InstalledDigest is the digest of the job-created install, recorded right after installation.
	InstalledDigest string
	PID             int
	Port            int
	Pending         bool
	Error           string
}

func (l Lease) hasResource(token string) bool {
	for _, t := range strings.Split(l.CreatedResource, ",") {
		if t == token {
			return true
		}
	}
	return false
}

func (l *Lease) addResource(token string) {
	if l.hasResource(token) {
		return
	}
	if l.CreatedResource == "" {
		l.CreatedResource = token
		return
	}
	l.CreatedResource += "," + token
}

type Request struct {
	JobID      string
	Artifact   model.Artifact
	Inspection ingest.Inspection
	// InputPath is the immutable imported input; ExtractedRoot is the contained extracted tree (used for ipa).
	InputPath, ExtractedRoot string
	// DeviceHandle and ScenarioID are an opaque device handle minted by this package (see Devices) and an approved scenario.
	DeviceHandle, ScenarioID string
	ExpectedSigner           string
	Baseline                 Baseline
	Hooks                    Hooks
}

type Result struct {
	JobID, ScenarioID, SessionID, Outcome string
	Supported                             bool
	UnsupportedReason                     string
	ActionSucceeded                       bool
	DetectionObserved                     bool
	Evidence                              []Evidence
	Restoration                           string // complete|pending|failed
	// DetachedDebugger reports the actual kit's post-detach observation: clear, not_clear, or unavailable.
	DetachedDebugger           string
	DetachedDebuggerObservedAt string
	DetachedDebuggerSource     string
	Error                      string // sanitized
}

type PreflightResult struct {
	Supported     bool
	Prerequisites []string // satisfied checks
	Unsupported   []string // unmet checks, each stating what is missing
	Target        Target
}
type Target struct{ Platform, OpaqueHandle, AppID, ArtifactSHA256, Signer string }

// DeviceInfo is the public, non-identifying view of a discovered device.
type DeviceInfo struct {
	Handle    string // opaque HMAC handle, stable per workspace key and device
	Platform  string // android|ios_simulator|ios_device
	Kind      string // physical|simulator
	Label     string // generic; never a personal device name
	Connected bool
	Supported bool
	Reason    string // why unsupported
}

type deviceRef struct {
	DeviceInfo
	raw string // private host binding; never exported, logged or journaled
}

// Service owns real owned-target simulation. It owns no jobs, queue, persistence, or HTTP.
type Service struct {
	cfg        Config
	labs       []Descriptor
	scratch    string
	ownScratch bool
	runner     Runner
	now        func() time.Time
	rnd        io.Reader
}

var labAppIDPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+\.lab$`)
var jobIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

func New(cfg Config) (*Service, error) {
	if len(cfg.WorkspaceKey) != 32 {
		return nil, errors.New("lab workspace key must be exactly 32 bytes")
	}
	for name, p := range map[string]string{"adb": cfg.ADB, "xcrun": cfg.Xcrun, "devicectl": cfg.Devicectl, "jdb": cfg.JDB, "lldb": cfg.LLDB, "instrument client": cfg.InstrumentClient, "developer dir": cfg.DeveloperDir, "tool home": cfg.ToolHome, "scratch dir": cfg.ScratchDir} {
		if p != "" && !filepath.IsAbs(p) {
			return nil, fmt.Errorf("lab %s path must be absolute", name)
		}
	}
	if cfg.MaxCommandBytes <= 0 || cfg.MaxCommandBytes > MaxCommandBytes {
		cfg.MaxCommandBytes = MaxCommandBytes
	}
	if cfg.MaxEvidenceBytes <= 0 {
		cfg.MaxEvidenceBytes = DefaultMaxEvidenceBytes
	}
	if cfg.MaxLines <= 0 {
		cfg.MaxLines = DefaultMaxLines
	}
	if cfg.ObservationWindow <= 0 {
		cfg.ObservationWindow = 15 * time.Second
	}
	if cfg.ObservationWindow > 30*time.Second {
		cfg.ObservationWindow = 30 * time.Second
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 500 * time.Millisecond
	}
	s := &Service{cfg: cfg, runner: cfg.Runner, now: cfg.Now, rnd: cfg.Random}
	if s.runner == nil {
		s.runner = jobs.RunProcess
	}
	if s.now == nil {
		s.now = func() time.Time { return time.Now().UTC() }
	}
	if s.rnd == nil {
		s.rnd = rand.Reader
	}
	labs := append([]Descriptor(nil), defaultLabs...)
	for _, d := range cfg.Labs {
		if err := d.validate(); err != nil {
			return nil, err
		}
		labs = append(labs, d)
	}
	s.labs = labs
	if s.cfg.ToolHome == "" {
		h, err := os.UserHomeDir()
		if err != nil || !filepath.IsAbs(h) {
			return nil, errors.New("lab tool home is unavailable; configure ToolHome")
		}
		s.cfg.ToolHome = h
	}
	if cfg.ScratchDir != "" {
		if err := os.MkdirAll(cfg.ScratchDir, 0o700); err != nil {
			return nil, errors.New("lab scratch directory unavailable")
		}
		s.scratch = cfg.ScratchDir
	} else {
		d, err := os.MkdirTemp("", "mhk-lab-")
		if err != nil {
			return nil, errors.New("lab scratch directory unavailable")
		}
		s.scratch, s.ownScratch = d, true
	}
	return s, nil
}

// Close removes a scratch directory this Service created itself.
func (s *Service) Close() error {
	if s.ownScratch {
		return os.RemoveAll(s.scratch)
	}
	return nil
}

func (s *Service) Scenarios() []Scenario { return Scenarios() }

// handle mints the opaque HMAC device handle. Raw serials/UDIDs never leave the host binding.
func (s *Service) handle(kind, raw string) string {
	m := hmac.New(sha256.New, s.cfg.WorkspaceKey)
	m.Write([]byte("mhk-bulwark/lab-device@1\x00"))
	m.Write([]byte(kind))
	m.Write([]byte{0})
	m.Write([]byte(raw))
	return "dev_" + hex.EncodeToString(m.Sum(nil))[:28]
}

func (s *Service) newSession() (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(s.rnd, b[:]); err != nil {
		return "", errors.New("session nonce unavailable")
	}
	return hex.EncodeToString(b[:]), nil
}

// Devices lists currently visible devices under opaque handles. Physical Android only, no emulators,
// booted iOS simulators; physical iOS only when explicitly enabled and then always unsupported for Run.
func (s *Service) Devices(ctx context.Context) ([]DeviceInfo, error) {
	refs, err := s.discover(ctx)
	out := make([]DeviceInfo, 0, len(refs))
	for _, r := range refs {
		out = append(out, r.DeviceInfo)
	}
	return out, err
}

func (s *Service) discover(ctx context.Context) ([]deviceRef, error) {
	var out []deviceRef
	var errs []string
	if s.cfg.ADB != "" {
		d, err := s.androidDevices(ctx)
		if err != nil {
			errs = append(errs, "android: "+s.sanitize(err))
		}
		out = append(out, d...)
	}
	if s.cfg.Xcrun != "" {
		d, err := s.simulators(ctx)
		if err != nil {
			errs = append(errs, "ios simulator: "+s.sanitize(err))
		}
		out = append(out, d...)
	}
	if s.cfg.EnablePhysicalIOS && s.cfg.Devicectl != "" {
		d, err := s.physicalIOS(ctx)
		if err != nil {
			errs = append(errs, "ios device: "+s.sanitize(err))
		}
		out = append(out, d...)
	}
	if len(errs) > 0 {
		return out, errors.New("device discovery incomplete: " + strings.Join(errs, "; "))
	}
	return out, nil
}

func (s *Service) resolveDevice(ctx context.Context, handle string) (deviceRef, error) {
	if !strings.HasPrefix(handle, "dev_") {
		return deviceRef{}, errors.New("unknown device handle")
	}
	refs, err := s.discover(ctx)
	for _, r := range refs {
		if r.Handle == handle {
			return r, nil
		}
	}
	if err != nil {
		return deviceRef{}, err
	}
	return deviceRef{}, errors.New("device handle is not connected")
}

func (s *Service) driverFor(platform string) (driver, error) {
	switch platform {
	case PlatformAndroid:
		return androidDriver{s}, nil
	case PlatformIOSSimulator:
		return iosSimDriver{s}, nil
	}
	return nil, errors.New("no lab driver for platform " + platform)
}

// sanitize converts an error into a bounded single-line message without tool paths or scratch paths.
func (s *Service) sanitize(err error, secrets ...string) string {
	if err == nil {
		return ""
	}
	return s.clean(err.Error(), secrets...)
}

func (s *Service) clean(msg string, secrets ...string) string {
	for _, sec := range append(secrets, s.cfg.ADB, s.cfg.Xcrun, s.cfg.Devicectl, s.cfg.JDB, s.cfg.LLDB, s.cfg.InstrumentClient, s.cfg.DeveloperDir, s.scratch, s.cfg.ToolHome) {
		if len(sec) >= 4 {
			msg = strings.ReplaceAll(msg, sec, "<redacted>")
		}
	}
	msg = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, msg)
	if len(msg) > 300 {
		msg = msg[:300]
	}
	return strings.TrimSpace(msg)
}

// run executes one bounded tool invocation inside the private scratch directory.
func (s *Service) runTool(ctx context.Context, exe string, args []string, stdin io.ReadCloser, timeout time.Duration, maxOut int64, env map[string]string) (jobs.ProcessResult, error) {
	if exe == "" {
		return jobs.ProcessResult{}, errors.New("tool is not configured")
	}
	if maxOut <= 0 {
		maxOut = 1 << 20
	}
	e := map[string]string{}
	for k, v := range env {
		e[k] = v
	}
	if s.cfg.DeveloperDir != "" {
		e["DEVELOPER_DIR"] = s.cfg.DeveloperDir
	}
	return s.runner(ctx, jobs.ProcessSpec{Executable: exe, Args: args, Dir: s.scratch, Home: s.cfg.ToolHome, TempDir: s.scratch, Env: e, Stdin: stdin, Timeout: timeout, TermGrace: 2 * time.Second, MaxOutputBytes: maxOut})
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
