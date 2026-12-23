package lab

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/jobs"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

const (
	labPkg     = "com.mekari.mobile_hardening_kit.sample.lab"
	testSerial = "PRIVATE-SERIAL-0001"
	apkPath    = "/data/app/~~abc/base.apk"
	otherHash  = "00000000000000000000000000000000000000000000000000000000000000aa"
	signerA    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	signerB    = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	reportRows = `[{"id":"android.signer.matches_expected","outcome":"not_configured","reason":"expected_signer_absent","evidence":{}},` +
		`{"id":"android.install_source.matches_expected","outcome":"not_configured","reason":"installer_baseline_absent","evidence":{}},` +
		`{"id":"android.native_libraries.match_expected","outcome":"not_configured","reason":"library_baseline_absent","evidence":{}},` +
		`{"id":"ios.bundled_images.match_expected","outcome":"unsupported","reason":"platform","evidence":{}},{"id":"android.debuggable","outcome":"unsupported","reason":"platform","evidence":{}},{"id":"android.app.virtual_host","outcome":"unsupported","reason":"platform","evidence":{}},{"id":"android.app.secondary_profile","outcome":"unsupported","reason":"platform","evidence":{}},{"id":"ios.signing_identity.matches_expected","outcome":"unsupported","reason":"platform","evidence":{}},` +
		`{"id":"android.accessibility.control_risk","outcome":"not_detected","reason":"no_controlling_service","evidence":{}},{"id":"android.signer.apk_consistent","outcome":"not_detected","reason":"signer_matches_apk","evidence":{}}]`
)

func stamp() string { return time.Now().UTC().Format("2006-01-02T15:04:05.000Z") }
func signal(kind string) string {
	return `[{"type":"` + kind + `","observedAt":"` + stamp() + `","metadata":{}}]`
}

// fakeDevice simulates one physical Android device behind adb plus a jdb client, and a lab app that
// writes real JSONL rows. It records every host mutation in events so tests can assert ordering.
type fakeDevice struct {
	mu                           sync.Mutex
	ownershipChanged             bool
	ownershipChangedOnMonitoring bool
	installed                    bool
	installedHash                string
	running                      bool
	installPath                  string
	installRace                  bool
	breakStageCleanup            bool
	installFailure               bool
	cancelOnInstall              context.CancelFunc
	pid                          int
	armed                        bool
	session                      string
	artifact                     string
	rows                         []string
	seq                          int
	events                       []string
	forwards                     map[string]string
	attached                     bool
	monitoring                   bool
	pendingReport                bool
	reportDelay                  int
	reads                        int
	suppressReport               bool
	spoofEvent                   bool
	failUninstall                bool
	reportSignals                string
	screenEventBeforeMonitoring  bool
	screenEventOnMonitoring      bool
	extraDevices                 string
	onReport                     func()
	jdbStdout                    string
	jdbExitCode                  int
	jdbExitCodeSet               bool
	suppressPostDetachSnapshot   bool
	keepAttachedAfterDetach      bool
	detachedOnce                 bool
}

func (f *fakeDevice) log(e string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, e)
}
func (f *fakeDevice) snapshotEvents() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.events...)
}

func (f *fakeDevice) evidence(action, source, signals, checks string) {
	f.seq++
	f.rows = append(f.rows, fmt.Sprintf(`{"schema":"bulwark/lab-evidence@1","session_id":"%s","sequence":%d,"artifact_sha256":"%s","action":"%s","source":"%s","signals":%s,"checks":%s,"observed_at":"%s","restoration":"not_required"}`,
		f.session, f.seq, f.artifact, action, source, signals, checks, stamp()))
}
func (f *fakeDevice) control(phase string) {
	f.seq++
	f.rows = append(f.rows, fmt.Sprintf(`{"schema":"bulwark/lab-control@1","session_id":"%s","sequence":%d,"artifact_sha256":"%s","observed_at":"%s","phase":"%s"}`, f.session, f.seq, f.artifact, stamp(), phase))
}

func (f *fakeDevice) handleCommand(c Command) {
	f.events = append(f.events, "cmd:"+c.Command)
	switch c.Command {
	case "snapshot":
		if f.suppressPostDetachSnapshot && f.detachedOnce {
			return
		}
		if !f.armed {
			f.armed, f.session, f.artifact = true, c.SessionID, c.ArtifactSHA256
			f.control("accepted")
		}
		sig := "[]"
		if f.attached {
			sig = signal("debuggerAttach")
		}
		f.evidence("snapshot", "actual_kit_snapshot", sig, "[]")
		if f.spoofEvent {
			f.evidence("integrityEvents", "actual_kit_event", signal("root"), "[]")
		}
		if f.screenEventBeforeMonitoring {
			f.evidence("screenEvents", "actual_kit_event", signal("screenCaptureActive"), "[]")
		}
	case "report":
		if f.onReport != nil {
			f.onReport()
		}
		if f.suppressReport {
			return
		}
		if f.reportDelay > 0 {
			f.pendingReport = true
			return
		}
		f.evidence("report", "actual_kit_report", f.signalsOrEmpty(), reportRows)
	case "startMonitoring":
		f.monitoring = true
		if f.ownershipChangedOnMonitoring {
			f.ownershipChanged = true
		}
		f.control("monitoring_started")
		if f.screenEventOnMonitoring {
			f.evidence("screenEvents", "actual_kit_event", signal("screenCaptureActive"), "[]")
		}
	case "stopMonitoring":
		f.control("monitoring_stopped")
	case "finish":
		f.control("finished")
	}
}
func (f *fakeDevice) signalsOrEmpty() string {
	if f.reportSignals == "" {
		return "[]"
	}
	return f.reportSignals
}

func (f *fakeDevice) run(ctx context.Context, spec jobs.ProcessSpec) (jobs.ProcessResult, error) {
	switch spec.Executable {
	case "/fake/jdb":
		return f.jdb(spec)
	case "/fake/adb":
		if len(spec.Args) >= 4 && spec.Args[2] == "install" {
			f.mu.Lock()
			cancel := f.cancelOnInstall
			f.cancelOnInstall = nil
			f.installPath = spec.Args[3]
			f.mu.Unlock()
			if cancel != nil {
				cancel()
				return jobs.ProcessResult{}, ctx.Err()
			}
		}
		return f.adb(spec), nil
	}
	return jobs.ProcessResult{}, errors.New("unexpected executable " + spec.Executable)
}

func (f *fakeDevice) jdb(spec jobs.ProcessSpec) (jobs.ProcessResult, error) {
	f.mu.Lock()
	ok := false
	for _, a := range spec.Args {
		for local := range f.forwards {
			if strings.Contains(a, "port="+strings.TrimPrefix(local, "tcp:")) {
				ok = true
			}
		}
	}
	if !ok {
		f.mu.Unlock()
		return jobs.ProcessResult{Stdout: []byte("Unable to attach to target VM.\n"), ExitCode: 1}, nil
	}
	f.events = append(f.events, "jdb-attach")
	if f.monitoring {
		f.attached = true
		f.evidence("integrityEvents", "actual_kit_event", signal("debuggerAttach"), "[]")
	}
	f.mu.Unlock()
	_, _ = io.ReadAll(spec.Stdin) // blocks until the host releases the gate
	f.mu.Lock()
	f.detachedOnce = true
	if !f.keepAttachedAfterDetach {
		f.attached = false
	}
	f.events = append(f.events, "jdb-detach")
	f.mu.Unlock()
	stdout := f.jdbStdout
	if stdout == "" {
		stdout = "Initializing jdb ...\n> "
	}
	exitCode := 0
	if f.jdbExitCodeSet {
		exitCode = f.jdbExitCode
	}
	return jobs.ProcessResult{Stdout: []byte(stdout), ExitCode: exitCode}, nil
}

func (f *fakeDevice) adb(spec jobs.ProcessSpec) jobs.ProcessResult {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := spec.Args
	ok := func(s string) jobs.ProcessResult { return jobs.ProcessResult{Stdout: []byte(s)} }
	if len(a) >= 1 && a[0] == "devices" {
		return ok("List of devices attached\n" + testSerial + "\tdevice usb:1-1 product:p model:Personal_Phone device:d transport_id:1\n" + f.extraDevices)
	}
	if len(a) < 3 || a[0] != "-s" || a[1] != testSerial {
		return jobs.ProcessResult{Stderr: []byte("error: device not found"), ExitCode: 1}
	}
	rest := a[2:]
	switch rest[0] {
	case "shell":
		return f.shell(rest[1])
	case "install":
		f.events = append(f.events, "install")
		if f.installed {
			return jobs.ProcessResult{Stdout: []byte("Failure [INSTALL_FAILED_ALREADY_EXISTS]"), ExitCode: 1}
		}
		f.installPath = rest[1]
		if filepath.Ext(rest[1]) != ".apk" {
			return jobs.ProcessResult{Stderr: []byte("adb: filename does not end .apk or .apex"), ExitCode: 1}
		}
		raw, err := os.ReadFile(rest[1])
		if err != nil {
			return jobs.ProcessResult{Stdout: []byte("Failure"), ExitCode: 1}
		}
		sum := sha256.Sum256(raw)
		if f.breakStageCleanup {
			if err := os.Remove(rest[1]); err != nil {
				return jobs.ProcessResult{Stderr: []byte("cannot replace stage"), ExitCode: 1}
			}
			if err := os.Mkdir(rest[1], 0o700); err != nil {
				return jobs.ProcessResult{Stderr: []byte("cannot block stage cleanup"), ExitCode: 1}
			}
			if err := os.WriteFile(filepath.Join(rest[1], "blocker"), []byte("x"), 0o600); err != nil {
				return jobs.ProcessResult{Stderr: []byte("cannot block stage cleanup"), ExitCode: 1}
			}
		}
		if f.installFailure {
			return jobs.ProcessResult{Stderr: []byte("simulated install failure"), ExitCode: 1}
		}
		if f.installRace {
			f.installed, f.installedHash = true, hex.EncodeToString(sum[:])
			return jobs.ProcessResult{Stdout: []byte("Failure [INSTALL_FAILED_ALREADY_EXISTS]"), ExitCode: 1}
		}
		f.installed, f.installedHash = true, hex.EncodeToString(sum[:])
		return ok("Performing Streamed Install\nSuccess\n")
	case "uninstall":
		f.events = append(f.events, "uninstall")
		if f.failUninstall {
			return jobs.ProcessResult{Stdout: []byte("Failure"), ExitCode: 1}
		}
		f.installed, f.running, f.rows = false, false, nil
		return ok("Success\n")
	case "exec-out":
		if len(rest) >= 5 && rest[1] == "run-as" && rest[3] == "cat" {
			f.reads++
			if f.pendingReport && f.reads > f.reportDelay {
				f.pendingReport = false
				f.evidence("report", "actual_kit_report", f.signalsOrEmpty(), reportRows)
			}
			if len(f.rows) == 0 {
				return ok("cat: " + rest[4] + ": No such file or directory\n")
			}
			return ok(strings.Join(f.rows, "\n") + "\n")
		}
	case "forward":
		switch rest[1] {
		case "--no-rebind":
			if _, exists := f.forwards[rest[2]]; exists {
				return jobs.ProcessResult{Stderr: []byte("error: cannot rebind existing socket"), ExitCode: 1}
			}
			f.forwards[rest[2]] = rest[3]
			f.events = append(f.events, "forward-add")
			return ok("")
		case "--list":
			var sb strings.Builder
			for l, r := range f.forwards {
				sb.WriteString(testSerial + " " + l + " " + r + "\n")
			}
			return ok(sb.String())
		case "--remove":
			delete(f.forwards, rest[2])
			f.events = append(f.events, "forward-remove")
			return ok("")
		}
	}
	return jobs.ProcessResult{Stderr: []byte("unexpected adb args"), ExitCode: 127}
}

func (f *fakeDevice) shell(cmd string) jobs.ProcessResult {
	ok := func(s string) jobs.ProcessResult { return jobs.ProcessResult{Stdout: []byte(s)} }
	switch {
	case cmd == "getprop ro.kernel.qemu":
		return ok("\n")
	case cmd == "getprop ro.build.version.sdk":
		return ok("32\n")
	case cmd == "pm path "+labPkg:
		if f.installed {
			return ok("package:" + apkPath + "\n")
		}
		return jobs.ProcessResult{ExitCode: 1}
	case cmd == "sha256sum '"+apkPath+"'":
		return ok(f.installedHash + "  " + apkPath + "\n")
	case cmd == "pidof "+labPkg:
		if f.ownershipChanged {
			return ok(fmt.Sprintf("%d\n", f.pid+1))
		}
		if f.running {
			return ok(fmt.Sprintf("%d\n", f.pid))
		}
		return jobs.ProcessResult{ExitCode: 1}
	case strings.HasPrefix(cmd, "am start -W -n "):
		if !f.installed {
			return ok("Error: Activity class does not exist\n")
		}
		raw := cmd[strings.Index(cmd, "'")+1 : strings.LastIndex(cmd, "'")]
		var c Command
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			return ok("Error: bad command\n")
		}
		f.running = true
		f.handleCommand(c)
		return ok("Status: ok\n")
	case cmd == "am force-stop "+labPkg:
		f.running = false
		f.events = append(f.events, "force-stop")
		return ok("")
	case strings.HasPrefix(cmd, "run-as "+labPkg+" rm -f "):
		f.rows = nil
		return ok("")
	case strings.HasPrefix(cmd, "run-as "+labPkg+" ls "):
		if len(f.rows) > 0 {
			return ok("present\n")
		}
		return jobs.ProcessResult{Stderr: []byte("ls: x: No such file or directory"), ExitCode: 1}
	case strings.HasPrefix(cmd, "dumpsys window"):
		return ok("  mCurrentFocus=Window{1 u0 " + labPkg + "/.LabActivity}\n")
	}
	return jobs.ProcessResult{Stderr: []byte("unexpected shell command: " + cmd), ExitCode: 127}
}

type harness struct {
	t           *testing.T
	f           *fakeDevice
	s           *Service
	apk         string
	hash        string
	mu          sync.Mutex
	leases      []Lease
	failJournal func(Lease) bool
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	apk := filepath.Join(dir, "lab.apk")
	content := []byte("fake apk bytes")
	if err := os.WriteFile(apk, content, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	f := &fakeDevice{forwards: map[string]string{}, pid: 4242}
	s, err := New(Config{ADB: "/fake/adb", JDB: "/fake/jdb", WorkspaceKey: bytes.Repeat([]byte{7}, 32), ToolHome: dir, ScratchDir: filepath.Join(dir, "scratch"),
		Runner: f.run, Random: strings.NewReader(strings.Repeat("\x11", 64)), PollInterval: 5 * time.Millisecond, ObservationWindow: 1500 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return &harness{t: t, f: f, s: s, apk: apk, hash: hex.EncodeToString(sum[:])}
}

func (h *harness) hooks() Hooks {
	return Hooks{Journal: func(jobID string, l Lease) error {
		h.mu.Lock()
		h.leases = append(h.leases, l)
		fail := h.failJournal != nil && h.failJournal(l)
		h.mu.Unlock()
		if fail {
			return errors.New("journal disk full")
		}
		h.f.log("journal:" + l.CreatedResource)
		return nil
	}}
}

func (h *harness) lastLease() Lease {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.leases) == 0 {
		h.t.Fatal("no lease journaled")
	}
	return h.leases[len(h.leases)-1]
}

func (h *harness) request(scenario string) Request {
	h.t.Helper()
	devs, err := h.s.Devices(context.Background())
	if err != nil || len(devs) == 0 {
		h.t.Fatalf("devices: %v %v", devs, err)
	}
	return Request{JobID: "job-1",
		Artifact:   model.Artifact{Schema: "bulwark/artifact@1", Identity: model.ArtifactIdentity{ID: "art-1", SHA256: h.hash, AppID: labPkg, Platform: model.Android}, Kind: "apk", Size: 14},
		Inspection: ingest.Inspection{Kind: "apk", Identity: ingest.Identity{AppID: labPkg, Platform: "android", SignerSHA256: signerA}, Android: &ingest.AndroidMetadata{Debuggable: true}},
		InputPath:  h.apk, DeviceHandle: devs[0].Handle, ScenarioID: scenario, Hooks: h.hooks()}
}

func indexOf(events []string, e string) int {
	for i, x := range events {
		if x == e {
			return i
		}
	}
	return -1
}
func indexContaining(events []string, sub string) int {
	for i, x := range events {
		if strings.Contains(x, sub) {
			return i
		}
	}
	return -1
}

func TestRunStockControlRestoresAbsentOriginalAndJournalsBeforeMutation(t *testing.T) {
	h := newHarness(t)
	res, err := h.s.Run(context.Background(), h.request(ScenarioStockControl))
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != OutcomeNotObserved || res.Restoration != "complete" || !res.ActionSucceeded || res.DetectionObserved {
		t.Fatalf("unexpected result %+v", res)
	}
	if _, ok := (Rows{Evidence: res.Evidence}).Find("report"); !ok || len(res.Evidence) != 2 {
		t.Fatalf("expected snapshot+report evidence, got %d rows", len(res.Evidence))
	}
	ev := h.f.snapshotEvents()
	j, i := indexOf(ev, "journal:app_install"), indexOf(ev, "install")
	if j < 0 || i < 0 || j > i {
		t.Fatalf("lease must be journaled before install: %v", ev)
	}
	if h.f.installed || h.f.running {
		t.Fatal("job-created app was not removed")
	}
	if l := h.lastLease(); l.Pending || strings.Contains(l.Error, testSerial) {
		t.Fatalf("final lease must be complete and carry no raw serial: %+v", l)
	}
	for _, l := range h.leases {
		if strings.Contains(fmt.Sprintf("%+v", l), testSerial) {
			t.Fatal("raw device serial leaked into the lease")
		}
	}
}

func TestRunReportsDetectionOnlyFromActualRows(t *testing.T) {
	h := newHarness(t)
	h.f.reportSignals = signal("root")
	res, _ := h.s.Run(context.Background(), h.request(ScenarioEnvironment))
	if res.Outcome != OutcomeObserved || !res.DetectionObserved || res.Restoration != "complete" {
		t.Fatalf("unexpected result %+v", res)
	}
}

func TestRunDelayedObservationWithinWindow(t *testing.T) {
	h := newHarness(t)
	h.f.reportDelay = 4
	res, _ := h.s.Run(context.Background(), h.request(ScenarioStockControl))
	if res.Outcome != OutcomeNotObserved || !res.ActionSucceeded {
		t.Fatalf("delayed report must still be collected: %+v", res)
	}
}

func TestRunObservationTimeoutIsNeverClean(t *testing.T) {
	h := newHarness(t)
	h.s.cfg.ObservationWindow = 150 * time.Millisecond
	h.f.suppressReport = true
	res, _ := h.s.Run(context.Background(), h.request(ScenarioStockControl))
	if res.Outcome != OutcomeNoObservation || res.ActionSucceeded || res.Restoration != "complete" || h.f.installed {
		t.Fatalf("timeout must be explicit and restored: %+v", res)
	}
}

func TestRunCancelStillRestores(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	h.f.onReport = cancel
	res, _ := h.s.Run(ctx, h.request(ScenarioStockControl))
	if res.Outcome != OutcomeCancelled || res.Restoration != "complete" || h.f.installed || h.f.running {
		t.Fatalf("cancel must restore on a detached context: %+v installed=%v", res, h.f.installed)
	}
}

func TestRunRestorationFailureStaysPendingAndJournaled(t *testing.T) {
	h := newHarness(t)
	h.f.failUninstall = true
	res, _ := h.s.Run(context.Background(), h.request(ScenarioStockControl))
	if res.Restoration != "pending" || res.Outcome != OutcomeRestorationPending || res.ActionSucceeded {
		t.Fatalf("unverified restoration must never be success: %+v", res)
	}
	if l := h.lastLease(); !l.Pending || l.Error == "" {
		t.Fatalf("lease must stay recoverable: %+v", l)
	}
}

func TestRunJournalFailureAbortsBeforeMutation(t *testing.T) {
	h := newHarness(t)
	h.failJournal = func(l Lease) bool { return l.hasResource("app_install") }
	res, _ := h.s.Run(context.Background(), h.request(ScenarioStockControl))
	if res.Outcome != OutcomeFailed || indexOf(h.f.snapshotEvents(), "install") >= 0 || h.f.installed {
		t.Fatalf("journal failure must abort before install: %+v events=%v", res, h.f.snapshotEvents())
	}
	if res.Restoration != "complete" {
		t.Fatalf("no phantom cleanup obligation expected: %+v", res)
	}
}

func TestRunRejectsEvidenceForUnrequestedAction(t *testing.T) {
	h := newHarness(t)
	h.f.spoofEvent = true
	res, _ := h.s.Run(context.Background(), h.request(ScenarioStockControl))
	if res.Outcome != OutcomeFailed || res.DetectionObserved || res.Restoration != "complete" {
		t.Fatalf("spoofed event row must be rejected: %+v", res)
	}
}

func TestRunRejectsScreenEventBeforeMonitoringCommand(t *testing.T) {
	h := newHarness(t)
	h.f.screenEventBeforeMonitoring = true
	res, err := h.s.Run(context.Background(), h.request(ScenarioStockControl))
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != OutcomeFailed || res.DetectionObserved {
		t.Fatalf("screen event evidence before startMonitoring must be rejected: %+v", res)
	}
}

func TestRunRefusesExistingDifferentOrRunningTarget(t *testing.T) {
	h := newHarness(t)
	h.f.installed, h.f.installedHash = true, otherHash
	res, _ := h.s.Run(context.Background(), h.request(ScenarioStockControl))
	if res.Outcome != OutcomeUnsupported || !strings.Contains(res.UnsupportedReason, "refusing to overwrite") || indexOf(h.f.snapshotEvents(), "install") >= 0 || !h.f.installed {
		t.Fatalf("existing different install must be refused untouched: %+v", res)
	}
	h2 := newHarness(t)
	h2.f.installed, h2.f.installedHash, h2.f.running = true, h2.hash, true
	res2, _ := h2.s.Run(context.Background(), h2.request(ScenarioStockControl))
	if res2.Outcome != OutcomeUnsupported || !strings.Contains(res2.UnsupportedReason, "already running") {
		t.Fatalf("running target must be refused: %+v", res2)
	}
}

func TestRunKeepsPreexistingIdenticalInstall(t *testing.T) {
	h := newHarness(t)
	h.f.installed, h.f.installedHash = true, h.hash
	res, _ := h.s.Run(context.Background(), h.request(ScenarioStockControl))
	ev := h.f.snapshotEvents()
	if res.Outcome != OutcomeNotObserved || res.Restoration != "complete" || indexOf(ev, "install") >= 0 || indexOf(ev, "uninstall") >= 0 || !h.f.installed || h.f.running {
		t.Fatalf("pre-existing app must be neither reinstalled nor uninstalled: %+v %v", res, ev)
	}
}
func TestAndroidInstallStagesExtensionlessImmutableBlob(t *testing.T) {
	h := newHarness(t)
	source := filepath.Join(filepath.Dir(h.apk), "blob")
	original, err := os.ReadFile(h.apk)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source, original, 0o600); err != nil {
		t.Fatal(err)
	}
	req := h.request(ScenarioStockControl)
	req.InputPath = source
	res, err := h.s.Run(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome == OutcomeFailed || !res.ActionSucceeded || res.Restoration != "complete" {
		t.Fatalf("extensionless artifact should install and restore: %+v", res)
	}
	if h.f.installPath == source || filepath.Ext(h.f.installPath) != ".apk" {
		t.Fatalf("SDK install must receive a private .apk staged path, got %q", h.f.installPath)
	}
	if _, err := os.Stat(h.f.installPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staged APK should be cleaned after install: stat err=%v path=%q", err, h.f.installPath)
	}
	stored, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stored, original) {
		t.Fatal("immutable extensionless source changed during install")
	}
}
func TestAndroidInstallFailureDoesNotUninstallConcurrentIdenticalApp(t *testing.T) {
	h := newHarness(t)
	h.f.installRace = true
	res, err := h.s.Run(context.Background(), h.request(ScenarioStockControl))
	if err != nil {
		t.Fatal(err)
	}
	ev := h.f.snapshotEvents()
	if res.Outcome != OutcomeRestorationPending || res.Restoration != "pending" || !h.f.installed || indexOf(ev, "uninstall") >= 0 {
		t.Fatalf("failed install with ambiguous same-digest package must stay pending without uninstall: result=%+v events=%v installed=%v", res, ev, h.f.installed)
	}
}
func TestAndroidInstallStageIsRemovedOnInstallFailure(t *testing.T) {
	h := newHarness(t)
	h.f.installFailure = true
	source := filepath.Join(filepath.Dir(h.apk), "blob")
	content, err := os.ReadFile(h.apk)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source, content, 0o600); err != nil {
		t.Fatal(err)
	}
	req := h.request(ScenarioStockControl)
	req.InputPath = source
	res, err := h.s.Run(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != OutcomeFailed || filepath.Ext(h.f.installPath) != ".apk" {
		t.Fatalf("expected install failure after staging, got result=%+v path=%q", res, h.f.installPath)
	}
	if _, err := os.Stat(h.f.installPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staged APK should be removed after install error: %v", err)
	}
}

func TestAndroidInstallStageIsRemovedOnCancellation(t *testing.T) {
	h := newHarness(t)
	source := filepath.Join(filepath.Dir(h.apk), "blob")
	content, err := os.ReadFile(h.apk)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source, content, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.f.cancelOnInstall = cancel
	req := h.request(ScenarioStockControl)
	req.InputPath = source
	_, err = h.s.Run(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Ext(h.f.installPath) != ".apk" {
		t.Fatalf("cancellation should happen after staging, got path %q", h.f.installPath)
	}
	if _, err := os.Stat(h.f.installPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staged APK should be removed after cancellation: %v", err)
	}
}
func TestAndroidInstallCleanupFailurePreservesVerifiedInstallOwnership(t *testing.T) {
	h := newHarness(t)
	h.f.breakStageCleanup = true
	res, err := h.s.Run(context.Background(), h.request(ScenarioStockControl))
	if err != nil {
		t.Fatal(err)
	}
	stage := h.f.installPath
	defer func() {
		_ = os.Remove(filepath.Join(stage, "blocker"))
		_ = os.Remove(stage)
	}()
	if res.Outcome != OutcomeFailed || !strings.Contains(res.Error, "staging cleanup failed") {
		t.Fatalf("cleanup failure must be reported: %+v", res)
	}
	if res.Restoration != "complete" || h.f.installed || indexOf(h.f.snapshotEvents(), "uninstall") < 0 {
		t.Fatalf("verified installed package must still be restored: result=%+v installed=%v events=%v", res, h.f.installed, h.f.snapshotEvents())
	}
	if h.lastLease().InstalledDigest != h.hash {
		t.Fatal("verified installed digest must remain journaled through staging cleanup failure")
	}
}

func TestAndroidInstallCleanupFailurePreservesPrimaryInstallError(t *testing.T) {
	h := newHarness(t)
	h.f.breakStageCleanup = true
	h.f.installFailure = true
	res, err := h.s.Run(context.Background(), h.request(ScenarioStockControl))
	if err != nil {
		t.Fatal(err)
	}
	stage := h.f.installPath
	defer func() {
		_ = os.Remove(filepath.Join(stage, "blocker"))
		_ = os.Remove(stage)
	}()
	if !strings.Contains(res.Error, "adb install did not succeed") || !strings.Contains(res.Error, "staging cleanup failed") {
		t.Fatalf("cleanup error must not replace the primary install error: %+v", res)
	}
}

func TestRunDebuggerAttachesOwnPIDAndRestoresForward(t *testing.T) {
	h := newHarness(t)
	h.f.screenEventOnMonitoring = true
	res, err := h.s.Run(context.Background(), h.request(ScenarioDebugger))
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != OutcomeObserved || !res.DetectionObserved || !res.ActionSucceeded || res.Restoration != "complete" {
		t.Fatalf("unexpected debugger result %+v", res)
	}
	if res.DetachedDebugger != "clear" || res.DetachedDebuggerObservedAt == "" || res.DetachedDebuggerSource != "actual_kit_snapshot" {
		t.Fatalf("post-detach clearance must retain bounded actual-kit proof: %+v", res)
	}
	ev := h.f.snapshotEvents()
	if j, f := indexContaining(ev, "port_forward"), indexOf(ev, "forward-add"); j < 0 || f < 0 || j > f {
		t.Fatalf("port and PID lease must be journaled before the forward: %v", ev)
	}
	if len(h.f.forwards) != 0 || indexOf(ev, "jdb-detach") < 0 || h.f.installed {
		t.Fatalf("forward/jdb/app were not restored: forwards=%v events=%v", h.f.forwards, ev)
	}
	if rows := (Rows{Evidence: res.Evidence}); !rows.HasSignal("debuggerAttach") {
		t.Fatal("debugger signal must come from the kit event row")
	}
	foundScreenEvent := false
	for _, evidence := range res.Evidence {
		if evidence.Action == "screenEvents" && evidence.Source == "actual_kit_event" {
			foundScreenEvent = true
		}
	}
	if !foundScreenEvent {
		t.Fatal("screen event evidence issued after monitoring started must be accepted")
	}
}

func TestRunDebuggerClearanceUnavailableWhenFreshSnapshotMissing(t *testing.T) {
	h := newHarness(t)
	h.s.cfg.ObservationWindow = 25 * time.Millisecond
	h.f.suppressPostDetachSnapshot = true
	res, err := h.s.Run(context.Background(), h.request(ScenarioDebugger))
	if err != nil {
		t.Fatal(err)
	}
	if res.DetachedDebugger != "unavailable" || res.DetachedDebuggerObservedAt != "" || res.DetachedDebuggerSource != "" {
		t.Fatalf("missing post-detach snapshot must not be reported clear: %+v", res)
	}
	if !res.ActionSucceeded || !res.DetectionObserved || res.Restoration != "complete" {
		t.Fatalf("missing clearance must not replace action, detection, or host restoration results: %+v", res)
	}
}

func TestRunDebuggerClearanceNotClearWhenStillAttached(t *testing.T) {
	h := newHarness(t)
	h.f.keepAttachedAfterDetach = true
	res, err := h.s.Run(context.Background(), h.request(ScenarioDebugger))
	if err != nil {
		t.Fatal(err)
	}
	if res.DetachedDebugger != "not_clear" || res.DetachedDebuggerSource != "actual_kit_snapshot" || res.DetachedDebuggerObservedAt == "" {
		t.Fatalf("still-attached condition must retain actual kit evidence: %+v", res)
	}
	if res.Outcome != OutcomeRestorationPending || res.Restoration != "pending" || !strings.Contains(res.Error, "debugger attachment still observed after detach") {
		t.Fatalf("observed debugger attachment must remain a restoration error: %+v", res)
	}
}

func TestRunDebuggerRejectsNonzeroClientExitAfterAttachMarker(t *testing.T) {
	h := newHarness(t)
	h.f.jdbExitCodeSet = true
	h.f.jdbExitCode = 1
	res, err := h.s.Run(context.Background(), h.request(ScenarioDebugger))
	if err != nil {
		t.Fatal(err)
	}
	if res.ActionSucceeded {
		t.Fatalf("nonzero debugger-client exit cannot count as a performed action: %+v", res)
	}
}

func TestIOSDebuggerAcknowledgementRequiresOwnedRunningPID(t *testing.T) {
	tests := []struct {
		name string
		pid  int
		out  string
		want bool
	}{
		{name: "running owned pid", pid: 4242, out: "Process 4242 is running.", want: true},
		{name: "stopped only", pid: 4242, out: "Process 4242 stopped", want: false},
		{name: "different pid", pid: 4242, out: "Process 4243 is running.", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := iosDebuggerRunningAck(tt.pid, []byte(tt.out)); got != tt.want {
				t.Fatalf("iosDebuggerRunningAck(%d, %q) = %v, want %v", tt.pid, tt.out, got, tt.want)
			}
		})
	}
}

func TestRunDebuggerRefusesChangedOwnedPIDBeforeForward(t *testing.T) {
	h := newHarness(t)
	h.f.ownershipChangedOnMonitoring = true
	_, err := h.s.Run(context.Background(), h.request(ScenarioDebugger))
	if err != nil {
		t.Fatal(err)
	}
	ev := h.f.snapshotEvents()
	if indexOf(ev, "forward-add") >= 0 || indexOf(ev, "jdb-attach") >= 0 {
		t.Fatalf("changed owned PID must be rejected before attach; events: %v", ev)
	}
}
func TestIOSAppArtifactUsesValidatedExtractedBundleAndRawIdentity(t *testing.T) {
	const bundleID = "com.mekari.mobilehardeningkit.lab"
	root := t.TempDir()
	extracted := filepath.Join(root, "tree")
	bundle := filepath.Join(extracted, "Payload", bundleID+".app")
	if err := os.MkdirAll(bundle, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "Info.plist"), []byte("validated plist"), 0o600); err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	member, err := zw.Create("Payload/" + bundleID + ".app/Info.plist")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(member, "validated plist"); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	blob := filepath.Join(root, "blob")
	if err := os.WriteFile(blob, archive.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(archive.Bytes())
	artifactSHA := hex.EncodeToString(sum[:])
	plist := []byte("validated plist")
	plistSHA := sha256.Sum256(plist)
	inspectionFiles := []ingest.File{{
		Path:   "Payload/" + bundleID + ".app/Info.plist",
		Size:   int64(len(plist)),
		SHA256: hex.EncodeToString(plistSHA[:]),
	}}
	req := Request{
		Artifact: model.Artifact{
			Kind:     "app",
			Identity: model.ArtifactIdentity{AppID: bundleID, Platform: model.IOS, SHA256: artifactSHA},
		},
		Inspection: ingest.Inspection{
			Kind:     "ipa",
			Identity: ingest.Identity{AppID: bundleID, Platform: "ios"},
			IOS:      &ingest.IOSMetadata{BundleID: bundleID},
			Files:    inspectionFiles,
		},
		InputPath:     blob,
		ExtractedRoot: extracted,
	}
	infoPath := filepath.Join(bundle, "Info.plist")
	assertRejectedBundle := func(change string) {
		t.Helper()
		bad := &plan{platform: PlatformIOSSimulator, artifactSHA: artifactSHA, req: req}
		if bad.checkInput() {
			t.Fatalf("pre-preflight extracted bundle %s must not be accepted", change)
		}
	}
	if err := os.WriteFile(infoPath, []byte("tampered before preflight"), 0o600); err != nil {
		t.Fatal(err)
	}
	assertRejectedBundle("with changed inspected content")
	if err := os.WriteFile(infoPath, plist, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(infoPath); err != nil {
		t.Fatal(err)
	}
	assertRejectedBundle("with a missing inspected file")
	if err := os.WriteFile(infoPath, plist, 0o600); err != nil {
		t.Fatal(err)
	}
	extraPath := filepath.Join(bundle, "unexpected.txt")
	if err := os.WriteFile(extraPath, []byte("uninspected"), 0o600); err != nil {
		t.Fatal(err)
	}
	assertRejectedBundle("with an added file")
	if err := os.Remove(extraPath); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(bundle, "unexpected-link")
	if err := os.Symlink("Info.plist", linkPath); err != nil {
		t.Fatal(err)
	}
	assertRejectedBundle("with a symlink")
	if err := os.Remove(linkPath); err != nil {
		t.Fatal(err)
	}
	p := &plan{platform: PlatformIOSSimulator, artifactSHA: artifactSHA, req: req}
	if !p.checkInput() {
		t.Fatalf("canonical .app artifact backed by inspected IPA container should be accepted: %v", p.unsupported)
	}
	if p.inputPath != blob || p.bundlePath != bundle || p.inputDigest != artifactSHA || p.bundleDigest == "" {
		t.Fatalf("raw artifact identity and extracted install bundle must stay distinct: input=%q bundle=%q inputDigest=%q bundleDigest=%q", p.inputPath, p.bundlePath, p.inputDigest, p.bundleDigest)
	}
	installedBundle := filepath.Join(root, "installed.app")
	if err := os.Mkdir(installedBundle, 0o755); err != nil {
		t.Fatal(err)
	}
	sourceFile := filepath.Join(bundle, "Info.plist")
	if err := os.Chmod(sourceFile, 0o600); err != nil {
		t.Fatal(err)
	}
	sourceInfo, err := os.Stat(sourceFile)
	if err != nil || sourceInfo.Mode().Perm() != 0o600 {
		t.Fatalf("source fixture mode must be exactly 0600: info=%v err=%v", sourceInfo, err)
	}
	installedFile := filepath.Join(installedBundle, "Info.plist")
	if err := os.WriteFile(installedFile, plist, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(installedFile, 0o644); err != nil {
		t.Fatal(err)
	}
	installedInfo, err := os.Stat(installedFile)
	if err != nil || installedInfo.Mode().Perm() != 0o644 || installedInfo.Mode().Perm() == sourceInfo.Mode().Perm() {
		t.Fatalf("installed fixture mode must be explicitly normalized to 0644: info=%v source=%v err=%v", installedInfo, sourceInfo.Mode().Perm(), err)
	}
	installedDigest, err := dirDigest(installedBundle)
	if err != nil || installedDigest != p.bundleDigest {
		t.Fatalf("an install-normalized mode must not change the canonical content-tree digest: source=%q installed=%q err=%v", p.bundleDigest, installedDigest, err)
	}
	r := &run{p: p, lc: NewLifecycle(Lease{CreatedResource: "app_launch"})}
	if err := r.revalidate(context.Background()); err != nil {
		t.Fatalf("unchanged canonical blob and extracted bundle should revalidate: %v", err)
	}
	if err := os.WriteFile(blob, []byte("changed blob"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.revalidate(context.Background()); err == nil {
		t.Fatal("modified canonical blob must fail source identity revalidation")
	}
	if err := os.WriteFile(blob, archive.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "Info.plist"), []byte("changed bundle"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.revalidate(context.Background()); err == nil {
		t.Fatal("modified extracted app bundle must fail directory snapshot revalidation")
	}
	ambiguousBundle := filepath.Join(extracted, "Payload", "other.app")
	if err := os.MkdirAll(ambiguousBundle, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ambiguousBundle, "Info.plist"), []byte("second app"), 0o600); err != nil {
		t.Fatal(err)
	}
	ambiguous := &plan{platform: PlatformIOSSimulator, artifactSHA: artifactSHA, req: req}
	if ambiguous.checkInput() {
		t.Fatal("multiple extracted app bundles must not be guessed")
	}
}
func TestIOSRestoreRequiresVerifiedTargetBundleOwnership(t *testing.T) {
	const bundleID = "com.mekari.mobilehardeningkit.lab"
	bundle := t.TempDir()
	if err := os.WriteFile(filepath.Join(bundle, "Info.plist"), []byte("owned bundle"), 0o600); err != nil {
		t.Fatal(err)
	}
	targetDigest, err := dirDigest(bundle)
	if err != nil {
		t.Fatal(err)
	}
	installed := true
	uninstallCalls := 0
	s, err := New(Config{
		Xcrun:        "/fake/xcrun",
		WorkspaceKey: bytes.Repeat([]byte{5}, 32),
		ToolHome:     t.TempDir(),
		Runner: func(_ context.Context, spec jobs.ProcessSpec) (jobs.ProcessResult, error) {
			if len(spec.Args) < 2 || spec.Args[0] != "simctl" {
				return jobs.ProcessResult{}, errors.New("unexpected xcrun request")
			}
			switch spec.Args[1] {
			case "get_app_container":
				if installed {
					return jobs.ProcessResult{Stdout: []byte(bundle)}, nil
				}
				return jobs.ProcessResult{Stdout: []byte("No such file"), ExitCode: 1}, nil
			case "uninstall":
				uninstallCalls++
				installed = false
				return jobs.ProcessResult{Stdout: []byte("Success")}, nil
			default:
				return jobs.ProcessResult{}, errors.New("unexpected simctl operation")
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	driver := iosSimDriver{s: s}
	dev := deviceRef{raw: "AUTHORIZED-SIMULATOR"}
	desc := Descriptor{Platform: PlatformIOSSimulator, AppID: bundleID, ArgStyle: "split"}
	lease := Lease{OriginalState: "absent", CreatedResource: "app_install", TargetDigest: strings.Repeat("0", 64), BundleDigest: targetDigest}
	if lease.OriginalState != "absent" || !lease.hasResource("app_install") {
		t.Fatal("test lease must identify an app installation from an absent original state")
	}
	if path, found, err := driver.containerPath(context.Background(), dev.raw, bundleID, "app"); err != nil || !found || path != bundle {
		t.Fatalf("test fixture must resolve the installed app container: path=%q found=%v err=%v", path, found, err)
	}
	_, problems := driver.restore(context.Background(), lease, dev, desc)
	if len(problems) == 0 || !installed || uninstallCalls != 0 {
		t.Fatalf("unverified install ownership must remain pending and untouched: problems=%v installed=%v uninstalls=%d", problems, installed, uninstallCalls)
	}
	lease.InstalledDigest = targetDigest
	_, problems = driver.restore(context.Background(), lease, dev, desc)
	if len(problems) != 0 || installed || uninstallCalls != 1 {
		t.Fatalf("verified target bundle ownership should permit cleanup: problems=%v installed=%v uninstalls=%d", problems, installed, uninstallCalls)
	}
}
func TestIOSOwnedAliveRequiresSimulatorProcessIdentity(t *testing.T) {
	var output string
	s, err := New(Config{
		Xcrun:        "/fake/xcrun",
		WorkspaceKey: bytes.Repeat([]byte{3}, 32),
		ToolHome:     t.TempDir(),
		Runner: func(context.Context, jobs.ProcessSpec) (jobs.ProcessResult, error) {
			return jobs.ProcessResult{Stdout: []byte(output)}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	r := &run{
		s:   s,
		pid: os.Getpid(),
		p: &plan{
			dev:  deviceRef{raw: "SIMULATOR-UDID"},
			desc: Descriptor{AppID: labPkg},
		},
	}
	d := iosSimDriver{s: s}
	output = "123\t0\tUIKitApplication:" + labPkg + ":foreground\n"
	if err := d.ownedAlive(context.Background(), r); err == nil {
		t.Fatal("PID reuse by an unrelated host process must not prove simulator app ownership")
	}
	output = fmt.Sprintf("%d\t0\tUIKitApplication:%s[app]\n", r.pid, labPkg)
	if err := d.ownedAlive(context.Background(), r); err != nil {
		t.Fatalf("valid simulator process identity should be accepted: %v", err)
	}
}

func TestRecoverUninstallsOnlyUnchangedJobCreatedApp(t *testing.T) {
	h := newHarness(t)
	h.f.installed, h.f.installedHash, h.f.running = true, h.hash, true
	h.f.rows = []string{"x"}
	devs, _ := h.s.Devices(context.Background())
	lease := Lease{JobID: "job-r", ScenarioID: ScenarioStockControl, DeviceHandle: devs[0].Handle, SessionID: strings.Repeat("a", 32), Platform: PlatformAndroid, AppID: labPkg,
		OriginalState: "absent", CreatedResource: "app_install,app_launch,session_file", InstalledDigest: h.hash, TargetDigest: h.hash, PID: 4242, Pending: true}
	out, err := h.s.Recover(context.Background(), []Lease{lease}, h.hooks())
	if err != nil || len(out) != 1 || out[0].Pending || h.f.installed {
		t.Fatalf("recovery should complete: %+v %v installed=%v", out, err, h.f.installed)
	}

	changed := newHarness(t)
	changed.f.installed, changed.f.installedHash, changed.f.running = true, otherHash, false
	devs, _ = changed.s.Devices(context.Background())
	lease.DeviceHandle = devs[0].Handle
	out, _ = changed.s.Recover(context.Background(), []Lease{lease}, changed.hooks())
	if len(out) != 1 || !out[0].Pending || !strings.Contains(out[0].Error, "refusing uninstall") || !changed.f.installed {
		t.Fatalf("changed app must not be uninstalled: %+v", out)
	}

	foreign := newHarness(t)
	foreign.f.installed, foreign.f.installedHash, foreign.f.running, foreign.f.pid = true, foreign.hash, true, 999
	devs, _ = foreign.s.Devices(context.Background())
	lease.DeviceHandle = devs[0].Handle
	out, _ = foreign.s.Recover(context.Background(), []Lease{lease}, foreign.hooks())
	if len(out) != 1 || !out[0].Pending || !foreign.f.running {
		t.Fatalf("a process this job did not launch must be left alone: %+v", out)
	}
}

func TestPreflightTargetBinding(t *testing.T) {
	h := newHarness(t)
	req := h.request(ScenarioAlternateSign)
	req.ExpectedSigner = signerA // equals the actual signer: not an alternate-signed fixture
	if pf, _ := h.s.Preflight(context.Background(), req); pf.Supported {
		t.Fatal("alternate-signed scenario must require a differing expected signer")
	}
	req.ExpectedSigner = signerB
	if pf, err := h.s.Preflight(context.Background(), req); err != nil || !pf.Supported || pf.Target.Signer != signerA {
		t.Fatalf("preflight should pass: %+v %v", pf, err)
	}
	req = h.request(ScenarioStockControl)
	req.Artifact.Identity.AppID = "com.example.production"
	req.Inspection.Identity.AppID = "com.example.production"
	if pf, _ := h.s.Preflight(context.Background(), req); pf.Supported || !strings.Contains(strings.Join(pf.Unsupported, ";"), "owned .lab") {
		t.Fatalf("unreviewed target must be unsupported: %+v", pf)
	}
	req = h.request(ScenarioNativeLibrary)
	if pf, _ := h.s.Preflight(context.Background(), req); pf.Supported {
		t.Fatal("native-library scenario without an explicit consumer baseline must be unsupported")
	}
	req.Baseline.AndroidNativeLibraryDigests = map[string]string{"lib/arm64-v8a/libx.so": h.hash}
	if pf, _ := h.s.Preflight(context.Background(), req); !pf.Supported {
		t.Fatalf("explicit baseline should be accepted: %+v", pf)
	}
	req.InputPath = filepath.Join(filepath.Dir(h.apk), "missing.apk")
	if pf, _ := h.s.Preflight(context.Background(), req); pf.Supported {
		t.Fatal("missing immutable input must be unsupported")
	}
}

func TestPreflightRequiresConfiguredInstrumentClient(t *testing.T) {
	h := newHarness(t)
	if pf, _ := h.s.Preflight(context.Background(), h.request(ScenarioInstrumentation)); pf.Supported {
		t.Fatal("instrumentation without an explicit version-checked client must be unsupported, not ready")
	}
}

func TestDevicesAreOpaqueAndExcludeEmulators(t *testing.T) {
	h := newHarness(t)
	h.f.extraDevices = "emulator-5554\tdevice\nUNAUTH\tunauthorized\n"
	devs, err := h.s.Devices(context.Background())
	if err != nil || len(devs) != 3 {
		t.Fatalf("devices: %+v %v", devs, err)
	}
	for _, d := range devs {
		blob := fmt.Sprintf("%+v", d)
		if strings.Contains(blob, testSerial) || strings.Contains(blob, "Personal_Phone") || strings.Contains(blob, "emulator-5554") || !strings.HasPrefix(d.Handle, "dev_") {
			t.Fatalf("device info leaks identifiers: %s", blob)
		}
	}
	if !devs[0].Supported || devs[1].Supported || devs[2].Supported || devs[2].Connected {
		t.Fatalf("only the physical authorized device is usable: %+v", devs)
	}
	again, _ := h.s.Devices(context.Background())
	if again[0].Handle != devs[0].Handle {
		t.Fatal("handles must be stable")
	}
	other, _ := New(Config{ADB: "/fake/adb", WorkspaceKey: bytes.Repeat([]byte{9}, 32), ToolHome: t.TempDir(), Runner: h.f.run})
	odevs, _ := other.Devices(context.Background())
	if odevs[0].Handle == devs[0].Handle {
		t.Fatal("handles must depend on the private workspace key")
	}
}

func TestNewValidatesConfig(t *testing.T) {
	if _, err := New(Config{WorkspaceKey: []byte("short")}); err == nil {
		t.Fatal("accepted a short workspace key")
	}
	if _, err := New(Config{WorkspaceKey: bytes.Repeat([]byte{1}, 32), ADB: "adb", ToolHome: t.TempDir()}); err == nil {
		t.Fatal("accepted a relative tool path")
	}
	if _, err := New(Config{WorkspaceKey: bytes.Repeat([]byte{1}, 32), ToolHome: t.TempDir(), Labs: []Descriptor{{Platform: PlatformAndroid, AppID: "com.example.prod", Activity: ".A"}}}); err == nil {
		t.Fatal("accepted a non-.lab descriptor")
	}
}

func TestParseRowsControlsStalenessAndSpoofing(t *testing.T) {
	ctrl := `{"schema":"bulwark/lab-control@1","session_id":"` + testSession + `","sequence":2,"artifact_sha256":"` + testHash + `","observed_at":"2026-01-02T03:04:06Z","phase":"error","error":{"kind":"report_timeout","message":"no foreground"}}`
	rows, err := ParseRows(strings.NewReader(snapshotRow+"\n"+ctrl+"\n"), testSession, testHash, ParseOptions{})
	if err != nil || rows.ControlError() == nil || rows.ControlError().Kind != "report_timeout" || len(rows.Evidence) != 1 {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
	late := ParseOptions{NotBefore: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
	if _, err := ParseRows(strings.NewReader(snapshotRow+"\n"), testSession, testHash, late); err == nil {
		t.Fatal("accepted a stale row")
	}
	early := ParseOptions{NotAfter: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)}
	if _, err := ParseRows(strings.NewReader(snapshotRow+"\n"), testSession, testHash, early); err == nil {
		t.Fatal("accepted a future row")
	}
	withBinding := strings.Replace(snapshotRow, `"restoration":"not_required"`, `"restoration":"not_required","host_binding":{"artifact_sha256":"`+testHash+`","verified_at":"2026-01-02T03:04:05Z"}`, 1)
	if _, err := ParseRows(strings.NewReader(withBinding+"\n"), testSession, testHash, ParseOptions{}); err == nil {
		t.Fatal("accepted an app-set host_binding")
	}
	wrongSource := strings.Replace(snapshotRow, `"actual_kit_snapshot"`, `"actual_kit_report"`, 1)
	if _, err := ParseRows(strings.NewReader(wrongSource+"\n"), testSession, testHash, ParseOptions{}); err == nil {
		t.Fatal("accepted a source/action mismatch")
	}
	dupSeq := snapshotRow + "\n" + snapshotRow + "\n"
	if _, err := ParseRows(strings.NewReader(dupSeq), testSession, testHash, ParseOptions{}); err == nil {
		t.Fatal("accepted a repeated sequence")
	}
	if got := trimPartialLine([]byte(snapshotRow + "\n{\"sche")); string(got) != snapshotRow+"\n" {
		t.Fatalf("partial tail not trimmed: %q", got)
	}
}

func TestGatedInputHoldsUntilRelease(t *testing.T) {
	g := newGatedInput(context.Background(), "first\n", "quit\n")
	done := make(chan string, 1)
	go func() { b, _ := io.ReadAll(g); done <- string(b) }()
	select {
	case <-done:
		t.Fatal("stdin closed before release")
	case <-time.After(50 * time.Millisecond):
	}
	g.Release()
	g.Release()
	if got := <-done; got != "first\nquit\n" {
		t.Fatalf("got %q", got)
	}
}

func TestBaselineWireRejectsInvalidAndNormalizes(t *testing.T) {
	if _, err := (Baseline{AndroidNativeLibraryDigests: map[string]string{"lib/a.so": "xyz"}}).wireBaseline(); err == nil {
		t.Fatal("accepted a malformed digest")
	}
	m, err := (Baseline{AndroidNativeLibraryDigests: map[string]string{"lib/a.so": strings.ToUpper(testHash)}, IOSBundledImages: []string{"Frameworks/A.framework/A"}}).wireBaseline()
	if err != nil || m["androidNativeLibraryDigests"].(map[string]any)["lib/a.so"] != testHash || len(m["iosBundledImages"].([]string)) != 1 {
		t.Fatalf("m=%v err=%v", m, err)
	}
	if empty, _ := (Baseline{}).wireBaseline(); len(empty) != 0 {
		t.Fatal("absent baseline must stay empty")
	}
}

func TestShellQuoteAndDetection(t *testing.T) {
	if got := shellQuote(`a'b`); got != `'a'\''b'` {
		t.Fatalf("got %s", got)
	}
	empty := Rows{}
	if detection(ScenarioDebugger, empty) {
		t.Fatal("empty rows must never count as detection")
	}
}
