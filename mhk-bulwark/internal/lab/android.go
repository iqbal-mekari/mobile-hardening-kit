package lab

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/jobs"
)

// androidDriver drives physical Android devices through the configured adb only. It never starts an
// emulator, never uses am set-debug-app or global developer settings, and reads evidence only through
// run-as on the owned lab package's files/mhk-lab/SESSION.jsonl.
type androidDriver struct{ s *Service }

var packagePathPattern = regexp.MustCompile(`^/[A-Za-z0-9_=./~+-]+\.apk$`)

func (s *Service) adb(ctx context.Context, serial string, timeout time.Duration, maxOut int64, stdin io.ReadCloser, args ...string) (jobs.ProcessResult, error) {
	return s.runTool(ctx, s.cfg.ADB, append([]string{"-s", serial}, args...), stdin, timeout, maxOut, nil)
}

func adbTransportError(res jobs.ProcessResult) bool {
	e := strings.ToLower(string(res.Stderr))
	return strings.Contains(e, "error:") || strings.Contains(e, "no devices") || strings.Contains(e, "device offline") || strings.Contains(e, "unauthorized")
}

// adbShell runs one device shell command and returns its stdout; the exit code is ignored because
// commands such as pm path / pidof exit non-zero when nothing matches.
func (s *Service) adbShell(ctx context.Context, serial, cmd string) (string, error) {
	res, err := s.adb(ctx, serial, 30*time.Second, 1<<20, nil, "shell", cmd)
	if err != nil {
		return "", err
	}
	if adbTransportError(res) {
		return "", errors.New("adb transport error")
	}
	return string(res.Stdout), nil
}

// adbShellRC returns stdout+stderr and the remote exit code.
func (s *Service) adbShellRC(ctx context.Context, serial, cmd string) (string, int, error) {
	res, err := s.adb(ctx, serial, 30*time.Second, 1<<20, nil, "shell", cmd)
	if err != nil {
		return "", 0, err
	}
	return string(res.Stdout) + string(res.Stderr), res.ExitCode, nil
}

func cleanToken(v string) string {
	return strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || r == '_' {
			return r
		}
		return -1
	}, strings.ToLower(v))
}

// androidDevices lists devices from `adb devices -l`. Emulators are listed as unsupported, never usable.
func (s *Service) androidDevices(ctx context.Context) ([]deviceRef, error) {
	res, err := s.runTool(ctx, s.cfg.ADB, []string{"devices", "-l"}, nil, 20*time.Second, 64<<10, nil)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, errors.New("adb devices failed")
	}
	var out []deviceRef
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || strings.HasPrefix(line, "*") || strings.HasPrefix(line, "List of") {
			continue
		}
		serial, state := f[0], f[1]
		h := s.handle(PlatformAndroid, serial)
		d := deviceRef{raw: serial, DeviceInfo: DeviceInfo{Handle: h, Platform: PlatformAndroid, Kind: "physical", Label: "Android device " + h[len(h)-4:], Connected: state == "device"}}
		switch {
		case state != "device":
			d.Reason = "device state is " + cleanToken(state)
		case strings.HasPrefix(serial, "emulator-"):
			d.Reason = "emulators are not permitted"
		default:
			q, qerr := s.adbShell(ctx, serial, "getprop ro.kernel.qemu")
			switch {
			case qerr != nil:
				d.Reason = "device properties unreadable"
			case strings.TrimSpace(q) == "1":
				d.Reason = "emulators are not permitted"
			default:
				d.Supported = true
			}
		}
		out = append(out, d)
	}
	return out, nil
}

func parsePIDs(out string) []int {
	var pids []int
	for _, f := range strings.Fields(out) {
		if n, err := strconv.Atoi(f); err == nil && n > 1 {
			pids = append(pids, n)
		}
	}
	return pids
}

func containsInt(xs []int, v int) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

func (a androidDriver) pids(ctx context.Context, serial, pkg string) ([]int, error) {
	out, err := a.s.adbShell(ctx, serial, "pidof "+pkg)
	if err != nil {
		return nil, err
	}
	return parsePIDs(out), nil
}

func (a androidDriver) remoteSHA(ctx context.Context, serial, path string) (string, error) {
	if !packagePathPattern.MatchString(path) {
		return "", errors.New("installed package path is not recognizable")
	}
	out, err := a.s.adbShell(ctx, serial, "sha256sum "+shellQuote(path))
	if err != nil {
		return "", err
	}
	f := strings.Fields(out)
	if len(f) == 0 || !hashPattern.MatchString(strings.ToLower(f[0])) {
		return "", errors.New("installed package digest is unavailable")
	}
	return strings.ToLower(f[0]), nil
}

func (a androidDriver) packagePaths(ctx context.Context, serial, pkg string) ([]string, error) {
	out, err := a.s.adbShell(ctx, serial, "pm path "+pkg)
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "package:") {
			paths = append(paths, strings.TrimPrefix(l, "package:"))
		}
	}
	return paths, nil
}

func (a androidDriver) state(ctx context.Context, dev deviceRef, desc Descriptor) (appState, error) {
	var st appState
	paths, err := a.packagePaths(ctx, dev.raw, desc.AppID)
	if err != nil {
		return st, err
	}
	if len(paths) > 0 {
		st.Present = true
		if len(paths) > 1 {
			st.Multi = true
		} else if st.Digest, err = a.remoteSHA(ctx, dev.raw, paths[0]); err != nil {
			return st, err
		}
	}
	pids, err := a.pids(ctx, dev.raw, desc.AppID)
	if err != nil {
		return st, err
	}
	st.Running = len(pids) > 0
	return st, nil
}

func (a androidDriver) deviceChecks(ctx context.Context, p *plan) error {
	out, err := a.s.adbShell(ctx, p.dev.raw, "getprop ro.build.version.sdk")
	if err != nil {
		return err
	}
	sdk, _ := strconv.Atoi(strings.TrimSpace(out))
	p.require(sdk >= 24, "device API level supports pidof and run-as evidence export", "device API level is below 24 or unreadable")
	return nil
}

const maxAndroidAPKStageBytes int64 = 2 << 30

func stageAndroidAPK(scratch, source, wantDigest string, expectedSize int64) (string, func() error, error) {
	if expectedSize <= 0 || expectedSize > maxAndroidAPKStageBytes {
		return "", nil, errors.New("artifact size is invalid for Android installation")
	}
	temp, err := os.CreateTemp(scratch, "target-*.apk")
	if err != nil {
		return "", nil, errors.New("private APK staging is unavailable")
	}
	path := temp.Name()
	cleanup := func() error {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return errors.New("private APK staging cleanup failed")
		}
		return nil
	}
	if err = temp.Close(); err != nil {
		return "", nil, errors.Join(errors.New("private APK staging is unavailable"), cleanup())
	}
	if err = os.Remove(path); err != nil {
		return "", nil, errors.Join(errors.New("private APK staging is unavailable"), cleanup())
	}
	if err = os.Link(source, path); err != nil {
		if !errors.Is(err, syscall.EXDEV) {
			return "", nil, errors.New("private APK staging failed")
		}
		if err = copyAPKToStage(path, source, expectedSize); err != nil {
			return "", nil, errors.Join(err, cleanup())
		}
	}
	digest, err := fileSHA256(path)
	if err != nil || digest != wantDigest {
		return "", nil, errors.Join(errors.New("staged APK does not match the artifact digest"), cleanup())
	}
	return path, cleanup, nil
}

func copyAPKToStage(destination, source string, expectedSize int64) error {
	sourceInfo, err := os.Lstat(source)
	if err != nil || !sourceInfo.Mode().IsRegular() {
		return errors.New("immutable APK input is unavailable")
	}
	src, err := os.Open(source)
	if err != nil {
		return errors.New("immutable APK input is unavailable")
	}
	defer src.Close()
	openedInfo, err := src.Stat()
	if err != nil || !os.SameFile(sourceInfo, openedInfo) || openedInfo.Size() != expectedSize {
		return errors.New("immutable APK input changed during staging")
	}
	dst, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("private APK staging failed")
	}
	n, copyErr := io.Copy(dst, io.LimitReader(src, expectedSize+1))
	closeErr := dst.Close()
	if copyErr != nil || closeErr != nil || n != expectedSize {
		_ = os.Remove(destination)
		return errors.New("immutable APK staging was incomplete")
	}
	return nil
}

func (a androidDriver) install(ctx context.Context, r *run) (digest string, retErr error) {
	serial := r.p.dev.raw
	staged, cleanup, err := stageAndroidAPK(a.s.scratch, r.p.inputPath, r.p.artifactSHA, r.p.req.Artifact.Size)
	if err != nil {
		return "", err
	}
	defer func() {
		if err := cleanup(); err != nil {
			retErr = errors.Join(retErr, err)
		}
	}()
	// Plain install without -r: it can never replace an existing package.
	res, err := a.s.adb(ctx, serial, 180*time.Second, 64<<10, nil, "install", staged)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 || !strings.Contains(string(res.Stdout), "Success") {
		return "", errors.New("adb install did not succeed")
	}
	paths, err := a.packagePaths(ctx, serial, r.p.desc.AppID)
	if err != nil || len(paths) != 1 {
		return "", errors.New("installed package is not verifiable")
	}
	digest, err = a.remoteSHA(ctx, serial, paths[0])
	if err != nil {
		return "", err
	}
	if digest != r.p.artifactSHA {
		return "", errors.New("installed package does not match the artifact digest")
	}
	if err := r.updateLease(func(l *Lease) { l.InstalledDigest = digest }); err != nil {
		return digest, fmt.Errorf("journal installed digest: %w", err)
	}
	return digest, nil
}

func (a androidDriver) amStart(ctx context.Context, r *run, cmd []byte) error {
	line := "am start -W -n " + r.p.desc.component() + " --es mhk_lab_command " + shellQuote(string(cmd))
	res, err := a.s.adb(ctx, r.p.dev.raw, 60*time.Second, 64<<10, nil, "shell", line)
	if err != nil {
		return err
	}
	out := string(res.Stdout) + string(res.Stderr)
	if res.ExitCode != 0 || adbTransportError(res) || strings.Contains(out, "Error") || strings.Contains(out, "Exception") {
		return errors.New("am start of the owned lab did not succeed")
	}
	return nil
}

func (a androidDriver) launch(ctx context.Context, r *run, cmd []byte) (int, error) {
	if err := a.amStart(ctx, r, cmd); err != nil {
		return 0, err
	}
	for i := 0; i < 20; i++ {
		pids, err := a.pids(ctx, r.p.dev.raw, r.p.desc.AppID)
		if err != nil {
			return 0, err
		}
		if len(pids) == 1 {
			return pids[0], nil
		}
		if len(pids) > 1 {
			return 0, errors.New("multiple processes for the owned application")
		}
		if err := sleepCtx(ctx, 300*time.Millisecond); err != nil {
			return 0, err
		}
	}
	return 0, errors.New("owned application process did not start")
}

func (a androidDriver) send(ctx context.Context, r *run, cmd []byte) error {
	return a.amStart(ctx, r, cmd)
}

// read returns the raw session file via run-as of the owned package only.
func (a androidDriver) read(ctx context.Context, r *run) ([]byte, error) {
	rel := "files/mhk-lab/" + r.session + ".jsonl"
	res, err := a.s.adb(ctx, r.p.dev.raw, 30*time.Second, a.s.cfg.MaxEvidenceBytes+4096, nil, "exec-out", "run-as", r.p.desc.AppID, "cat", rel)
	if errors.Is(err, jobs.ErrOutputLimit) {
		return nil, errors.New("lab evidence exceeds size limit")
	}
	if err != nil {
		return nil, err
	}
	// exec-out merges stderr and loses the exit code, so classify by content.
	t := bytes.TrimSpace(res.Stdout)
	if len(t) == 0 {
		return nil, errNoEvidenceYet
	}
	if t[0] != '{' {
		msg := string(t)
		switch {
		case strings.Contains(msg, "No such file"):
			return nil, errNoEvidenceYet
		case strings.Contains(msg, "run-as"):
			return nil, errors.New("scoped evidence export through run-as is refused for the owned package")
		}
		return nil, errors.New("evidence read returned unexpected content")
	}
	return res.Stdout, nil
}

func (a androidDriver) startFocus(ctx context.Context, r *run) error {
	pids, err := a.pids(ctx, r.p.dev.raw, r.p.desc.AppID)
	if err != nil {
		return err
	}
	if len(pids) != 1 || pids[0] != r.pid {
		return errors.New("owned process changed; refusing to act on it")
	}
	return nil
}

func (a androidDriver) debug(ctx context.Context, r *run) error {
	if a.s.cfg.JDB == "" {
		return errors.New("jdb is not configured")
	}
	if err := r.startMonitoring(ctx); err != nil {
		return err
	}
	port, err := freeLocalPort()
	if err != nil {
		return err
	}
	serial := r.p.dev.raw
	// Lease (PID + exact port) is journaled before the forward exists. --no-rebind refuses to take over
	// any existing forward.
	if err := r.mutateWith("port_forward", func(l *Lease) { l.Port, l.PID = port, r.pid }, func() error {
		if err := a.startFocus(ctx, r); err != nil {
			return err
		}
		res, e := a.s.adb(ctx, serial, 30*time.Second, 64<<10, nil, "forward", "--no-rebind", "tcp:"+strconv.Itoa(port), "jdwp:"+strconv.Itoa(r.pid))
		if e != nil {
			return e
		}
		if res.ExitCode != 0 || adbTransportError(res) {
			return errors.New("adb forward of the owned process did not succeed")
		}
		return nil
	}); err != nil {
		return err
	}
	if err := a.startFocus(ctx, r); err != nil {
		return err
	}
	args := []string{"-connect", fmt.Sprintf("com.sun.jdi.SocketAttach:hostname=127.0.0.1,port=%d", port)}
	return r.runClient(ctx, "debugger", a.s.cfg.JDB, args, "", "quit\n", "Initializing jdb", "debuggerAttach")
}

func (a androidDriver) capture(ctx context.Context, r *run) error {
	serial := r.p.dev.raw
	out, err := a.s.adbShell(ctx, serial, "dumpsys window | grep -E 'mCurrentFocus'")
	if err != nil {
		return err
	}
	focused := false
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "mCurrentFocus") && strings.Contains(l, r.p.desc.AppID+"/") {
			focused = true
		}
	}
	if !focused {
		return errors.New("owned lab is not the focused window; refusing screen capture")
	}
	if err := r.startMonitoring(ctx); err != nil {
		return err
	}
	// The capture streams to the host and is discarded; no device-side file is created.
	cerr := r.mutate("", func() error {
		res, e := a.s.adb(ctx, serial, 60*time.Second, 32<<20, nil, "exec-out", "screencap", "-p")
		if e != nil {
			return e
		}
		if !bytes.HasPrefix(res.Stdout, []byte("\x89PNG")) {
			return errors.New("screen capture produced no image")
		}
		return nil
	})
	return r.finishCapture(ctx, cerr)
}

func (a androidDriver) instrument(ctx context.Context, r *run) error {
	if err := r.startMonitoring(ctx); err != nil {
		return err
	}
	if err := a.startFocus(ctx, r); err != nil {
		return err
	}
	args := []string{"-D", r.p.dev.raw, "-p", strconv.Itoa(r.pid)}
	return r.runClient(ctx, "instrument", a.s.cfg.InstrumentClient, args, instrumentScript+"\n", "", instrumentMarker, "instrumentation")
}

// restore stops only job-owned resources and verifies each one. It never uninstalls an app that
// pre-existed, that changed, or that this job did not create.
func (a androidDriver) restore(ctx context.Context, l Lease, dev deviceRef, desc Descriptor) (Lease, []string) {
	var problems []string
	serial, pkg := dev.raw, desc.AppID
	add := func(msg string) { problems = append(problems, msg) }

	// 1. Job-owned port forward (exact port and exact owned PID only).
	if l.Port > 0 {
		spec := "tcp:" + strconv.Itoa(l.Port)
		target, found, err := a.forwardTarget(ctx, serial, spec)
		switch {
		case err != nil:
			add("cannot list port forwards")
		case found && target != "jdwp:"+strconv.Itoa(l.PID):
			add("port forward now targets a different process; refusing to remove it")
		default:
			if found {
				_, _ = a.s.adb(ctx, serial, 30*time.Second, 64<<10, nil, "forward", "--remove", spec)
				if _, still, e := a.forwardTarget(ctx, serial, spec); e != nil || still {
					add("owned port forward is still present")
					break
				}
			}
			l.Port = 0
		}
	}

	// 2. Stop only the process this job launched.
	blocked := false // a process we do not own is running: never stop or uninstall underneath it
	if l.hasResource("app_launch") {
		pids, err := a.pids(ctx, serial, pkg)
		switch {
		case err != nil:
			blocked = true
			add("cannot read the owned application process state")
		case len(pids) == 0:
			l.PID = 0
		case l.PID > 0 && !containsInt(pids, l.PID):
			blocked = true
			add("owned application runs under a process this job did not launch; leaving it running")
		default:
			_, _ = a.s.adbShell(ctx, serial, "am force-stop "+pkg)
			stopped := false
			for i := 0; i < 6 && !stopped; i++ {
				left, e := a.pids(ctx, serial, pkg)
				stopped = e == nil && len(left) == 0
				if !stopped {
					if sleepCtx(ctx, 500*time.Millisecond) != nil {
						break
					}
				}
			}
			if stopped {
				l.PID = 0
			} else {
				blocked = true
				add("owned application is still running")
			}
		}
	}

	// 3. Job-owned session file inside the owned package only.
	paths, perr := a.packagePaths(ctx, serial, pkg)
	if perr != nil {
		add("cannot read installed package state")
	}
	if l.hasResource("session_file") && noncePattern.MatchString(l.SessionID) && len(paths) > 0 {
		rel := "files/mhk-lab/" + l.SessionID + ".jsonl"
		_, _, _ = a.s.adbShellRC(ctx, serial, "run-as "+pkg+" rm -f "+rel)
		out, rc, err := a.s.adbShellRC(ctx, serial, "run-as "+pkg+" ls "+rel)
		if err != nil || rc == 0 || !strings.Contains(out, "No such file") {
			add("job-owned session file removal could not be verified")
		}
	}

	// 4. Original state: uninstall only the unchanged app this job created; verify pre-existing apps unchanged.
	switch {
	case perr != nil:
	case strings.HasPrefix(l.OriginalState, "present:"):
		want := strings.TrimPrefix(l.OriginalState, "present:")
		if len(paths) != 1 {
			add("original application is missing or changed")
		} else if d, err := a.remoteSHA(ctx, serial, paths[0]); err != nil || d != want {
			add("original application changed during the run")
		}
	case l.OriginalState == "absent" && l.hasResource("app_install"):
		if len(paths) == 0 {
			break
		}
		if blocked {
			add("job-created application left installed because it is still running")
			break
		}
		if len(paths) != 1 {
			add("job-created application changed (split packages); refusing uninstall")
			break
		}
		d, err := a.remoteSHA(ctx, serial, paths[0])
		if err != nil || d != l.TargetDigest || l.InstalledDigest == "" || d != l.InstalledDigest {
			add("job-created application ownership is unverified; refusing uninstall")
			break
		}
		res, err := a.s.adb(ctx, serial, 120*time.Second, 64<<10, nil, "uninstall", pkg)
		if err != nil || res.ExitCode != 0 {
			add("uninstall of the job-created application failed")
		}
		left, e := a.packagePaths(ctx, serial, pkg)
		if e != nil || len(left) != 0 {
			add("job-created application is still installed")
		}
	}
	return l, problems
}

// forwardTarget returns the remote spec of this device's forward for the local spec, if any.
func (a androidDriver) forwardTarget(ctx context.Context, serial, local string) (string, bool, error) {
	res, err := a.s.adb(ctx, serial, 30*time.Second, 64<<10, nil, "forward", "--list")
	if err != nil {
		return "", false, err
	}
	if res.ExitCode != 0 {
		return "", false, errors.New("adb forward --list failed")
	}
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && f[0] == serial && f[1] == local {
			return f[2], true, nil
		}
	}
	return "", false, nil
}
