package lab

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/jobs"
)

// iosSimDriver drives already-booted iOS simulators through the configured xcrun. App data is read
// only from the owned lab's own Documents/mhk-lab/SESSION.jsonl inside the container reported by
// get_app_container for the owned bundle ID.
type iosSimDriver struct{ s *Service }

const physicalIOSReason = "physical iOS lab execution is unexercised and not authorized; collect evidence through a manual export with recorded provenance"

func xcrunArgs(exe, sub string, args []string) []string {
	if filepath.Base(exe) == "xcrun" {
		return append([]string{sub}, args...)
	}
	return args
}

func (s *Service) simctl(ctx context.Context, timeout time.Duration, maxOut int64, args ...string) (jobs.ProcessResult, error) {
	return s.runTool(ctx, s.cfg.Xcrun, xcrunArgs(s.cfg.Xcrun, "simctl", args), nil, timeout, maxOut, nil)
}

// simulators lists booted iOS simulators only; this package never boots, creates or erases a simulator.
func (s *Service) simulators(ctx context.Context) ([]deviceRef, error) {
	res, err := s.simctl(ctx, 30*time.Second, 4<<20, "list", "devices", "booted", "-j")
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, errors.New("simctl list failed")
	}
	var doc struct {
		Devices map[string][]struct {
			UDID        string `json:"udid"`
			State       string `json:"state"`
			IsAvailable bool   `json:"isAvailable"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(res.Stdout, &doc); err != nil {
		return nil, errors.New("simctl list returned invalid JSON")
	}
	var out []deviceRef
	for runtime, list := range doc.Devices {
		if !strings.Contains(runtime, "SimRuntime.iOS") {
			continue
		}
		for _, d := range list {
			if d.State != "Booted" || d.UDID == "" {
				continue
			}
			h := s.handle(PlatformIOSSimulator, d.UDID)
			out = append(out, deviceRef{raw: d.UDID, DeviceInfo: DeviceInfo{Handle: h, Platform: PlatformIOSSimulator, Kind: "simulator", Label: "iOS simulator " + h[len(h)-4:], Connected: true, Supported: d.IsAvailable}})
			if !d.IsAvailable {
				out[len(out)-1].Reason = "simulator runtime is unavailable"
			}
		}
	}
	return out, nil
}

// physicalIOS lists physical iOS devices through devicectl only when explicitly enabled. They are
// always reported unsupported for Run (no authorization, no exercised workflow).
// ASSUMPTION: the devicectl JSON shape {result:{devices:[{identifier,...}]}} is unverified here.
func (s *Service) physicalIOS(ctx context.Context) ([]deviceRef, error) {
	f, err := os.CreateTemp(s.scratch, "devices-*.json")
	if err != nil {
		return nil, errors.New("scratch file unavailable")
	}
	path := f.Name()
	f.Close()
	defer os.Remove(path)
	res, err := s.runTool(ctx, s.cfg.Devicectl, xcrunArgs(s.cfg.Devicectl, "devicectl", []string{"list", "devices", "--json-output", path, "--timeout", "10"}), nil, 30*time.Second, 1<<20, nil)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, errors.New("devicectl list failed")
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) > 4<<20 {
		return nil, errors.New("devicectl output unreadable")
	}
	var doc struct {
		Result struct {
			Devices []struct {
				Identifier string `json:"identifier"`
			} `json:"devices"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, errors.New("devicectl returned invalid JSON")
	}
	var out []deviceRef
	for _, d := range doc.Result.Devices {
		if d.Identifier == "" {
			continue
		}
		h := s.handle(PlatformIOSDevice, d.Identifier)
		out = append(out, deviceRef{raw: d.Identifier, DeviceInfo: DeviceInfo{Handle: h, Platform: PlatformIOSDevice, Kind: "physical", Label: "iOS device " + h[len(h)-4:], Connected: true, Supported: false, Reason: physicalIOSReason}})
	}
	return out, nil
}

var launchPIDPattern = regexp.MustCompile(`:\s*(\d+)\s*$`)

func (d iosSimDriver) containerPath(ctx context.Context, udid, bid, kind string) (string, bool, error) {
	res, err := d.s.simctl(ctx, 30*time.Second, 64<<10, "get_app_container", udid, bid, kind)
	if err != nil {
		return "", false, err
	}
	out := strings.TrimSpace(string(res.Stdout))
	if res.ExitCode == 0 && filepath.IsAbs(out) {
		return out, true, nil
	}
	msg := string(res.Stdout) + string(res.Stderr)
	if strings.Contains(msg, "No such file") || strings.Contains(msg, "code=2") || strings.Contains(msg, "not found") {
		return "", false, nil
	}
	return "", false, errors.New("app container lookup failed")
}

func (d iosSimDriver) running(ctx context.Context, udid, bid string) (bool, error) {
	res, err := d.s.simctl(ctx, 30*time.Second, 4<<20, "spawn", udid, "launchctl", "list")
	if err != nil {
		return false, err
	}
	if res.ExitCode != 0 {
		return false, errors.New("launchctl list failed")
	}
	return strings.Contains(string(res.Stdout), "UIKitApplication:"+bid), nil
}

func (d iosSimDriver) state(ctx context.Context, dev deviceRef, desc Descriptor) (appState, error) {
	var st appState
	_, found, err := d.containerPath(ctx, dev.raw, desc.AppID, "app")
	if err != nil {
		return st, err
	}
	st.Present = found
	if found {
		if st.Running, err = d.running(ctx, dev.raw, desc.AppID); err != nil {
			return st, err
		}
	}
	return st, nil
}

func (d iosSimDriver) deviceChecks(ctx context.Context, p *plan) error {
	p.require(d.s.cfg.Xcrun != "", "xcrun is configured", "xcrun is not configured")
	return nil
}

func (d iosSimDriver) install(ctx context.Context, r *run) (string, error) {
	udid, bid := r.p.dev.raw, r.p.desc.AppID
	res, err := d.s.simctl(ctx, 180*time.Second, 64<<10, "install", udid, r.p.bundlePath)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", errors.New("simctl install did not succeed")
	}
	path, found, err := d.containerPath(ctx, udid, bid, "app")
	if err != nil || !found {
		return "", errors.New("installed app is not verifiable")
	}
	digest, err := dirDigest(path)
	if err != nil || digest != r.p.bundleDigest {
		return "", errors.New("installed app does not match the selected artifact bundle")
	}
	return digest, nil
}

func (d iosSimDriver) launch(ctx context.Context, r *run, cmd []byte) (int, error) {
	args := []string{"launch", r.p.dev.raw, r.p.desc.AppID}
	if r.p.desc.ArgStyle == "joined" {
		args = append(args, "--mhk-lab-command "+string(cmd))
	} else {
		args = append(args, "--mhk-lab-command", string(cmd))
	}
	res, err := d.s.simctl(ctx, 60*time.Second, 64<<10, args...)
	if err != nil {
		return 0, err
	}
	m := launchPIDPattern.FindStringSubmatch(strings.TrimSpace(string(res.Stdout)))
	if res.ExitCode != 0 || m == nil {
		return 0, errors.New("simctl launch of the owned lab did not succeed")
	}
	pid, err := strconv.Atoi(m[1])
	if err != nil || pid <= 1 {
		return 0, errors.New("simctl launch returned an invalid process ID")
	}
	return pid, nil
}

func (d iosSimDriver) send(ctx context.Context, r *run, cmd []byte) error {
	return d.writeCommandInbox(ctx, r, cmd)
}

func (d iosSimDriver) read(ctx context.Context, r *run) ([]byte, error) {
	dataPath, found, err := d.containerPath(ctx, r.p.dev.raw, r.p.desc.AppID, "data")
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, errNoEvidenceYet
	}
	file, err := containedFile(dataPath, "Documents", "mhk-lab", r.session+".jsonl")
	if err != nil {
		return nil, err
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, errors.New("evidence file is unreadable")
	}
	defer f.Close()
	max := d.s.cfg.MaxEvidenceBytes
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, errors.New("evidence file is unreadable")
	}
	if int64(len(raw)) > max {
		return nil, errors.New("lab evidence exceeds size limit")
	}
	return raw, nil
}

func (d iosSimDriver) ownedAlive(ctx context.Context, r *run) error {
	if r.pid <= 1 || r.p == nil || r.p.dev.raw == "" || r.p.desc.AppID == "" {
		return errors.New("owned process identity is unavailable; refusing to act")
	}
	res, err := d.s.simctl(ctx, 15*time.Second, 1<<20, "spawn", r.p.dev.raw, "launchctl", "list")
	if err != nil || res.ExitCode != 0 {
		return errors.New("simulator process ownership could not be verified; refusing to act")
	}
	labelPrefix := "UIKitApplication:" + r.p.desc.AppID
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != strconv.Itoa(r.pid) {
			continue
		}
		label := fields[2]
		if strings.HasPrefix(label, labelPrefix) && (len(label) == len(labelPrefix) || label[len(labelPrefix)] == ':' || label[len(labelPrefix)] == '[') {
			return nil
		}
	}
	return errors.New("owned process changed; refusing to act")
}

func iosDebuggerRunningAck(pid int, output []byte) bool {
	return pid > 1 && strings.Contains(string(output), fmt.Sprintf("Process %d is running", pid))
}

func (d iosSimDriver) debug(ctx context.Context, r *run) error {
	if d.s.cfg.LLDB == "" {
		return errors.New("lldb is not configured")
	}
	if err := r.startMonitoring(ctx); err != nil {
		return err
	}
	first := fmt.Sprintf("process attach --pid %d --continue\nprocess status\n", r.pid)
	if err := r.updateLease(func(l *Lease) { l.PID = r.pid }); err != nil {
		return err
	}
	if err := d.ownedAlive(ctx, r); err != nil {
		return err
	}
	return r.runClientWithAck(ctx, "debugger", d.s.cfg.LLDB, []string{"--no-lldbinit"}, first, "process interrupt\nprocess detach\nquit\n", "debuggerAttach", func(output []byte) bool {
		return iosDebuggerRunningAck(r.pid, output)
	})
}

func (d iosSimDriver) capture(ctx context.Context, r *run) error {
	if err := r.startMonitoring(ctx); err != nil {
		return err
	}
	if err := d.ownedAlive(ctx, r); err != nil {
		return err
	}
	shot := filepath.Join(d.s.scratch, "shot-"+r.session+".png")
	defer os.Remove(shot)
	cerr := r.mutate("", func() error {
		if err := d.ownedAlive(ctx, r); err != nil {
			return err
		}
		res, e := d.s.simctl(ctx, 60*time.Second, 64<<10, "io", r.p.dev.raw, "screenshot", "--type=png", shot)
		if e != nil {
			return e
		}
		fi, serr := os.Lstat(shot)
		if res.ExitCode != 0 || serr != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
			return errors.New("simulator screenshot produced no image")
		}
		return nil
	})
	return r.finishCapture(ctx, cerr)
}

func (d iosSimDriver) instrument(ctx context.Context, r *run) error {
	if err := r.startMonitoring(ctx); err != nil {
		return err
	}
	if err := d.ownedAlive(ctx, r); err != nil {
		return err
	}
	args := []string{"-p", strconv.Itoa(r.pid)}
	return r.runClient(ctx, "instrument", d.s.cfg.InstrumentClient, args, instrumentScript+"\n", "", instrumentMarker, "instrumentation")
}

func (d iosSimDriver) restore(ctx context.Context, l Lease, dev deviceRef, desc Descriptor) (Lease, []string) {
	var problems []string
	udid, bid := dev.raw, desc.AppID
	add := func(msg string) { problems = append(problems, msg) }

	// 1. Stop only the app this job launched.
	if l.hasResource("app_launch") {
		running, err := d.running(ctx, udid, bid)
		switch {
		case err != nil:
			add("cannot read the owned application process state")
		case !running:
			l.PID = 0
		default:
			_, _ = d.s.simctl(ctx, 30*time.Second, 64<<10, "terminate", udid, bid)
			stopped := false
			for i := 0; i < 6 && !stopped; i++ {
				r, e := d.running(ctx, udid, bid)
				stopped = e == nil && !r
				if !stopped && sleepCtx(ctx, 500*time.Millisecond) != nil {
					break
				}
			}
			if stopped {
				l.PID = 0
			} else {
				add("owned application is still running")
			}
		}
	}

	// 2. Remove only inbox files whose content is bound to this journaled session and artifact.
	if l.hasResource("command_inbox") && noncePattern.MatchString(l.SessionID) {
		for _, problem := range d.removeCommandInbox(ctx, l, dev, desc) {
			add(problem)
		}
	}

	// 3. Job-owned session file in the owned data container only.
	if l.hasResource("session_file") && noncePattern.MatchString(l.SessionID) {
		dataPath, found, err := d.containerPath(ctx, udid, bid, "data")
		switch {
		case err != nil:
			add("cannot locate the owned data container")
		case found:
			file, ferr := containedFile(dataPath, "Documents", "mhk-lab", l.SessionID+".jsonl")
			switch {
			case ferr == nil:
				if os.Remove(file) != nil {
					add("job-owned session file could not be removed")
				}
			case !errors.Is(ferr, errNoEvidenceYet):
				add("job-owned session file removal could not be verified")
			}
		}
	}

	// 4. Original state: uninstall only the unchanged app this job created.
	if l.OriginalState == "absent" && l.hasResource("app_install") {
		path, found, err := d.containerPath(ctx, udid, bid, "app")
		switch {
		case err != nil:
			add("cannot read installed app state")
		case !found:
		default:
			dg, derr := dirDigest(path)
			if derr != nil || l.BundleDigest == "" || dg != l.BundleDigest || l.InstalledDigest == "" || dg != l.InstalledDigest {
				add("job-created application ownership is unverified; refusing uninstall")
				break
			}
			if res, e := d.s.simctl(ctx, 120*time.Second, 64<<10, "uninstall", udid, bid); e != nil || res.ExitCode != 0 {
				add("uninstall of the job-created application failed")
			}
			if _, still, e := d.containerPath(ctx, udid, bid, "app"); e != nil || still {
				add("job-created application is still installed")
			}
		}
	}
	return l, problems
}
