package service

import (
	"archive/zip"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/jobs"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/lab"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

const (
	CapabilitiesSchema = "bulwark/capabilities@1"
	deviceCacheTTL     = 3 * time.Second
)

type deviceSnapshot struct {
	at         time.Time
	devices    []model.DeviceHandle
	androidErr string
	iosErr     string
}

// Devices returns opaque device handles. Raw serials and UDIDs never leave the
// host: handles are keyed HMAC digests and labels carry no personal names.
func (s *Service) Devices(ctx context.Context) ([]model.DeviceHandle, error) {
	if ctx == nil {
		return nil, invalid("nil context")
	}
	snap := s.discover(ctx)
	return append([]model.DeviceHandle{}, snap.devices...), nil
}

func (s *Service) discover(ctx context.Context) deviceSnapshot {
	s.mu.Lock()
	cached := s.deviceCache
	s.mu.Unlock()
	if !cached.at.IsZero() && time.Since(cached.at) < deviceCacheTTL {
		return cached
	}
	snap := deviceSnapshot{at: time.Now(), devices: []model.DeviceHandle{}}
	lister, ok := s.lab.(labDeviceLister)
	if ok {
		devices, err := lister.Devices(ctx)
		if err != nil {
			snap.androidErr, snap.iosErr = "device discovery failed", "device discovery failed"
		} else {
			for _, d := range devices {
				snap.devices = append(snap.devices, model.DeviceHandle{ID: d.Handle, Platform: model.Platform(d.Platform), Label: d.Label, Connected: d.Connected})
			}
		}
	}
	sort.Slice(snap.devices, func(i, j int) bool { return snap.devices[i].ID < snap.devices[j].ID })
	if ctx.Err() == nil {
		s.mu.Lock()
		s.deviceCache = snap
		s.mu.Unlock()
	}
	return snap
}

func (s *Service) runHost(ctx context.Context, exe string, args []string, env map[string]string, home string) (jobs.ProcessResult, error) {
	tmp := filepath.Join(s.root, "tmp")
	if home == "" {
		home = tmp
	}
	return jobs.RunProcess(ctx, jobs.ProcessSpec{Executable: exe, Args: args, Dir: tmp, Home: home, TempDir: tmp, Env: env, Timeout: 15 * time.Second, TermGrace: time.Second, MaxOutputBytes: 1 << 20})
}

// resolveDevice returns a currently connected device for an opaque handle.
func (s *Service) resolveDevice(ctx context.Context, id string) (model.DeviceHandle, error) {
	if !validID(id) {
		return model.DeviceHandle{}, invalid("invalid device handle")
	}
	for _, d := range s.discover(ctx).devices {
		if d.ID == id {
			if !d.Connected {
				return model.DeviceHandle{}, unprocessable("device_unavailable", "device is not connected")
			}
			return d, nil
		}
	}
	return model.DeviceHandle{}, unprocessable("device_unavailable", "device handle is not known or not connected")
}

// Scenarios lists the lab's supported scenarios.
func (s *Service) Scenarios() []lab.Scenario {
	out := s.lab.Scenarios()
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// PreflightRequest names the exact artifact, opaque device and scenario.
type PreflightRequest struct {
	ArtifactID string `json:"artifact_id"`
	DeviceID   string `json:"device_id"`
	ScenarioID string `json:"scenario_id"`
}

// PreflightTarget is the exact scoped-grant target for the simulation.
type PreflightTarget struct {
	AppID                         string   `json:"app_id"`
	ArtifactSHA256                string   `json:"artifact_sha256"`
	VariantSHA256                 string   `json:"variant_sha256,omitempty"`
	SelectedAPKs                  []string `json:"selected_apks,omitempty"`
	SigningIdentity               string   `json:"signing_identity,omitempty"`
	SignerUnavailableAcknowledged bool     `json:"signer_unavailable_acknowledged"`
}

// PreflightResult reports honest readiness. Unsupported prerequisites are
// reported as unsupported, never as a ready no-op.
type PreflightResult struct {
	Ready           bool            `json:"ready"`
	Checks          []model.Check   `json:"checks"`
	Target          PreflightTarget `json:"target"`
	Actions         []string        `json:"actions"`
	RestorationPlan string          `json:"restoration_plan"`
}

// Preflight checks a simulation target without mutating the device.
func (s *Service) Preflight(ctx context.Context, actor Actor, req PreflightRequest) (PreflightResult, error) {
	if ctx == nil {
		return PreflightResult{}, invalid("nil context")
	}
	if !actor.valid() {
		return PreflightResult{}, forbidden("authentication is required")
	}
	done, err := s.enter()
	if err != nil {
		return PreflightResult{}, err
	}
	defer done()
	return s.preflight(ctx, req)
}

func (s *Service) labRequest(jobID string, art model.Artifact, rec *inspectionRecord, deviceID, scenarioID string) (lab.Request, error) {
	blob, err := s.ws.ArtifactPath(art.Identity.ID)
	if err != nil {
		return lab.Request{}, notFound("artifact not found")
	}
	expected := s.cfg.ExpectedSigners[art.Identity.AppID]
	if expected == "" {
		expected = signerBinding(art)
	}
	return lab.Request{JobID: jobID, Artifact: art, Inspection: rec.Inspection, InputPath: blob, ExtractedRoot: s.treePath(art.Identity.ID), DeviceHandle: deviceID, ScenarioID: scenarioID, ExpectedSigner: expected, Baseline: s.cfg.Baselines[art.Identity.AppID]}, nil
}

func (s *Service) preflight(ctx context.Context, req PreflightRequest) (PreflightResult, error) {
	if !validID(req.ArtifactID) || !validID(req.DeviceID) || !validID(req.ScenarioID) {
		return PreflightResult{}, invalid("artifact, device and scenario identifiers are required")
	}
	art, rec, err := s.loadInspected(ctx, req.ArtifactID)
	if err != nil {
		return PreflightResult{}, err
	}
	out := PreflightResult{Checks: []model.Check{}, Actions: []string{}, Target: PreflightTarget{AppID: art.Identity.AppID, ArtifactSHA256: art.Identity.SHA256, VariantSHA256: art.Identity.VariantSHA256, SelectedAPKs: append([]string(nil), art.SelectedAPKs...), SigningIdentity: signerBinding(art)}}
	ready := true
	add := func(id string, o model.Outcome, reason string, ev ...model.Evidence) {
		if o != model.Observed {
			ready = false
		}
		if ev == nil {
			ev = []model.Evidence{}
		}
		out.Checks = append(out.Checks, model.Check{ID: id, Outcome: o, Reason: reason, Evidence: ev})
	}
	add("artifact.inspected", model.Observed, "artifact content was inspected and its identity is recorded")
	var scenario *lab.Scenario
	for _, sc := range s.lab.Scenarios() {
		if sc.ID == req.ScenarioID {
			c := sc
			scenario = &c
			break
		}
	}
	if scenario == nil {
		add("scenario.known", model.Error, "scenario is not supported by this lab")
		out.Ready = false
		return out, nil
	}
	add("scenario.known", model.Observed, "scenario is supported by this lab")
	out.Actions = append(out.Actions, scenario.Actions...)
	out.RestorationPlan = scenario.RestorationPlan
	var device *model.DeviceHandle
	for _, d := range s.discover(ctx).devices {
		if d.ID == req.DeviceID {
			c := d
			device = &c
			break
		}
	}
	switch {
	case device == nil:
		add("device.present", model.Error, "device handle is not known to this workspace")
	case !device.Connected:
		add("device.present", model.Unavailable, "device is not connected or not authorized")
	default:
		add("device.present", model.Observed, "device is connected")
	}
	if device != nil {
		need := string(device.Platform)
		if device.Platform == model.IOS {
			need = "ios_simulator"
		}
		compatible := device.Platform == art.Identity.Platform || (art.Identity.Platform == model.IOS && device.Platform == model.Platform("ios_simulator"))
		listed := false
		for _, p := range scenario.Platforms {
			if p == need {
				listed = true
			}
		}
		if compatible && listed {
			add("platform.compatible", model.Observed, "artifact, device and scenario platforms agree")
		} else {
			add("platform.compatible", model.Unsupported, "artifact, device and scenario platforms do not agree or the target class is unsupported")
		}
	}
	if !ready {
		out.Ready = false
		return out, nil
	}
	lr, err := s.labRequest("preflight", art, rec, req.DeviceID, req.ScenarioID)
	if err != nil {
		return PreflightResult{}, err
	}
	pr, perr := s.lab.Preflight(ctx, lr)
	switch {
	case ctx.Err() != nil:
		return PreflightResult{}, ctx.Err()
	case perr != nil:
		add("lab.prerequisites", model.Unavailable, "lab preflight could not complete")
	case !pr.Supported:
		evidence := make([]model.Evidence, 0, len(pr.Unsupported))
		for _, u := range pr.Unsupported {
			if len(evidence) < 32 {
				evidence = append(evidence, model.Evidence{Kind: "unsupported_prerequisite", Detail: sanitizeDetail(u)})
			}
		}
		add("lab.prerequisites", model.Unsupported, "one or more lab prerequisites are unsupported", evidence...)
	default:
		evidence := make([]model.Evidence, 0, len(pr.Prerequisites))
		for _, p := range pr.Prerequisites {
			if len(evidence) < 32 {
				evidence = append(evidence, model.Evidence{Kind: "prerequisite", Detail: sanitizeDetail(p)})
			}
		}
		add("lab.prerequisites", model.Observed, "lab prerequisites are satisfied", evidence...)
	}
	out.Ready = ready
	return out, nil
}

// sanitizeDetail removes control characters and anything shaped like an
// absolute host path before text from a lower layer reaches a public surface.
func sanitizeDetail(s string) string {
	fields := strings.Fields(cleanText(s, 1024))
	for i, f := range fields {
		if strings.HasPrefix(f, "/") || strings.HasPrefix(f, "~/") || (len(f) > 2 && f[1] == ':' && (f[2] == '\\' || f[2] == '/')) {
			fields[i] = "[path]"
		}
	}
	out := strings.Join(fields, " ")
	if len(out) > 512 {
		out = out[:512]
	}
	return out
}

// Capabilities is the authenticated capability and device inventory.
type Capabilities struct {
	Schema       string               `json:"schema"`
	Capabilities []model.Capability   `json:"capabilities"`
	Devices      []model.DeviceHandle `json:"devices"`
}

// Capabilities reports real host and pinned-tool status plus opaque devices.
func (s *Service) Capabilities(ctx context.Context) (Capabilities, error) {
	if ctx == nil {
		return Capabilities{}, invalid("nil context")
	}
	caps := []model.Capability{{ID: "analysis.static", Status: "ready", Platforms: []model.Platform{model.Android, model.IOS}}}
	hostTools := []struct {
		key       string
		platforms []model.Platform
	}{{"aapt", []model.Platform{model.Android}}, {"apksigner", []model.Platform{model.Android}}, {"bundletool", []model.Platform{model.Android}}, {"adb", []model.Platform{model.Android}}, {"jdb", []model.Platform{model.Android}}, {"codesign", []model.Platform{model.IOS}}, {"xcrun", []model.Platform{model.IOS}}, {"otool", []model.Platform{model.IOS}}, {"nm", []model.Platform{model.IOS}}, {"lldb", []model.Platform{model.IOS}}}
	for _, t := range hostTools {
		caps = append(caps, s.hostCapability("host."+t.key, s.cfg.ToolPaths[t.key], t.platforms))
	}
	caps = append(caps, s.hostCapability("host.java", s.cfg.JavaPath, []model.Platform{model.Android}))
	report, err := s.tools.Doctor(ctx)
	if err != nil {
		caps = append(caps, model.Capability{ID: "toolchain.manifest", Status: "broken", Reason: "tool manifest could not be read"})
	}
	for _, c := range report {
		caps = append(caps, model.Capability{
			ID:                    "tool." + c.Name,
			Status:                c.Status,
			Version:               cleanText(c.DetectedVersion, 128),
			ExpectedVersion:       cleanText(c.ExpectedVersion, 128),
			Reason:                sanitizeDetail(c.Detail),
			Platforms:             toolPlatforms(c.Name),
			RequiredHostPlatforms: c.RequiredPlatform,
		})
	}
	snap := s.discover(ctx)
	androidStatus, androidReason := "ready", ""
	if s.cfg.ToolPaths["adb"] == "" {
		androidStatus, androidReason = "not_configured", "adb is not configured"
	} else if snap.androidErr != "" {
		androidStatus, androidReason = "broken", snap.androidErr
	}
	caps = append(caps, model.Capability{ID: "lab.android", Status: androidStatus, Reason: androidReason, Platforms: []model.Platform{model.Android}})
	simStatus, simReason := "ready", ""
	switch {
	case runtime.GOOS != "darwin":
		simStatus, simReason = "unsupported", "iOS simulator requires a macOS host"
	case s.cfg.ToolPaths["xcrun"] == "":
		simStatus, simReason = "not_configured", "xcrun is not configured"
	case snap.iosErr != "":
		simStatus, simReason = "broken", snap.iosErr
	}
	caps = append(caps, model.Capability{ID: "lab.ios_simulator", Status: simStatus, Reason: simReason, Platforms: []model.Platform{model.IOS}})
	caps = append(caps, model.Capability{ID: "lab.ios_device", Status: "unsupported", Reason: "physical iOS automation is not authorized or exercised", Platforms: []model.Platform{model.IOS}})
	sort.Slice(caps, func(i, j int) bool { return caps[i].ID < caps[j].ID })
	return Capabilities{Schema: CapabilitiesSchema, Capabilities: caps, Devices: snap.devices}, nil
}

func (s *Service) hostCapability(id, path string, platforms []model.Platform) model.Capability {
	c := model.Capability{ID: id, Platforms: platforms}
	if id == "host.bundletool" {
		return hostJarCapability(c, path)
	}
	if path == "" {
		c.Status, c.Reason = "not_configured", "not configured"
		return c
	}
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0 {
		c.Status, c.Reason = "missing", "configured tool is missing or not executable"
		return c
	}
	c.Status = "ready"
	return c
}

func hostJarCapability(c model.Capability, path string) model.Capability {
	if path == "" {
		c.Status, c.Reason = "not_configured", "not configured"
		return c
	}
	if !filepath.IsAbs(path) {
		c.Status, c.Reason = "missing", "configured JAR path is invalid"
		return c
	}
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm()&0o444 == 0 {
		c.Status, c.Reason = "missing", "configured JAR is missing or unreadable"
		return c
	}
	file, err := os.Open(path)
	if err != nil {
		c.Status, c.Reason = "missing", "configured JAR is missing or unreadable"
		return c
	}
	_, err = zip.NewReader(file, st.Size())
	_ = file.Close()
	if err != nil {
		c.Status, c.Reason = "broken", "configured JAR is invalid"
		return c
	}
	c.Status = "ready"
	return c
}

func toolPlatforms(name string) []model.Platform {
	switch name {
	case "jadx", "apktool", "r2flutter", "aotopsy", "radare2":
		return []model.Platform{model.Android}
	}
	return nil
}
