package lab

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

// appState is the read-only observed state of the owned lab application on the device.
type appState struct {
	Present bool
	Digest  string // android: sha256 of the single base package; ios: empty
	Running bool
	Multi   bool // split/multiple packages installed
}

func (a appState) original() string {
	if !a.Present {
		return "absent"
	}
	return "present:" + a.Digest
}

// plan is the result of read-only discovery and preflight bound to one exact target.
type plan struct {
	req          Request
	sc           Scenario
	desc         Descriptor
	dev          deviceRef
	drv          driver
	platform     string
	artifactSHA  string
	inputPath    string
	bundlePath   string // iOS .app directory selected from the validated extracted container
	inputDigest  string // SHA-256 of the immutable canonical artifact blob
	bundleDigest string // deterministic snapshot of the selected iOS app directory
	signer       string // actual artifact signer (android)
	expected     string // explicit expected signer
	orig         appState
	wire         map[string]any
	ok           []string
	unsupported  []string
}

func (p *plan) require(cond bool, okMsg, missing string) bool {
	if cond {
		p.ok = append(p.ok, okMsg)
	} else {
		p.unsupported = append(p.unsupported, missing)
	}
	return cond
}

func normSigner(s string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), ":", ""))
}

// wireBaseline validates the explicit consumer baseline and returns the kit's camelCase wire map.
func (b Baseline) wireBaseline() (map[string]any, error) {
	out := map[string]any{}
	if len(b.AndroidInstallerPackages) > 0 {
		if len(b.AndroidInstallerPackages) > 64 {
			return nil, errors.New("too many installer packages in baseline")
		}
		for _, p := range b.AndroidInstallerPackages {
			if p == "" || len(p) > 256 || strings.ContainsAny(p, "\r\n\x00") {
				return nil, errors.New("invalid installer package in baseline")
			}
		}
		out["androidInstallerPackages"] = append([]string(nil), b.AndroidInstallerPackages...)
	}
	if len(b.AndroidNativeLibraryDigests) > 0 {
		if len(b.AndroidNativeLibraryDigests) > 256 {
			return nil, errors.New("too many native library digests in baseline")
		}
		m := map[string]any{}
		for k, v := range b.AndroidNativeLibraryDigests {
			nv := strings.ToLower(v)
			if k == "" || len(k) > 512 || strings.ContainsAny(k, "\r\n\x00") || !hashPattern.MatchString(nv) {
				return nil, errors.New("invalid native library digest in baseline")
			}
			m[k] = nv
		}
		out["androidNativeLibraryDigests"] = m
	}
	if len(b.IOSBundledImages) > 0 {
		if len(b.IOSBundledImages) > 256 {
			return nil, errors.New("too many bundled images in baseline")
		}
		for _, p := range b.IOSBundledImages {
			if p == "" || len(p) > 512 || strings.ContainsAny(p, "\r\n\x00") {
				return nil, errors.New("invalid bundled image in baseline")
			}
		}
		out["iosBundledImages"] = append([]string(nil), b.IOSBundledImages...)
	}
	if len(b.IOSTeamIdentifiers) > 0 {
		if len(b.IOSTeamIdentifiers) > 8 {
			return nil, errors.New("too many team identifiers in baseline")
		}
		for _, team := range b.IOSTeamIdentifiers {
			if !teamIdentifierPattern.MatchString(team) {
				return nil, errors.New("invalid team identifier in baseline")
			}
		}
		out["iosTeamIdentifiers"] = append([]string(nil), b.IOSTeamIdentifiers...)
	}
	return out, nil
}

// buildPlan performs discovery and preflight. It never mutates a device. A non-nil error means the
// context ended; every unmet prerequisite is reported in plan.unsupported instead.
func (s *Service) buildPlan(ctx context.Context, req Request) (*plan, error) {
	p := &plan{req: req}
	sc, found := scenarioByID(req.ScenarioID)
	if !p.require(found, "scenario is approved", "scenario is not approved") {
		return p, nil
	}
	p.sc = sc
	switch req.Artifact.Identity.Platform {
	case model.Android:
		p.platform = PlatformAndroid
	case model.IOS:
		p.platform = PlatformIOSSimulator
	}
	if !p.require(p.platform != "", "artifact platform is supported", "artifact platform is unsupported") {
		return p, nil
	}
	if !p.require(sc.supportsPlatform(p.platform), "scenario supports the platform", "scenario does not support "+p.platform) {
		return p, nil
	}
	p.artifactSHA = req.Artifact.Identity.SHA256
	if !p.require(hashPattern.MatchString(p.artifactSHA), "artifact identity digest is valid", "artifact identity digest is invalid") {
		return p, nil
	}
	desc, found := s.descriptorFor(p.platform, req.Artifact.Identity.AppID)
	if !p.require(found, "target is a reviewed owned .lab application", "target application is not a reviewed owned .lab application") {
		return p, nil
	}
	p.desc = desc
	if !p.checkInput() {
		return p, nil
	}
	p.checkSigner()
	wire, err := req.Baseline.wireBaseline()
	if p.require(err == nil, "consumer baseline is well formed", "consumer baseline is invalid") {
		p.wire = wire
		switch sc.ID {
		case ScenarioNativeLibrary:
			p.require(len(req.Baseline.AndroidNativeLibraryDigests) > 0, "explicit native library baseline supplied", "explicit consumer native library baseline is required")
		case ScenarioBundledImage:
			p.require(len(req.Baseline.IOSBundledImages) > 0, "explicit bundled image baseline supplied", "explicit consumer bundled image baseline is required")
		}
	}
	dev, err := s.resolveDevice(ctx, req.DeviceHandle)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		p.unsupported = append(p.unsupported, "device unavailable: "+s.sanitize(err))
		return p, nil
	}
	p.dev = dev
	usable := dev.Connected && dev.Supported && dev.Platform == p.platform
	if !p.require(usable, "device is connected, permitted and matches the platform", "device is not usable for this target: "+firstNonEmpty(dev.Reason, "platform mismatch or disconnected")) {
		return p, nil
	}
	drv, err := s.driverFor(p.platform)
	if !p.require(err == nil, "platform driver is available", "platform driver is unavailable") {
		return p, nil
	}
	p.drv = drv
	if err := drv.deviceChecks(ctx, p); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		p.unsupported = append(p.unsupported, "device prerequisites unreadable: "+s.sanitize(err, dev.raw))
		return p, nil
	}
	if sc.ID == ScenarioInstrumentation {
		if err := s.checkInstrumentClient(ctx); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			p.unsupported = append(p.unsupported, "instrumentation client unavailable: "+s.sanitize(err))
		} else {
			p.ok = append(p.ok, "instrumentation client version matches the configured version (server authorization is checked at action time)")
		}
	}
	if sc.ID == ScenarioDebugger {
		if p.platform == PlatformAndroid {
			p.require(s.cfg.JDB != "", "jdb is configured", "jdb is not configured")
		} else {
			p.require(s.cfg.LLDB != "", "lldb is configured", "lldb is not configured")
		}
	}
	st, err := drv.state(ctx, dev, desc)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		p.unsupported = append(p.unsupported, "target state unreadable: "+s.sanitize(err, dev.raw))
		return p, nil
	}
	p.orig = st
	p.require(!st.Running, "target is not already running", "target is already running; refusing to take over an existing process")
	if st.Present {
		p.require(p.platform == PlatformAndroid && !st.Multi && st.Digest == p.artifactSHA, "existing owned install is identical to the artifact", "an existing different or unverifiable install is present; refusing to overwrite it")
	}
	return p, nil
}

func inspectedPayloadApp(root string) (string, error) {
	if !filepath.IsAbs(root) {
		return "", errors.New("validated extraction root is unavailable")
	}
	rootInfo, err := os.Lstat(root)
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("validated extraction root is unavailable")
	}
	payload := filepath.Join(root, "Payload")
	payloadInfo, err := os.Lstat(payload)
	if err != nil || !payloadInfo.IsDir() || payloadInfo.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("validated payload directory is unavailable")
	}
	entries, err := os.ReadDir(payload)
	if err != nil {
		return "", errors.New("validated payload directory is unavailable")
	}
	var bundle string
	count := 0
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".app") {
			continue
		}
		count++
		candidate := filepath.Join(payload, entry.Name())
		info, err := os.Lstat(candidate)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("validated app bundle is unavailable")
		}
		bundle = candidate
	}
	if count != 1 {
		return "", errors.New("validated payload must contain exactly one app bundle")
	}
	rel, err := filepath.Rel(root, bundle)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", errors.New("validated app bundle escapes the extraction root")
	}
	infoPath := filepath.Join(bundle, "Info.plist")
	info, err := os.Lstat(infoPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("validated app bundle metadata is unavailable")
	}
	return bundle, nil
}

// checkInput validates the immutable input content and the inspected identity for the target.
func (p *plan) checkInput() bool {
	req := p.req
	id := req.Artifact.Identity
	p.require(req.Inspection.Identity.AppID == id.AppID && id.AppID != "", "inspection identity matches the artifact", "inspection identity does not match the artifact")
	if p.platform == PlatformAndroid {
		if !p.require(req.Artifact.Kind == "apk" && req.Inspection.Android != nil, "artifact is a single APK", "only single-APK lab fixtures are supported") {
			return false
		}
		p.require(req.Inspection.Android.Debuggable, "lab APK is debuggable for scoped run-as evidence export", "lab APK is not debuggable; scoped run-as evidence export is unavailable")
		if !filepath.IsAbs(req.InputPath) {
			p.unsupported = append(p.unsupported, "immutable input path is unavailable")
			return false
		}
		p.inputPath = req.InputPath
		h, err := fileSHA256(req.InputPath)
		if !p.require(err == nil && h == p.artifactSHA, "immutable input matches the artifact digest", "immutable input is unreadable or does not match the artifact digest") {
			return false
		}
		p.inputDigest = h
		return true
	}
	if !p.require((req.Artifact.Kind == "app" || req.Artifact.Kind == "ipa") && req.Inspection.Kind == "ipa" && req.Inspection.IOS != nil, "artifact is an inspected iOS container", "only inspected iOS app containers are supported") {
		return false
	}
	p.require(req.Inspection.IOS.BundleID == id.AppID, "bundle identifier matches the artifact", "bundle identifier does not match the artifact")
	if !filepath.IsAbs(req.InputPath) {
		p.unsupported = append(p.unsupported, "immutable input path is unavailable")
		return false
	}
	p.inputPath = req.InputPath
	h, err := fileSHA256(req.InputPath)
	if !p.require(err == nil && h == p.artifactSHA, "immutable input matches the artifact digest", "immutable input is unreadable or does not match the artifact digest") {
		return false
	}
	bundle, err := inspectedPayloadApp(req.ExtractedRoot)
	if !p.require(err == nil, "app bundle directory located in the validated extracted container", "app bundle directory could not be located in the validated extracted container") {
		return false
	}
	d, err := inspectedDirDigest(bundle, req.ExtractedRoot, req.Inspection.Files)
	if !p.require(err == nil, "app bundle matches inspected container members", "app bundle contents do not match inspected container members") {
		return false
	}
	p.bundlePath, p.inputDigest, p.bundleDigest = bundle, h, d
	return true
}

func (p *plan) checkSigner() {
	req := p.req
	p.expected = normSigner(req.ExpectedSigner)
	if p.expected != "" {
		p.require(hashPattern.MatchString(p.expected), "expected signer is a SHA-256 digest", "expected signer must be a SHA-256 hex digest")
	}
	if p.platform != PlatformAndroid {
		p.require(p.expected == "" && p.sc.ID != ScenarioAlternateSign, "no Android-only signer expectation supplied", "the kit signer check is Android-only")
		return
	}
	p.signer = normSigner(req.Inspection.Identity.SignerSHA256)
	switch {
	case p.sc.ID == ScenarioAlternateSign:
		p.require(p.expected != "" && p.signer != "" && p.expected != p.signer, "explicit expected signer differs from the fixture's actual signer", "alternate-signed scenario requires an explicit expected signer that differs from the fixture's known actual signer")
	case p.expected != "":
		p.require(p.signer != "" && p.expected == p.signer, "expected signer matches the artifact signer", "expected signer does not match the artifact's actual signer")
	}
}

func (s *Service) checkInstrumentClient(ctx context.Context) error {
	if s.cfg.InstrumentClient == "" || s.cfg.InstrumentClientVersion == "" {
		return errors.New("an explicit client path and version must be configured")
	}
	res, err := s.runTool(ctx, s.cfg.InstrumentClient, []string{"--version"}, nil, 15*time.Second, 16<<10, nil)
	if err != nil {
		return errors.New("version check failed")
	}
	if res.ExitCode != 0 || strings.TrimSpace(string(res.Stdout)) != s.cfg.InstrumentClientVersion {
		return errors.New("client version does not match the configured version")
	}
	return nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// Preflight reports whether the scenario is supported for the exact target without mutating anything.
func (s *Service) Preflight(ctx context.Context, req Request) (PreflightResult, error) {
	var out PreflightResult
	p, err := s.buildPlan(ctx, req)
	if err != nil {
		return out, err
	}
	out.Prerequisites = p.ok
	out.Unsupported = p.unsupported
	out.Supported = len(p.unsupported) == 0
	out.Target = Target{Platform: p.platform, OpaqueHandle: req.DeviceHandle, AppID: req.Artifact.Identity.AppID, ArtifactSHA256: req.Artifact.Identity.SHA256, Signer: p.signer}
	return out, nil
}

func (p *plan) unsupportedReason() string { return strings.Join(p.unsupported, "; ") }
