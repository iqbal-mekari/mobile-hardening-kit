// Package toolchain reports pinned host capabilities and installs approved
// tools into a private prefix after explicit operator consent.
package toolchain

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/jobs"
)

type Pin struct {
	Kind         string             `json:"kind"`
	Version      string             `json:"version"`
	Revision     string             `json:"revision"`
	Source       string             `json:"source"`
	SHA256       string             `json:"sha256"`
	License      string             `json:"license"`
	Platforms    []string           `json:"platforms"`
	Requires     []string           `json:"requires"`
	Installable  bool               `json:"installable"`
	Dependencies []SourceDependency `json:"dependencies,omitempty"`
	Reason       string             `json:"reason"`
}
type SourceDependency struct {
	Name         string   `json:"name"`
	Revision     string   `json:"revision"`
	Source       string   `json:"source"`
	SHA256       string   `json:"sha256"`
	License      string   `json:"license"`
	LicenseFile  string   `json:"licenseFile"`
	LicenseFiles []string `json:"licenseFiles,omitempty"`
}

func sourceDependencyLicenseFiles(dep SourceDependency) []string {
	if len(dep.LicenseFiles) != 0 {
		return dep.LicenseFiles
	}
	return []string{dep.LicenseFile}
}

//go:embed embedded_pins.json
var embeddedPins []byte

type manifest struct {
	SchemaVersion int            `json:"schemaVersion"`
	Tools         map[string]Pin `json:"tools"`
}
type Capability struct {
	Name             string   `json:"name"`
	Status           string   `json:"status"`
	DetectedVersion  string   `json:"detectedVersion,omitempty"`
	ExpectedVersion  string   `json:"expectedVersion"`
	RequiredPlatform []string `json:"requiredPlatform,omitempty"`
	Detail           string   `json:"detail,omitempty"`
}

// InstallConsent is a short-lived, tool-specific approval. SourceDigest is the
// exact reviewed source archive SHA-256; Revision is the pinned full commit.
type InstallConsent struct {
	ID           string    `json:"id"`
	Tool         string    `json:"tool"`
	Revision     string    `json:"revision"`
	SourceDigest string    `json:"sourceDigest"`
	ApprovedAt   time.Time `json:"approvedAt"`
	ExpiresAt    time.Time `json:"expiresAt"`
	Operator     string    `json:"operator"`
}
type ProcessRunner func(context.Context, jobs.ProcessSpec) (jobs.ProcessResult, error)
type Manager struct {
	Prefix       string
	ManifestPath string
	Client       *http.Client
	ToolPaths    map[string]string
	DeveloperDir string
	GoRoot       string
	Runner       ProcessRunner
	Now          func() time.Time
	mu           sync.Mutex
	locks        map[string]*sync.Mutex
}

func NewManager(prefix, manifestPath string) *Manager {
	return &Manager{Prefix: prefix, ManifestPath: manifestPath, Client: &http.Client{}, Runner: jobs.RunProcess, Now: time.Now, locks: map[string]*sync.Mutex{}}
}

// LoadPins loads an explicit manifest path, or the embedded canonical pins when the path is empty.
func LoadPins(manifestPath string) (map[string]Pin, error) {
	data := embeddedPins
	if manifestPath != "" {
		var err error
		data, err = os.ReadFile(manifestPath)
		if err != nil {
			return nil, err
		}
	}
	var x manifest
	if err := json.Unmarshal(data, &x); err != nil {
		return nil, err
	}
	if x.SchemaVersion != 1 {
		return nil, fmt.Errorf("unsupported tool manifest schema %d", x.SchemaVersion)
	}
	return x.Tools, nil
}

func (m *Manager) pins() (map[string]Pin, error) {
	return LoadPins(m.ManifestPath)
}

func (m *Manager) Doctor(ctx context.Context) ([]Capability, error) {
	if ctx == nil {
		return nil, errors.New("nil context")
	}
	pins, err := m.pins()
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(pins))
	for n := range pins {
		names = append(names, n)
	}
	sortStrings(names)
	out := make([]Capability, 0, len(names))
	for _, n := range names {
		p := pins[n]
		c := Capability{Name: n, ExpectedVersion: p.Version, RequiredPlatform: p.Platforms}
		if !supports(p.Platforms, runtime.GOOS) {
			c.Status = "unsupported"
			c.Detail = "host platform is not supported by this pin"
			out = append(out, c)
			continue
		}
		if !p.Installable {
			c.Status = "unsupported"
			c.Detail = p.Reason
			out = append(out, c)
			continue
		}
		bin := filepath.Join(m.Prefix, n)
		switch p.Kind {
		case "zip":
			bin = filepath.Join(m.Prefix, n, "bin", n)
		case "jar":
			bin = filepath.Join(m.Prefix, n, n+".jar")
		case "source":
			switch n {
			case "radare2", "r2flutter":
				bin = filepath.Join(m.Prefix, n, "bin", n)
			case "aotopsy":
				bin = filepath.Join(m.Prefix, n, "aotopsy")
			}
		}
		explicit := m.ToolPaths[n]
		if explicit != "" {
			bin = explicit
			info, statErr := os.Stat(bin)
			if !filepath.IsAbs(bin) || statErr != nil || !info.Mode().IsRegular() {
				c.Status = "broken"
				c.Detail = "explicit tool path is invalid"
				out = append(out, c)
				continue
			}
		} else if _, err = os.Stat(bin); err != nil {
			c.Status = "missing"
			c.Detail = "not installed in private prefix"
			out = append(out, c)
			continue
		}

		var v string
		var err error
		if p.Kind == "jar" {
			java, e := m.configuredJava()
			if e != nil {
				c.Status = "missing"
				c.Detail = "Java runtime is unavailable"
				out = append(out, c)
				continue
			}
			args := []string{"-jar", bin}
			if n == "apktool" {
				args = append(args, "--version")
			} else {
				args = append(args, "version")
			}
			v, err = m.probeVersion(ctx, java, args...)
		} else if p.Kind == "zip" {
			java, e := m.configuredJava()
			if e != nil {
				c.Status = "missing"
				c.Detail = "Java runtime is unavailable"
				out = append(out, c)
				continue
			}
			v, err = m.probeVersion(ctx, bin, "--version")
			if err != nil && explicit == "" {
				v, err = m.probeVersion(ctx, java, "-jar", filepath.Join(m.Prefix, n, "lib", "jadx-cli-1.5.6-all.jar"), "--version")
			}
		} else {
			args := []string{"--version"}
			switch n {
			case "aotopsy":
				args = []string{"version"}
			case "r2flutter":
				args = []string{"-V"}
			case "radare2":
				args = []string{"-v"}
			}
			v, err = m.probeVersion(ctx, bin, args...)
		}
		if err != nil {
			c.Status = "broken"
			c.Detail = "installed tool could not be probed"
		} else if !strings.Contains(v, p.Version) {
			c.Status = "broken"
			c.DetectedVersion = safeVersion(v)
			c.Detail = "installed version does not match pin"
		} else {
			c.Status = "ready"
			c.DetectedVersion = safeVersion(v)
			if explicit != "" {
				c.Detail = "explicit path version matches; checksum provenance is not verified"
			}
		}
		out = append(out, c)
	}
	return out, nil
}

func (m *Manager) Install(ctx context.Context, name string, consent InstallConsent) error {
	if ctx == nil {
		return errors.New("nil context")
	}
	pins, err := m.pins()
	if err != nil {
		return err
	}
	p, ok := pins[name]
	if !ok {
		return fmt.Errorf("unknown tool %q", name)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if consent.ID == "" || consent.Tool != name || consent.Revision != p.Revision || consent.SourceDigest != p.SHA256 || consent.Operator == "" || consent.ApprovedAt.IsZero() || consent.ExpiresAt.IsZero() {
		return errors.New("explicit tool-specific install consent is required")
	}
	now := time.Now()
	if m.Now != nil {
		now = m.Now()
	}
	if now.Before(consent.ApprovedAt) || !now.Before(consent.ExpiresAt) {
		return errors.New("install consent is expired or not yet valid")
	}
	if !supports(p.Platforms, runtime.GOOS) {
		return fmt.Errorf("tool %s is unsupported on %s", name, runtime.GOOS)
	}
	if !p.Installable {
		return fmt.Errorf("tool %s cannot be installed: %s", name, p.Reason)
	}
	if !validDigest(p.SHA256) {
		return errors.New("pin has no valid SHA-256")
	}
	if p.Kind != "jar" && p.Kind != "zip" && p.Kind != "source" {
		return fmt.Errorf("unsupported installer kind %q", p.Kind)
	}
	if p.Kind == "source" {
		if err := validateSourcePin(name, p); err != nil {
			return err
		}
	}
	m.mu.Lock()
	if m.locks == nil {
		m.locks = map[string]*sync.Mutex{}
	}
	l := m.locks[name]
	if l == nil {
		l = &sync.Mutex{}
		m.locks[name] = l
	}
	m.mu.Unlock()
	l.Lock()
	defer l.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	_, statErr := os.Lstat(m.Prefix)
	created := os.IsNotExist(statErr)
	if statErr != nil && !created {
		return statErr
	}
	if err = os.MkdirAll(m.Prefix, 0700); err != nil {
		return err
	}
	root, err := filepath.EvalSymlinks(m.Prefix)
	if err != nil {
		return err
	}
	if root != m.Prefix {
		return errors.New("private prefix must not resolve through a symlink")
	}
	promoted := false
	if created {
		defer func() {
			if !promoted {
				_ = os.Remove(m.Prefix)
			}
		}()
	}
	stage, err := os.MkdirTemp(m.Prefix, "."+name+"-stage-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if err := ctx.Err(); err != nil {
		return err
	}
	asset, err := m.download(ctx, p, stage)
	if err != nil {
		return err
	}
	payload := filepath.Join(stage, "payload")
	if err = os.Mkdir(payload, 0700); err != nil {
		return err
	}
	switch p.Kind {
	case "jar":
		if err = os.MkdirAll(filepath.Join(payload, name), 0700); err == nil {
			err = copyFile(asset, filepath.Join(payload, name, name+".jar"), 0600)
		}
	case "zip":
		err = extractZip(asset, filepath.Join(payload, name))
	case "source":
		err = extractTarGzip(asset, filepath.Join(stage, "source"))
	}
	if err != nil {
		return err
	}
	if p.Kind == "source" {
		if err := validateSourcePin(name, p); err != nil {
			return err
		}
		src, err := sourceRoot(filepath.Join(stage, "source"), p.Revision)
		if err != nil {
			return err
		}
		if err = m.stageDependencies(ctx, p, src, stage); err != nil {
			return err
		}
		out := filepath.Join(payload, name)
		if err = os.MkdirAll(out, 0700); err != nil {
			return err
		}
		if err = m.build(ctx, name, p, src, out, stage); err != nil {
			return err
		}
		license := map[string]string{"aotopsy": "LICENSE", "radare2": "COPYING.md", "r2flutter": "LICENSE.txt"}[name]
		if license == "" {
			return fmt.Errorf("source license file is not mapped for %s", name)
		}
		if err = copyFile(filepath.Join(src, license), filepath.Join(out, license), 0600); err != nil {
			return fmt.Errorf("preserve source license: %w", err)
		}
		if p.Dependencies != nil {
			licenses := filepath.Join(out, "licenses")
			if err = os.MkdirAll(licenses, 0700); err != nil {
				return err
			}
			for _, dep := range p.Dependencies {
				for _, file := range sourceDependencyLicenseFiles(dep) {
					if err = copyFile(filepath.Join(stage, "dependencies", dep.Name, file), filepath.Join(licenses, dep.Name+"-"+file), 0600); err != nil {
						return fmt.Errorf("preserve %s license %s: %w", dep.Name, file, err)
					}
				}
			}
		}
		provenance := struct {
			Tool, Revision, Source, SHA256 string
			Dependencies                   []SourceDependency
			ConsentID, Operator            string
			InstalledAt                    time.Time
		}{name, p.Revision, p.Source, p.SHA256, p.Dependencies, consent.ID, consent.Operator, now}
		b, _ := json.Marshal(provenance)
		if err = os.WriteFile(filepath.Join(out, "provenance.json"), b, 0600); err != nil {
			return err
		}
	}
	final := filepath.Join(m.Prefix, name)
	backup := final + ".previous"
	_ = os.RemoveAll(backup)
	if _, err = os.Lstat(final); err == nil {
		if err = os.Rename(final, backup); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err = os.Rename(filepath.Join(payload, name), final); err != nil {
		if _, se := os.Lstat(backup); se == nil {
			_ = os.Rename(backup, final)
		}
		return err
	}
	_ = os.RemoveAll(backup)
	promoted = true
	return nil
}
func (m *Manager) stageDependencies(ctx context.Context, p Pin, src, stage string) error {
	for _, dep := range p.Dependencies {
		depStage := filepath.Join(stage, "dependency-"+dep.Name)
		if err := os.Mkdir(depStage, 0700); err != nil {
			return err
		}
		asset, err := m.download(ctx, Pin{Source: dep.Source, SHA256: dep.SHA256}, depStage)
		if err != nil {
			return fmt.Errorf("download pinned %s dependency: %w", dep.Name, err)
		}
		unpack := filepath.Join(depStage, "unpacked")
		if err = extractTarGzip(asset, unpack); err != nil {
			return err
		}
		depRoot, err := sourceRoot(unpack, dep.Revision)
		if err != nil {
			return err
		}
		target := filepath.Join(src, "subprojects", dep.Name)
		if _, err = os.Lstat(target); err == nil {
			return fmt.Errorf("unexpected preexisting source dependency %s", dep.Name)
		} else if !os.IsNotExist(err) {
			return err
		}
		if err = copySourceTree(depRoot, target); err != nil {
			return err
		}
		patchSource := filepath.Join(src, "subprojects", "packagefiles", dep.Name)
		if err = copySourceTree(patchSource, target); err != nil {
			return err
		}
		licenseDir := filepath.Join(stage, "dependencies", dep.Name)
		if err = os.MkdirAll(licenseDir, 0700); err != nil {
			return err
		}
		for _, file := range sourceDependencyLicenseFiles(dep) {
			if err = copyFile(filepath.Join(depRoot, file), filepath.Join(licenseDir, file), 0600); err != nil {
				return fmt.Errorf("read pinned %s dependency license %s: %w", dep.Name, file, err)
			}
		}
	}
	return nil
}
func (m *Manager) download(ctx context.Context, p Pin, stage string) (string, error) {
	if p.Source == "" {
		return "", errors.New("empty source URL")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.Source, nil)
	if err != nil {
		return "", err
	}
	client := m.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download: HTTP %s", resp.Status)
	}
	path := filepath.Join(stage, "asset")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n, ce := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, 512<<20+1))
	oe := f.Close()
	if ce != nil {
		return "", ce
	}
	if oe != nil {
		return "", oe
	}
	if n > 512<<20 {
		return "", errors.New("source archive exceeds 512 MiB")
	}
	if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, p.SHA256) {
		return "", fmt.Errorf("checksum mismatch: got %s", got)
	}
	return path, nil
}
func (m *Manager) build(ctx context.Context, name string, p Pin, src, out, stage string) error {
	if m.Runner == nil {
		return errors.New("bounded process runner is unavailable")
	}
	home := filepath.Join(stage, "home")
	tmp := filepath.Join(stage, "tmp")
	if err := os.MkdirAll(home, 0700); err != nil {
		return err
	}
	if err := os.MkdirAll(tmp, 0700); err != nil {
		return err
	}
	run := func(exe string, args []string, dir string, env map[string]string) error {
		path, err := m.toolPath(exe)
		if err != nil {
			return fmt.Errorf("required build tool %s unavailable: %w", exe, err)
		}
		childEnv := make(map[string]string, len(env)+1)
		for key, value := range env {
			childEnv[key] = value
		}
		if runtime.GOOS == "darwin" {
			if !filepath.IsAbs(m.DeveloperDir) {
				return errors.New("explicit absolute Xcode DeveloperDir is required for macOS builds")
			}
			info, err := os.Stat(m.DeveloperDir)
			if err != nil || !info.IsDir() {
				return errors.New("configured Xcode DeveloperDir must be an existing directory")
			}
			childEnv["DEVELOPER_DIR"] = m.DeveloperDir
		}
		result, err := m.Runner(ctx, jobs.ProcessSpec{Executable: path, Args: args, Dir: dir, Home: home, TempDir: tmp, Env: childEnv, Timeout: 2 * time.Hour, TermGrace: 5 * time.Second, MaxOutputBytes: 32 << 20})
		if err != nil {
			return fmt.Errorf("%s build command failed: %w: %s", name, err, strings.TrimSpace(string(result.Stderr)))
		}
		if result.ExitCode != 0 {
			return fmt.Errorf("%s build command exited %d: %s", name, result.ExitCode, strings.TrimSpace(string(result.Stderr)))
		}
		return nil
	}
	switch name {
	case "aotopsy":
		bin := filepath.Join(out, "aotopsy")
		if m.GoRoot == "" || !filepath.IsAbs(m.GoRoot) {
			return errors.New("explicit absolute Go GOROOT is required for aotopsy builds")
		}
		ldflags := "-X=main.version=" + p.Version + " -X=main.commit=" + p.Revision
		env := map[string]string{"GOROOT": m.GoRoot, "GOTOOLCHAIN": "local", "GOWORK": "off", "GOPROXY": "https://proxy.golang.org,direct", "GOSUMDB": "sum.golang.org", "GOPATH": filepath.Join(home, "go"), "GOMODCACHE": filepath.Join(home, "go", "pkg", "mod"), "GOCACHE": filepath.Join(tmp, "go-build")}
		if err := run("go", []string{"build", "-trimpath", "-ldflags", ldflags, "-o", bin, "./cmd/aotopsy"}, src, env); err != nil {
			return err
		}
		return os.Chmod(bin, 0700)
	case "radare2":
		env := map[string]string{}
		for key, name := range map[string]string{"CC": "cc", "CXX": "c++", "AR": "ar", "RANLIB": "ranlib"} {
			path, err := m.toolPath(name)
			if err != nil {
				return err
			}
			env[key] = path
		}
		sdbDir := filepath.Join(src, "subprojects", "sdb")
		patchFile := filepath.Join(sdbDir, "archive-create.patch")
		if _, err := os.Stat(patchFile); err != nil {
			return errors.New("pinned SDB source and radare2 patch must be staged before the build")
		}
		if err := run("patch", []string{"-d", sdbDir, "-p1", "-i", patchFile}, src, env); err != nil {
			return err
		}
		finalPrefix := filepath.Join(m.Prefix, "radare2")
		destRoot := filepath.Join(stage, "radare2-destroot")
		if err := stageRadarePlugins(src); err != nil {
			return err
		}
		if err := run("/bin/sh", []string{filepath.Join(src, "configure"), "--prefix=" + finalPrefix, "--without-gpl", "--without-qjs", "--without-zip", "--without-zydis", "--without-syscapstone", "--without-syszydis"}, src, env); err != nil {
			return err
		}
		if err := run("make", []string{"-j2", "PREDOWNLOADED=1"}, src, env); err != nil {
			return err
		}
		if err := run("make", []string{"install", "PREDOWNLOADED=1", "DESTDIR=" + destRoot}, src, env); err != nil {
			return err
		}
		installed := filepath.Join(destRoot, strings.TrimLeft(finalPrefix, string(filepath.Separator)))
		info, err := os.Lstat(installed)
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("radare2 staged install root is not a regular directory")
		}
		if err = os.Remove(out); err != nil {
			return err
		}
		return os.Rename(installed, out)
	case "r2flutter":
		dep := filepath.Join(m.Prefix, "radare2")
		if _, err := os.Stat(filepath.Join(dep, "bin", "radare2")); err != nil {
			return errors.New("r2flutter requires radare2 installed in the same private prefix")
		}
		cc, err := m.toolPath("cc")
		if err != nil {
			return err
		}
		depBin := filepath.Join(dep, "bin")
		r2 := filepath.Join(depBin, "radare2")
		depLib := filepath.Join(dep, "lib")
		env := map[string]string{"PREFIX": out, "CC": cc}
		if runtime.GOOS == "darwin" {
			info, err := os.Stat(m.DeveloperDir)
			if !filepath.IsAbs(m.DeveloperDir) || err != nil || !info.IsDir() {
				return errors.New("explicit existing Xcode DeveloperDir is required for macOS builds")
			}
		}
		for _, key := range []string{"R2_CFLAGS", "R2_LDFLAGS", "R2_LIBS", "R2_LIBR_PLUGINS", "R2_LIBEXT"} {
			value, err := m.probeVersion(ctx, r2, "-H", key)
			if err != nil {
				return fmt.Errorf("query installed radare2 %s: %w", key, err)
			}
			if !validRadareMetadata(key, value) {
				return fmt.Errorf("installed radare2 returned invalid %s", key)
			}
			env[key] = value
		}
		env["R2_LDFLAGS"] += " -Wl,-rpath," + depLib
		configurePath := depBin + string(os.PathListSeparator) + "/usr/bin:/bin"
		if err := run("/usr/bin/env", []string{"PATH=" + configurePath, "./configure"}, src, env); err != nil {
			return err
		}
		makePath, err := m.toolPath("make")
		if err != nil {
			return err
		}
		makeArgs := []string{"PATH=" + configurePath, makePath, "-j2", "all", "R2_LIBR_PLUGINS=" + env["R2_LIBR_PLUGINS"], "R2_LIBEXT=" + env["R2_LIBEXT"]}
		if err := run("/usr/bin/env", makeArgs, src, env); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Join(out, "bin"), 0700); err != nil {
			return err
		}
		return copyFile(filepath.Join(src, "bin", "r2flutter"), filepath.Join(out, "bin", "r2flutter"), 0700)
	default:
		return fmt.Errorf("no reviewed source recipe for %q", name)
	}
}
func (m *Manager) toolPath(name string) (string, error) {
	if p := m.ToolPaths[name]; p != "" {
		if !filepath.IsAbs(p) {
			return "", fmt.Errorf("tool path %s must be absolute", name)
		}
		if !safeBuildPath(p) {
			return "", fmt.Errorf("tool path %s contains shell metacharacters", name)
		}
		return p, nil
	}
	p, err := exec.LookPath(name)
	if err != nil {
		return "", err
	}
	p, err = filepath.Abs(p)
	if err != nil {
		return "", err
	}
	if !safeBuildPath(p) {
		return "", fmt.Errorf("tool path %s contains shell metacharacters", name)
	}
	return p, nil
}
func (m *Manager) configuredJava() (string, error) {
	p := m.ToolPaths["java"]
	if p == "" || !filepath.IsAbs(p) || !safeBuildPath(p) {
		return "", errors.New("an explicit absolute Java runtime path is required")
	}
	return p, nil
}
func safeBuildPath(p string) bool {
	if p == "" {
		return false
	}
	for _, r := range p {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._-+@", r)) {
			return false
		}
	}
	return true
}
func stageRadarePlugins(src string) error {
	defaultPath := filepath.Join(src, "dist", "plugins-cfg", "plugins.nogpl.cfg")
	data, err := os.ReadFile(defaultPath)
	if err != nil {
		return fmt.Errorf("read pinned radare2 no-GPL plugin defaults: %w", err)
	}
	text := string(data)
	if !strings.Contains(text, "STATIC=\"") {
		return errors.New("pinned radare2 no-GPL plugin defaults have no STATIC selection")
	}
	lines := strings.Split(text, "\n")
	removed := false
	for i, line := range lines {
		if line == "io.zip" {
			lines[i] = ""
			removed = true
		}
	}
	if !removed {
		return errors.New("pinned radare2 no-GPL plugin defaults lack exact io.zip selection")
	}
	filtered := []byte(strings.Join(lines, "\n"))
	if err := os.WriteFile(defaultPath, filtered, 0600); err != nil {
		return fmt.Errorf("stage filtered radare2 no-GPL plugin defaults: %w", err)
	}
	return os.WriteFile(filepath.Join(src, "plugins.cfg"), filtered, 0600)
}
func safeVersion(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if b.Len() >= 128 {
			break
		}
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(".+-_ ()", r) {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}
func validateSourcePin(name string, p Pin) error {
	repos := map[string]string{"aotopsy": "BroNils/aotopsy", "radare2": "radareorg/radare2", "r2flutter": "radareorg/r2flutter"}
	repo, ok := repos[name]
	if !ok {
		return fmt.Errorf("no reviewed source repository for %q", name)
	}
	if len(p.Revision) != 40 || !validDigest(p.SHA256) {
		return errors.New("source revision or archive digest is invalid")
	}
	if _, err := hex.DecodeString(p.Revision); err != nil {
		return errors.New("source revision must be a full hexadecimal commit")
	}
	want := "https://codeload.github.com/" + repo + "/tar.gz/" + p.Revision
	if p.Source != want {
		return fmt.Errorf("source URL must be the pinned full-commit archive %s", want)
	}
	if name == "radare2" {
		if len(p.Dependencies) != 2 {
			return errors.New("radare2 requires reviewed SDB and Capstone source pins")
		}
		sdb, capstone := p.Dependencies[0], p.Dependencies[1]
		if sdb.Name != "sdb" || sdb.Revision != "493d5ced7e81409c908a61a27dd58410b3c68d67" || sdb.Source != "https://codeload.github.com/radareorg/sdb/tar.gz/"+sdb.Revision || sdb.SHA256 != "3e1e130eae709e81b461b6de386cb43ed13fd4c079c8755ed3d2323c31fd3431" || sdb.License != "BSD-3-Clause" || sdb.LicenseFile != "COPYING" {
			return errors.New("radare2 SDB dependency does not match its reviewed pin")
		}
		if capstone.Name != "capstone-v5" || capstone.Revision != "6239535e10983d883eab76e2f85ff0c0a35e28c9" || capstone.Source != "https://codeload.github.com/capstone-engine/capstone/tar.gz/"+capstone.Revision || capstone.SHA256 != "84cdf9ddcc93becbef36939b8f08cf4cbe4ec95a49518cfb00384493fe5baac1" || capstone.License != "BSD-3-Clause AND NCSA" || capstone.LicenseFile != "LICENSE.TXT" || len(capstone.LicenseFiles) != 2 || capstone.LicenseFiles[0] != "LICENSE.TXT" || capstone.LicenseFiles[1] != "LICENSE_LLVM.TXT" {
			return errors.New("radare2 Capstone v5 dependency does not match its reviewed pin")
		}
	} else if len(p.Dependencies) != 0 {
		return fmt.Errorf("unexpected source dependencies for %s", name)
	}
	return nil
}
func validDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
func supports(ps []string, osname string) bool {
	for _, p := range ps {
		if p == osname {
			return true
		}
	}
	return false
}
func (m *Manager) probeVersion(ctx context.Context, path string, args ...string) (string, error) {
	if ctx == nil {
		return "", errors.New("nil context")
	}
	runner := m.Runner
	if runner == nil {
		return "", errors.New("bounded process runner is unavailable")
	}
	work, err := os.MkdirTemp("", "mhk-tool-probe-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(work)
	home := filepath.Join(work, "home")
	tmp := filepath.Join(work, "tmp")
	if err = os.Mkdir(home, 0700); err != nil {
		return "", err
	}
	if err = os.Mkdir(tmp, 0700); err != nil {
		return "", err
	}
	env := map[string]string{}
	if filepath.Base(path) == "java" {
		javaBin := filepath.Dir(path)
		env["JAVA_HOME"] = filepath.Dir(javaBin)
	}
	if runtime.GOOS == "darwin" && m.DeveloperDir != "" {
		env["DEVELOPER_DIR"] = m.DeveloperDir
	}
	result, err := runner(ctx, jobs.ProcessSpec{Executable: path, Args: args, Dir: work, Home: home, TempDir: tmp, Env: env, Timeout: 5 * time.Second, TermGrace: 250 * time.Millisecond, MaxOutputBytes: 16 << 10})
	if err != nil {
		return "", errors.New("version probe failed")
	}
	if result.ExitCode != 0 {
		return "", fmt.Errorf("version probe exited %d", result.ExitCode)
	}
	return strings.TrimSpace(string(result.Stdout)), nil
}
func validRadareMetadata(name, value string) bool {
	switch name {
	case "R2_CFLAGS", "R2_LDFLAGS", "R2_LIBS":
		fields := strings.Fields(value)
		if len(fields) == 0 {
			return false
		}
		for _, field := range fields {
			switch name {
			case "R2_CFLAGS":
				if !strings.HasPrefix(field, "-I") || !filepath.IsAbs(strings.TrimPrefix(field, "-I")) || !safeBuildPath(strings.TrimPrefix(field, "-I")) {
					return false
				}
			case "R2_LDFLAGS":
				if strings.HasPrefix(field, "-L") {
					path := strings.TrimPrefix(field, "-L")
					if !filepath.IsAbs(path) || !safeBuildPath(path) {
						return false
					}
					continue
				}
				if !strings.HasPrefix(field, "-Wl,") || !safeFlagToken(field) {
					return false
				}
			case "R2_LIBS":
				if !strings.HasPrefix(field, "-l") || len(field) == 2 || !safeFlagToken(field) {
					return false
				}
			}
		}
		return true
	case "R2_LIBR_PLUGINS":
		return filepath.IsAbs(value) && safeBuildPath(value)
	case "R2_LIBEXT":
		return value == "dylib" || value == "so"
	default:
		return false
	}
}

func safeFlagToken(value string) bool {
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("+-_.,/@=", r)) {
			return false
		}
	}
	return true
}
func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
func extractZip(src, dst string) error {
	r, e := zip.OpenReader(src)
	if e != nil {
		return e
	}
	defer r.Close()
	base, e := filepath.Abs(dst)
	if e != nil {
		return e
	}
	if e = os.MkdirAll(base, 0700); e != nil {
		return e
	}
	for _, z := range r.File {
		if z.FileInfo().IsDir() {
			continue
		}
		name := filepath.Clean(filepath.FromSlash(z.Name))
		if filepath.IsAbs(name) || name == ".." || strings.HasPrefix(name, ".."+string(filepath.Separator)) {
			return fmt.Errorf("unsafe archive path %q", z.Name)
		}
		target := filepath.Join(base, name)
		if !strings.HasPrefix(target, base+string(filepath.Separator)) {
			return fmt.Errorf("unsafe archive path %q", z.Name)
		}
		if z.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink archive entry %q", z.Name)
		}
		if e = os.MkdirAll(filepath.Dir(target), 0700); e != nil {
			return e
		}
		in, e := z.Open()
		if e != nil {
			return e
		}
		mode := os.FileMode(0600)
		if z.Mode()&0111 != 0 {
			mode = 0700
		}
		out, e := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if e != nil {
			in.Close()
			return e
		}
		_, ce := io.Copy(out, in)
		ie := in.Close()
		oe := out.Close()
		if ce != nil {
			return ce
		}
		if ie != nil {
			return ie
		}
		if oe != nil {
			return oe
		}
	}
	return nil
}
func extractTarGzip(src, dst string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	base, err := filepath.Abs(dst)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(base, 0700); err != nil {
		return err
	}
	base, err = filepath.EvalSymlinks(base)
	if err != nil {
		return err
	}
	type linkEntry struct{ path, link string }
	var links []linkEntry
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if h.Typeflag == tar.TypeXGlobalHeader || h.Typeflag == tar.TypeXHeader {
			continue
		}
		name := filepath.Clean(filepath.FromSlash(h.Name))
		if name == "." || filepath.IsAbs(name) || name == ".." || strings.HasPrefix(name, ".."+string(filepath.Separator)) {
			return fmt.Errorf("unsafe archive path %q", h.Name)
		}
		target := filepath.Join(base, name)
		if !strings.HasPrefix(target, base+string(filepath.Separator)) {
			return fmt.Errorf("unsafe archive path %q", h.Name)
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err = os.MkdirAll(target, 0700); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err = os.MkdirAll(filepath.Dir(target), 0700); err != nil {
				return err
			}
			mode := os.FileMode(0600)
			if h.Mode&0111 != 0 {
				mode = 0700
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
			if err != nil {
				return err
			}
			_, ce := io.Copy(out, io.LimitReader(tr, h.Size))
			oe := out.Close()
			if ce != nil {
				return ce
			}
			if oe != nil {
				return oe
			}
		case tar.TypeSymlink:
			if filepath.IsAbs(filepath.FromSlash(h.Linkname)) {
				return errors.New("absolute source symlink is not allowed")
			}
			resolved := filepath.Clean(filepath.Join(filepath.Dir(name), filepath.FromSlash(h.Linkname)))
			if resolved == ".." || filepath.IsAbs(resolved) || strings.HasPrefix(resolved, ".."+string(filepath.Separator)) {
				return errors.New("source symlink escapes extraction root")
			}
			links = append(links, linkEntry{path: target, link: h.Linkname})
		default:
			return fmt.Errorf("unsupported archive member type %d", h.Typeflag)
		}
	}
	pending := links
	for len(pending) > 0 {
		next := pending[:0]
		progress := false
		for _, link := range pending {
			parent, err := filepath.EvalSymlinks(filepath.Dir(link.path))
			if err != nil {
				next = append(next, link)
				continue
			}
			if !withinRoot(base, parent) {
				return errors.New("source symlink parent escapes extraction root")
			}
			target := filepath.Clean(filepath.Join(filepath.Dir(link.path), filepath.FromSlash(link.link)))
			resolved, err := filepath.EvalSymlinks(target)
			if err != nil {
				next = append(next, link)
				continue
			}
			if !withinRoot(base, resolved) {
				return errors.New("source symlink target escapes extraction root")
			}
			if err = os.Symlink(link.link, link.path); err != nil {
				return err
			}
			progress = true
		}
		if !progress {
			return errors.New("source symlink graph is dangling or cyclic")
		}
		pending = next
	}
	return nil
}
func withinRoot(root, path string) bool {
	return path == root || strings.HasPrefix(path, root+string(filepath.Separator))
}
func sourceRoot(dir, revision string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	if len(entries) != 1 || !entries[0].IsDir() || entries[0].Name() != "aotopsy-"+revision && entries[0].Name() != "radare2-"+revision && entries[0].Name() != "r2flutter-"+revision && entries[0].Name() != "sdb-"+revision && entries[0].Name() != "capstone-"+revision {
		return "", errors.New("source archive root does not match the pinned full commit")
	}
	return filepath.Join(dir, entries[0].Name()), nil
}
func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, ce := io.Copy(out, in)
	oe := out.Close()
	if ce != nil {
		return ce
	}
	return oe
}
func copySourceTree(src, dst string) error {
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := dst
		if rel != "." {
			target = filepath.Join(dst, rel)
		}
		if info.IsDir() {
			return os.MkdirAll(target, 0700)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("unsupported source dependency member %s", rel)
		}
		mode := os.FileMode(0600)
		if info.Mode()&0111 != 0 {
			mode = 0700
		}
		if err = os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return err
		}
		return copyFile(path, target, mode)
	})
}
