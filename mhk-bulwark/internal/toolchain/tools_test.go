package toolchain

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/jobs"
)

func canonicalTestRoot(t *testing.T, path string) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func runtimeGOOS() string { return "darwin" }

func writeManifest(t *testing.T, source, digest, revision string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pins.json")
	raw := `{"schemaVersion":1,"tools":{"demo":{"kind":"jar","version":"1","revision":"` + revision + `","source":"` + source + `","sha256":"` + digest + `","license":"test","platforms":["` + runtimeGOOS() + `"],"installable":true}}}`
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func consent(tool, revision, digest string) InstallConsent {
	return InstallConsent{ID: "approval", Tool: tool, Revision: revision, SourceDigest: digest, ApprovedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour), Operator: "test-operator"}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestInstallRefusalDoesNotCreatePrefix(t *testing.T) {
	prefix := filepath.Join(t.TempDir(), "private")
	m := NewManager(prefix, writeManifest(t, "https://example.invalid/tool.jar", "", ""))
	if err := m.Install(context.Background(), "demo", InstallConsent{}); err == nil {
		t.Fatal("expected refusal")
	}
	if _, err := os.Stat(prefix); !os.IsNotExist(err) {
		t.Fatal("refusal mutated prefix")
	}
}

func TestInstallChecksumMismatchDoesNotPromote(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("wrong")) }))
	defer srv.Close()
	digest := hex.EncodeToString(make([]byte, 32))
	manifest := writeManifest(t, srv.URL, digest, "")
	prefix := filepath.Join(t.TempDir(), "private")
	m := NewManager(prefix, manifest)
	m.Client = srv.Client()
	if err := m.Install(context.Background(), "demo", consent("demo", "", digest)); err == nil {
		t.Fatal("expected checksum error")
	}
	if _, err := os.Stat(filepath.Join(prefix, "demo")); !os.IsNotExist(err) {
		t.Fatal("failed install promoted tool")
	}
}
func TestInstallRejectsExpiredOrMismatchedConsent(t *testing.T) {
	digest := hex.EncodeToString(make([]byte, 32))
	prefix := filepath.Join(t.TempDir(), "private")
	m := NewManager(prefix, writeManifest(t, "https://example.invalid/tool.jar", digest, "revision"))
	c := consent("demo", "different", digest)
	c.ExpiresAt = time.Now().Add(-time.Minute)
	if err := m.Install(context.Background(), "demo", c); err == nil {
		t.Fatal("accepted expired or mismatched consent")
	}
	if _, err := os.Stat(prefix); !os.IsNotExist(err) {
		t.Fatal("invalid consent mutated prefix")
	}
}

func TestDoctorDoesNotInstall(t *testing.T) {
	sum := sha256.Sum256([]byte("unused"))
	m := NewManager(filepath.Join(t.TempDir(), "prefix"), writeManifest(t, "https://example.invalid/tool.jar", hex.EncodeToString(sum[:]), ""))
	cs, err := m.Doctor(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 1 || cs[0].Status != "missing" {
		t.Fatalf("capability=%+v", cs)
	}
	if _, err := os.Stat(m.Prefix); !os.IsNotExist(err) {
		t.Fatal("doctor mutated prefix")
	}
}

func TestDoctorUsesExplicitToolPathBeforePrivatePrefix(t *testing.T) {
	revision := "01011df108eaf5a0c1757cf5842115f9fb8b6303"
	manifest := filepath.Join(t.TempDir(), "pins.json")
	raw := `{"schemaVersion":1,"tools":{"aotopsy":{"kind":"source","version":"` + revision + `","revision":"` + revision + `","platforms":["` + runtimeGOOS() + `"],"installable":true}}}`
	if err := os.WriteFile(manifest, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	prefix := t.TempDir()
	prefixTool := filepath.Join(prefix, "aotopsy", "aotopsy")
	if err := os.MkdirAll(filepath.Dir(prefixTool), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prefixTool, []byte("prefix"), 0700); err != nil {
		t.Fatal(err)
	}
	explicit := filepath.Join(t.TempDir(), "aotopsy")
	if err := os.WriteFile(explicit, []byte("explicit"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, configured, expected, status string
	}{
		{"valid explicit", explicit, explicit, "ready"},
		{"missing explicit", filepath.Join(t.TempDir(), "missing"), "", "broken"},
		{"default prefix", "", prefixTool, "ready"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := NewManager(prefix, manifest)
			if tc.configured != "" {
				m.ToolPaths = map[string]string{"aotopsy": tc.configured}
			}
			called := false
			m.Runner = func(_ context.Context, spec jobs.ProcessSpec) (jobs.ProcessResult, error) {
				called = true
				if spec.Executable != tc.expected {
					t.Fatalf("probed %q, want %q", spec.Executable, tc.expected)
				}
				return jobs.ProcessResult{ExitCode: 0, Stdout: []byte(revision)}, nil
			}
			caps, err := m.Doctor(context.Background())
			if err != nil || len(caps) != 1 || caps[0].Status != tc.status {
				t.Fatalf("capabilities=%+v err=%v", caps, err)
			}
			if tc.status == "broken" && called {
				t.Fatal("invalid explicit path fell back to another tool")
			}
			if tc.configured != "" && tc.status == "ready" && !strings.Contains(caps[0].Detail, "checksum provenance is not verified") {
				t.Fatalf("explicit path provenance detail=%q", caps[0].Detail)
			}
		})
	}
}

func TestSourceInstallUsesPinnedRecipeAndPrivatePrefix(t *testing.T) {
	revision := "01011df108eaf5a0c1757cf5842115f9fb8b6303"
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	for name, body := range map[string]string{"aotopsy-" + revision + "/go.mod": "module aotopsy\n", "aotopsy-" + revision + "/cmd/aotopsy/main.go": "package main\n", "aotopsy-" + revision + "/LICENSE": "license\n"} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	digestBytes := sha256.Sum256(archive.Bytes())
	digest := hex.EncodeToString(digestBytes[:])
	archiveURL := "https://codeload.github.com/BroNils/aotopsy/tar.gz/" + revision
	manifest := filepath.Join(t.TempDir(), "pins.json")
	raw := []byte(`{"schemaVersion":1,"tools":{"aotopsy":{"kind":"source","version":"` + revision + `","revision":"` + revision + `","source":"` + archiveURL + `","sha256":"` + digest + `","platforms":["` + runtimeGOOS() + `"],"installable":true}}}`)
	if err := os.WriteFile(manifest, raw, 0600); err != nil {
		t.Fatal(err)
	}
	prefix := filepath.Join(canonicalTestRoot(t, t.TempDir()), "private")
	m := NewManager(prefix, manifest)
	m.Client = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != archiveURL {
			t.Fatalf("unexpected source URL %q", req.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(archive.Bytes())), Request: req}, nil
	})}
	goPath := filepath.Join(t.TempDir(), "go")
	if err := os.WriteFile(goPath, []byte("test"), 0700); err != nil {
		t.Fatal(err)
	}
	m.ToolPaths = map[string]string{"go": goPath}
	m.DeveloperDir = t.TempDir()
	m.GoRoot = t.TempDir()
	if !safeBuildPath("/Users/iqbal/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.25.12.darwin-arm64/bin/go") || safeBuildPath("/tmp/a;touch") {
		t.Fatal("safeBuildPath did not admit module-cache @ or rejected shell metacharacters")
	}
	called := false
	m.Runner = func(_ context.Context, spec jobs.ProcessSpec) (jobs.ProcessResult, error) {
		called = true
		if filepath.Base(spec.Executable) != "go" || len(spec.Args) != 7 || spec.Args[0] != "build" || spec.Args[4] != "-o" || spec.Env["GOROOT"] != m.GoRoot {
			t.Fatalf("unexpected build recipe: %+v", spec)
		}
		if !filepath.IsAbs(spec.Dir) || !filepath.IsAbs(spec.Home) || !filepath.IsAbs(spec.TempDir) {
			t.Fatalf("build is not isolated: %+v", spec)
		}
		if err := os.WriteFile(spec.Args[5], []byte("binary"), 0700); err != nil {
			t.Fatal(err)
		}
		return jobs.ProcessResult{ExitCode: 0}, nil
	}
	if err := m.Install(context.Background(), "aotopsy", consent("aotopsy", revision, digest)); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("source build was not invoked")
	}
	if _, err := os.Stat(filepath.Join(prefix, "aotopsy", "aotopsy")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(prefix, "aotopsy", "provenance.json")); err != nil {
		t.Fatal(err)
	}
}

func TestCanceledInstallDoesNotDownloadOrMutate(t *testing.T) {
	requested := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requested = true }))
	defer srv.Close()
	digest := hex.EncodeToString(make([]byte, 32))
	prefix := filepath.Join(t.TempDir(), "private")
	m := NewManager(prefix, writeManifest(t, srv.URL, digest, ""))
	m.Client = srv.Client()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := m.Install(ctx, "demo", consent("demo", "", digest)); err == nil {
		t.Fatal("expected cancellation")
	}
	if requested {
		t.Fatal("canceled install started download")
	}
	if _, err := os.Stat(prefix); !os.IsNotExist(err) {
		t.Fatal("canceled install mutated prefix")
	}
}
func TestExtractTarGzipAcceptsPAXGlobalMetadata(t *testing.T) {
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeXGlobalHeader, PAXRecords: map[string]string{"comment": "github archive metadata"}}); err != nil {
		t.Fatal(err)
	}
	body := "payload"
	if err := tw.WriteHeader(&tar.Header{Name: "root/file", Typeflag: tar.TypeReg, Mode: 0600, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(t.TempDir(), "source.tar.gz")
	if err := os.WriteFile(src, archive.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "unpacked")
	if err := extractTarGzip(src, dst); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dst, "root", "file"))
	if err != nil || string(got) != body {
		t.Fatalf("extracted payload=%q err=%v", got, err)
	}
}
func TestExtractTarGzipValidatesInternalSymlinkGraph(t *testing.T) {
	for _, tc := range []struct {
		name, link string
		wantErr    bool
	}{
		{name: "contained", link: "libx.1.dylib"},
		{name: "escaping", link: "../../outside", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var archive bytes.Buffer
			gz := gzip.NewWriter(&archive)
			tw := tar.NewWriter(gz)
			body := "library"
			if err := tw.WriteHeader(&tar.Header{Name: "root/lib/libx.1.dylib", Typeflag: tar.TypeReg, Mode: 0600, Size: int64(len(body))}); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write([]byte(body)); err != nil {
				t.Fatal(err)
			}
			if err := tw.WriteHeader(&tar.Header{Name: "root/lib/libx.dylib", Typeflag: tar.TypeSymlink, Linkname: tc.link}); err != nil {
				t.Fatal(err)
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			if err := gz.Close(); err != nil {
				t.Fatal(err)
			}
			src := filepath.Join(t.TempDir(), "archive.tar.gz")
			if err := os.WriteFile(src, archive.Bytes(), 0600); err != nil {
				t.Fatal(err)
			}
			dst := filepath.Join(t.TempDir(), "unpacked")
			err := extractTarGzip(src, dst)
			if (err != nil) != tc.wantErr {
				t.Fatalf("extract error=%v wantErr=%v", err, tc.wantErr)
			}
			if !tc.wantErr {
				target, err := os.Readlink(filepath.Join(dst, "root", "lib", "libx.dylib"))
				if err != nil || target != tc.link {
					t.Fatalf("symlink target=%q err=%v", target, err)
				}
				resolved, err := os.ReadFile(filepath.Join(dst, "root", "lib", "libx.dylib"))
				if err != nil || string(resolved) != body {
					t.Fatalf("resolved symlink content=%q err=%v", resolved, err)
				}
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(dst), "outside")); !os.IsNotExist(err) {
				t.Fatalf("escaping symlink wrote outside extraction root: %v", err)
			}
		})
	}
}

func TestSourceBuildFailureIsNotPromoted(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "src")
	output := filepath.Join(root, "out")
	if err := os.MkdirAll(source, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(output, 0700); err != nil {
		t.Fatal(err)
	}
	m := NewManager(filepath.Join(root, "prefix"), "")
	tool := filepath.Join(root, "go")
	if err := os.WriteFile(tool, []byte("x"), 0700); err != nil {
		t.Fatal(err)
	}
	m.ToolPaths = map[string]string{"go": tool}
	m.GoRoot = root
	m.Runner = func(context.Context, jobs.ProcessSpec) (jobs.ProcessResult, error) {
		return jobs.ProcessResult{ExitCode: 1, Stderr: []byte("compiler failed")}, nil
	}
	err := m.build(context.Background(), "aotopsy", Pin{Revision: "rev", Version: "rev"}, source, output, root)
	if err == nil {
		t.Fatal("expected build failure")
	}
	if _, statErr := os.Stat(filepath.Join(output, "aotopsy")); !os.IsNotExist(statErr) {
		t.Fatal("failed build left a binary")
	}
}
func TestRadareSourceRecipesUsePrivateTargets(t *testing.T) {
	root := t.TempDir()
	prefix := filepath.Join(root, "private")
	if err := os.MkdirAll(filepath.Join(prefix, "radare2", "bin"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(prefix, "radare2", "bin", "radare2"), []byte("binary"), 0700); err != nil {
		t.Fatal(err)
	}
	toolPaths := map[string]string{}
	for _, name := range []string{"make", "patch", "cc", "c++", "ar", "ranlib"} {
		p := filepath.Join(root, name)
		if err := os.WriteFile(p, []byte("tool"), 0700); err != nil {
			t.Fatal(err)
		}
		toolPaths[name] = p
	}
	toolPaths["/bin/sh"] = "/bin/sh"
	m := NewManager(prefix, "")
	m.DeveloperDir = t.TempDir()
	m.ToolPaths = toolPaths
	runNames := []string{}
	m.Runner = func(_ context.Context, spec jobs.ProcessSpec) (jobs.ProcessResult, error) {
		if filepath.Base(spec.Executable) != "radare2" {
			runNames = append(runNames, filepath.Base(spec.Executable)+":"+strings.Join(spec.Args, " "))
		}
		if spec.Env["DEVELOPER_DIR"] != m.DeveloperDir {
			t.Fatalf("missing explicit Xcode selection: %+v", spec.Env)
		}
		if !filepath.IsAbs(spec.Dir) || !filepath.IsAbs(spec.Home) || !filepath.IsAbs(spec.TempDir) {
			t.Fatalf("process is not bounded: %+v", spec)
		}
		if filepath.Base(spec.Executable) == "radare2" && len(spec.Args) == 2 && spec.Args[0] == "-H" {
			values := map[string]string{
				"R2_CFLAGS":       "-I" + filepath.Join(prefix, "radare2", "include", "libr"),
				"R2_LDFLAGS":      "-L" + filepath.Join(prefix, "radare2", "lib"),
				"R2_LIBS":         "-lr_core -lr_config",
				"R2_LIBR_PLUGINS": filepath.Join(prefix, "radare2", "lib", "radare2", "6.2.6"),
				"R2_LIBEXT":       "dylib",
			}
			return jobs.ProcessResult{ExitCode: 0, Stdout: []byte(values[spec.Args[1]])}, nil
		}
		if filepath.Base(spec.Executable) == "env" && strings.Contains(strings.Join(spec.Args, " "), " all") {
			if spec.Env["R2_LIBS"] != "-lr_core -lr_config" || !strings.Contains(spec.Env["R2_LDFLAGS"], "-Wl,-rpath,"+filepath.Join(prefix, "radare2", "lib")) {
				t.Fatalf("r2flutter build did not use queried radare2 link metadata: %+v", spec.Env)
			}
		}
		for _, arg := range spec.Args {
			if strings.HasPrefix(arg, "DESTDIR=") {
				dest := strings.TrimPrefix(arg, "DESTDIR=")
				installed := filepath.Join(dest, strings.TrimLeft(filepath.Join(prefix, "radare2"), string(filepath.Separator)))
				if err := os.MkdirAll(filepath.Join(installed, "bin"), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(installed, "bin", "radare2"), []byte("binary"), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(filepath.Join(installed, "lib"), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(installed, "lib", "libr_core.6.dylib"), []byte("library"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("libr_core.6.dylib", filepath.Join(installed, "lib", "libr_core.dylib")); err != nil {
					t.Fatal(err)
				}
			}
		}
		return jobs.ProcessResult{ExitCode: 0}, nil
	}
	src := filepath.Join(root, "radare2-source")
	out := filepath.Join(root, "radare2-output")
	if err := os.MkdirAll(filepath.Join(src, "subprojects", "sdb"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(out, 0700); err != nil {
		t.Fatal(err)
	}
	pluginDefaults := filepath.Join(src, "dist", "plugins-cfg", "plugins.def.cfg")
	if err := os.MkdirAll(filepath.Dir(pluginDefaults), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pluginDefaults, []byte("STATIC=\"\nio.zip\nio.other\n\"\nSHARED=\"\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(pluginDefaults), "plugins.nogpl.cfg"), []byte("STATIC=\"\nio.zip\nio.other\n\"\nSHARED=\"\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "subprojects", "sdb", "archive-create.patch"), []byte("patch"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := m.build(context.Background(), "radare2", Pin{}, src, out, root); err != nil {
		t.Fatal(err)
	}
	cfg, err := os.ReadFile(filepath.Join(src, "plugins.cfg"))
	if err != nil || strings.Contains(string(cfg), "\nio.zip\n") || !strings.Contains(string(cfg), "\nio.other\n") {
		t.Fatalf("plugin selection was not narrowly filtered: %q err=%v", cfg, err)
	}
	fallback, err := os.ReadFile(filepath.Join(filepath.Dir(pluginDefaults), "plugins.nogpl.cfg"))
	if err != nil || string(fallback) != string(cfg) {
		t.Fatalf("filtered no-GPL fallback diverged from staged selection: %q err=%v", fallback, err)
	}
	if len(runNames) != 4 || runNames[0] != "patch:-d "+filepath.Join(src, "subprojects", "sdb")+" -p1 -i "+filepath.Join(src, "subprojects", "sdb", "archive-create.patch") || !strings.Contains(runNames[1], "--prefix="+filepath.Join(prefix, "radare2")) || runNames[2] != "make:-j2 PREDOWNLOADED=1" || runNames[3] != "make:install PREDOWNLOADED=1 DESTDIR="+filepath.Join(root, "radare2-destroot") {
		t.Fatalf("unexpected radare2 recipe: %v", runNames)
	}
	if target, err := os.Readlink(filepath.Join(out, "lib", "libr_core.dylib")); err != nil || target != "libr_core.6.dylib" {
		t.Fatalf("staged install symlink was not preserved: target=%q err=%v", target, err)
	}
	runNames = nil
	r2src := filepath.Join(root, "r2flutter-source")
	r2out := filepath.Join(root, "r2flutter-output")
	if err := os.MkdirAll(filepath.Join(r2src, "bin"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(r2out, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r2src, "bin", "r2flutter"), []byte("binary"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := m.build(context.Background(), "r2flutter", Pin{}, r2src, r2out, root); err != nil {
		t.Fatal(err)
	}
	configureEnv := "PATH=" + filepath.Join(prefix, "radare2", "bin") + string(os.PathListSeparator) + "/usr/bin:/bin "
	makeArgs := configureEnv + filepath.Join(root, "make") + " -j2 all R2_LIBR_PLUGINS=" + filepath.Join(prefix, "radare2", "lib", "radare2", "6.2.6") + " R2_LIBEXT=dylib"
	if len(runNames) != 2 || runNames[0] != "env:"+configureEnv+"./configure" || runNames[1] != "env:"+makeArgs {
		t.Fatalf("unexpected r2flutter recipe: %v", runNames)
	}
	if _, err := os.Stat(filepath.Join(r2out, "bin", "r2flutter")); err != nil {
		t.Fatal(err)
	}
}
func TestDoctorUsesBoundedPinnedVersionCommands(t *testing.T) {
	revision := "01011df108eaf5a0c1757cf5842115f9fb8b6303"
	prefix := t.TempDir()
	raw := []byte(`{"schemaVersion":1,"tools":{"aotopsy":{"kind":"source","version":"` + revision + `","revision":"` + revision + `","platforms":["` + runtimeGOOS() + `"],"installable":true},"r2flutter":{"kind":"source","version":"0.5.1","revision":"8a9e54be29ab8ceb2e1dedb9578a3f62d831fc4d","platforms":["` + runtimeGOOS() + `"],"installable":true},"radare2":{"kind":"source","version":"6.2.6","revision":"06a7c9d35468676cc3fe6ea299885cf53aa8ad9b","platforms":["` + runtimeGOOS() + `"],"installable":true}}}`)
	manifest := filepath.Join(t.TempDir(), "pins.json")
	if err := os.WriteFile(manifest, raw, 0600); err != nil {
		t.Fatal(err)
	}
	for name := range map[string]bool{"aotopsy": true, "r2flutter": true, "radare2": true} {
		bin := filepath.Join(prefix, name)
		if name != "aotopsy" {
			bin = filepath.Join(bin, "bin", name)
		} else {
			bin = filepath.Join(bin, name)
		}
		if err := os.MkdirAll(filepath.Dir(bin), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(bin, []byte("fixture"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	m := NewManager(prefix, manifest)
	m.Runner = func(_ context.Context, spec jobs.ProcessSpec) (jobs.ProcessResult, error) {
		name := filepath.Base(spec.Executable)
		args := map[string]string{"aotopsy": "version", "r2flutter": "-V", "radare2": "-v"}[name]
		if len(spec.Args) != 1 || spec.Args[0] != args {
			t.Fatalf("unexpected probe args: %+v", spec.Args)
		}
		if !filepath.IsAbs(spec.Dir) || !filepath.IsAbs(spec.Home) || !filepath.IsAbs(spec.TempDir) || spec.Timeout != 5*time.Second || spec.MaxOutputBytes > 16<<10 {
			t.Fatalf("unbounded or non-private probe: %+v", spec)
		}
		versions := map[string]string{"aotopsy": "aotopsy " + revision, "r2flutter": "r2flutter 0.5.1", "radare2": "radare2 6.2.6"}
		return jobs.ProcessResult{ExitCode: 0, Stdout: []byte(versions[name])}, nil
	}
	caps, err := m.Doctor(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(caps) != 3 {
		t.Fatalf("capabilities=%+v", caps)
	}
	for _, cap := range caps {
		if cap.Status != "ready" {
			t.Fatalf("capability=%+v", cap)
		}
	}
}
func TestLoadedManifestExposesInstallableUnixCapabilities(t *testing.T) {
	m := NewManager(t.TempDir(), filepath.Join("..", "..", "toolchains", "pins.json"))
	pins, err := m.pins()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"radare2", "jadx", "apktool", "bundletool"} {
		pin, ok := pins[name]
		if !ok || !pin.Installable {
			t.Fatalf("%s is not installable in loaded manifest: %+v", name, pin)
		}
		if supports(pin.Platforms, "windows") {
			t.Fatalf("%s claims unsupported Windows installation: %v", name, pin.Platforms)
		}
	}
	caps, err := m.Doctor(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	byName := make(map[string]Capability, len(caps))
	for _, cap := range caps {
		byName[cap.Name] = cap
	}
	for _, name := range []string{"radare2", "jadx", "apktool", "bundletool"} {
		if byName[name].Status != "missing" {
			t.Fatalf("%s capability=%+v; expected missing, installable capability", name, byName[name])
		}
	}
}
func TestDoctorProbesJarRuntimeAndVersion(t *testing.T) {
	revision := "3.0.3"
	raw := `{"schemaVersion":1,"tools":{"apktool":{"kind":"jar","version":"3.0.3","platforms":["` + runtimeGOOS() + `"],"installable":true}}}`
	for _, tc := range []struct {
		name     string
		withJava bool
		exit     int
		stdout   string
		want     string
	}{
		{name: "version-mismatch", withJava: true, stdout: "2.9.0", want: "broken"},
		{name: "unrunnable-jar", withJava: true, exit: 1, stdout: "private/path leaked", want: "broken"},
		{name: "missing-runtime", want: "missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prefix := t.TempDir()
			jar := filepath.Join(prefix, "apktool", "apktool.jar")
			if err := os.MkdirAll(filepath.Dir(jar), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(jar, []byte("not-a-real-jar"), 0600); err != nil {
				t.Fatal(err)
			}
			manifest := filepath.Join(t.TempDir(), "pins.json")
			if err := os.WriteFile(manifest, []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			m := NewManager(prefix, manifest)
			if tc.withJava {
				java := filepath.Join(t.TempDir(), "java")
				if err := os.WriteFile(java, []byte("java"), 0700); err != nil {
					t.Fatal(err)
				}
				m.ToolPaths = map[string]string{"java": java}
				m.Runner = func(_ context.Context, spec jobs.ProcessSpec) (jobs.ProcessResult, error) {
					if spec.Executable != java || len(spec.Args) != 3 || spec.Args[0] != "-jar" || spec.Args[1] != jar || spec.Args[2] != "--version" {
						t.Fatalf("unexpected jar probe: %+v", spec)
					}
					if _, ok := spec.Env["PATH"]; ok || spec.Env["JAVA_HOME"] != filepath.Dir(filepath.Dir(java)) {
						t.Fatalf("invalid isolated Java probe environment: %+v", spec.Env)
					}
					return jobs.ProcessResult{ExitCode: tc.exit, Stdout: []byte(tc.stdout), Stderr: []byte("private/path leaked")}, nil
				}
			}
			caps, err := m.Doctor(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(caps) != 1 || caps[0].Status != tc.want {
				t.Fatalf("capabilities=%+v", caps)
			}
			if tc.name == "unrunnable-jar" && (strings.Contains(caps[0].Detail, "private") || strings.Contains(caps[0].Detail, "path")) {
				t.Fatalf("unsafe detail: %q", caps[0].Detail)
			}
			if caps[0].DetectedVersion == revision {
				t.Fatal("reported expected pin instead of measured version")
			}
		})
	}
}

func TestRadare2SourcePinRequiresReviewedCapstoneAndLicenses(t *testing.T) {
	revision := "06a7c9d35468676cc3fe6ea299885cf53aa8ad9b"
	pin := Pin{
		Revision: revision,
		Source:   "https://codeload.github.com/radareorg/radare2/tar.gz/" + revision,
		SHA256:   "63a68b33c2785de7d679af20ce3c73e9c46645fc53cbd61a1e5d8c3a83c8d5ec",
		Dependencies: []SourceDependency{
			{Name: "sdb", Revision: "493d5ced7e81409c908a61a27dd58410b3c68d67", Source: "https://codeload.github.com/radareorg/sdb/tar.gz/493d5ced7e81409c908a61a27dd58410b3c68d67", SHA256: "3e1e130eae709e81b461b6de386cb43ed13fd4c079c8755ed3d2323c31fd3431", License: "BSD-3-Clause", LicenseFile: "COPYING"},
			{Name: "capstone-v5", Revision: "6239535e10983d883eab76e2f85ff0c0a35e28c9", Source: "https://codeload.github.com/capstone-engine/capstone/tar.gz/6239535e10983d883eab76e2f85ff0c0a35e28c9", SHA256: "84cdf9ddcc93becbef36939b8f08cf4cbe4ec95a49518cfb00384493fe5baac1", License: "BSD-3-Clause AND NCSA", LicenseFile: "LICENSE.TXT", LicenseFiles: []string{"LICENSE.TXT", "LICENSE_LLVM.TXT"}},
		},
	}
	if err := validateSourcePin("radare2", pin); err != nil {
		t.Fatalf("reviewed Capstone source pin was rejected: %v", err)
	}
	pin.Dependencies = pin.Dependencies[:1]
	if err := validateSourcePin("radare2", pin); err == nil {
		t.Fatal("radare2 source pin without bundled Capstone was accepted")
	}
}

func TestSourceRootAcceptsCapstoneRepositoryRootForVersionedSubproject(t *testing.T) {
	revision := "6239535e10983d883eab76e2f85ff0c0a35e28c9"
	root := t.TempDir()
	capstone := filepath.Join(root, "capstone-"+revision)
	if err := os.Mkdir(capstone, 0700); err != nil {
		t.Fatal(err)
	}
	got, err := sourceRoot(root, revision)
	if err != nil || got != capstone {
		t.Fatalf("capstone archive root rejected: got=%q err=%v", got, err)
	}
}

func TestLoadPinsUsesEmbeddedDefaultsOutsideCheckoutAndRejectsMissingExplicitPath(t *testing.T) {
	original, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	otherDir := t.TempDir()
	if err := os.Chdir(otherDir); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Chdir(original); err != nil {
			t.Error(err)
		}
	}()
	pins, err := LoadPins("")
	if err != nil {
		t.Fatalf("load embedded defaults outside checkout: %v", err)
	}
	if got := pins["radare2"].Dependencies; len(got) != 2 || got[1].Revision != "6239535e10983d883eab76e2f85ff0c0a35e28c9" {
		t.Fatalf("embedded canonical pin is incomplete: %+v", got)
	}
	if _, err := LoadPins(filepath.Join(otherDir, "missing-pins.json")); err == nil {
		t.Fatal("missing explicit manifest unexpectedly fell back to embedded pins")
	}
}

func TestRadareMetadataRejectsShellSyntax(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		want        bool
	}{
		{"R2_CFLAGS", "-I/private/tmp/radare2/include/libr", true},
		{"R2_LDFLAGS", "-L/private/tmp/radare2/lib", true},
		{"R2_LIBS", "-lr_core -lr_config", true},
		{"R2_LIBR_PLUGINS", "/private/tmp/radare2/lib/radare2/6.2.6", true},
		{"R2_LIBEXT", "dylib", true},
		{"R2_CFLAGS", "-I/private/tmp/include;touch", false},
		{"R2_LIBS", "-lr_core;touch", false},
		{"R2_LIBR_PLUGINS", "/private/tmp/plugins$(id)", false},
		{"R2_LIBEXT", "dylib;touch", false},
	} {
		if got := validRadareMetadata(tc.name, tc.value); got != tc.want {
			t.Errorf("validRadareMetadata(%q, %q)=%t, want %t", tc.name, tc.value, got, tc.want)
		}
	}
}
