package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/client"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/lab"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/runtimeinfo"
)

func privateLabTestDir(t *testing.T, parent string) string {
	t.Helper()
	dir := filepath.Join(parent, "private")
	if err := os.Mkdir(dir, 0o700); err != nil && !os.IsExist(err) {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	canonical, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return canonical
}

func writeLabConfig(t *testing.T, dir, content string) string {
	t.Helper()
	dir = privateLabTestDir(t, dir)
	file := filepath.Join(dir, "lab-config.json")
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestLoadLabConfigBindsExplicitOwnerBaselines(t *testing.T) {
	dir := t.TempDir()
	file := writeLabConfig(t, dir, `{"schema":"bulwark/lab-config@1","expected_signers":{"com.example_app":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"baselines":{"com.example_app":{"androidInstallerPackages":["com.store.app"],"androidNativeLibraryDigests":{"lib/arm64-v8a/libsample.so":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},"iosBundledImages":["Frameworks/Sample.framework/Sample"],"iosTeamIdentifiers":["AAAAAAAAAA"]}}}`)
	signers, baselines, err := loadLabConfig(file)
	if err != nil {
		t.Fatal(err)
	}
	if signers["com.example_app"] != strings.Repeat("a", 64) {
		t.Fatalf("signer configuration not retained: %#v", signers)
	}
	b := baselines["com.example_app"]
	if len(b.AndroidInstallerPackages) != 1 || b.AndroidNativeLibraryDigests["lib/arm64-v8a/libsample.so"] != strings.Repeat("b", 64) || len(b.IOSBundledImages) != 1 || len(b.IOSTeamIdentifiers) != 1 {
		t.Fatalf("baseline configuration not retained: %#v", b)
	}

	ro := runtimeOpts{workspace: filepath.Join(dir, "workspace"), labConfigPath: file}
	if err := ro.resolve(env(nil), false); err != nil {
		t.Fatal(err)
	}
	if ro.expectedSigners["com.example_app"] == "" || ro.baselines["com.example_app"].AndroidNativeLibraryDigests == nil {
		t.Fatal("owner runtime options lost trusted policy configuration")
	}
}

func TestLoadLabConfigRejectsMalformedAndUnsafePolicy(t *testing.T) {
	dir := t.TempDir()
	validSigner := strings.Repeat("a", 64)
	cases := []string{
		`{"schema":"wrong"}`,
		`{"schema":"bulwark/lab-config@1","Schema":"bulwark/lab-config@1"}`,
		`{"schema":"bulwark/lab-config@1","expected_signers":{"com.example":"` + validSigner + `","com.example":"` + validSigner + `"}}`,
		`{"schema":"bulwark/lab-config@1","expected_signers":{"bad id":"` + validSigner + `"}}`,
		`{"schema":"bulwark/lab-config@1","expected_signers":{"com.example":"` + strings.ToUpper(validSigner) + `"}}`,
		`{"schema":"bulwark/lab-config@1","unexpected":true}`,
		`{"schema":"bulwark/lab-config@1","baselines":{"com.example":{"AndroidInstallerPackages":[]}}}`,
		`{"schema":"bulwark/lab-config@1","baselines":{"com.example":{"androidNativeLibraryDigests":{"../escape.so":"` + validSigner + `"}}}}`,
		`{"schema":"bulwark/lab-config@1","baselines":{"com.example":{"iosBundledImages":["/absolute/image"]}}}`,
		`{"schema":"bulwark/lab-config@1","baselines":{"com.example":{"iosTeamIdentifiers":["lowercase1"]}}}`,
		`{"schema":"bulwark/lab-config@1","baselines":{"com.example":null}}`,
	}
	for i, raw := range cases {
		file := writeLabConfig(t, dir, raw)
		if _, _, err := loadLabConfig(file); err == nil {
			t.Errorf("case %d accepted invalid config", i)
		}
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
	}
	file := writeLabConfig(t, dir, `{"schema":"bulwark/lab-config@1"}`)
	if err := os.Chmod(file, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadLabConfig(file); err == nil {
		t.Fatal("accepted non-private config")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	file = filepath.Join(privateLabTestDir(t, dir), "linked.json")
	target := writeLabConfig(t, dir, `{"schema":"bulwark/lab-config@1"}`)
	if err := os.Symlink(target, file); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadLabConfig(file); err == nil {
		t.Fatal("accepted symlink config")
	}
	if _, _, err := loadLabConfig(writeLabConfig(t, dir, strings.Repeat(" ", 256<<10+1))); err == nil {
		t.Fatal("accepted oversized config")
	}
	baseline := lab.Baseline{AndroidNativeLibraryDigests: map[string]string{"lib/x.so": strings.ToUpper(validSigner)}}
	if err := validateLabBaseline(baseline); err != nil || baseline.AndroidNativeLibraryDigests["lib/x.so"] != validSigner {
		t.Fatalf("valid baseline digest was not normalized: %#v %v", baseline, err)
	}
}

func TestLinkRefusesLabConfigForExistingService(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "workspace")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	runDir := runtimeinfo.RunDir(root)
	if err := runtimeinfo.EnsureDir(runDir); err != nil {
		t.Fatal(err)
	}
	instance, _ := runtimeinfo.NewInstanceID()
	workspace, _ := runtimeinfo.NewInstanceID()
	token, _ := runtimeinfo.NewSecret()
	started := time.Now().UTC()
	d := runtimeinfo.Descriptor{Schema: runtimeinfo.Schema, BaseURL: "http://127.0.0.1:43127", InstanceID: instance, WorkspaceID: workspace, PID: 1, StartedAt: started}
	if err := runtimeinfo.Publish(runDir, d, token); err != nil {
		t.Fatal(err)
	}
	a := &app{probe: func(_ context.Context, _, gotToken string) (client.Health, error) {
		if gotToken != token {
			t.Fatal("discovery did not use descriptor token")
		}
		return client.Health{Schema: "bulwark/health@1", InstanceID: instance, WorkspaceID: workspace, StartedAt: started}, nil
	}}
	_, err := a.link(context.Background(), &runtimeOpts{root: root, labConfigPath: filepath.Join(parent, "policy.json")})
	if client.ExitCode(err) != client.ExitRefused {
		t.Fatalf("existing service silently ignored lab policy: %v", err)
	}
}
