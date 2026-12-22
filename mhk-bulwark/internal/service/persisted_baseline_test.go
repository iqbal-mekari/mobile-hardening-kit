package service

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/analysis"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/jobs"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

func TestPersistedBaselinePreservesOwnedAPKNativeLibraryProvenance(t *testing.T) {
	const appID = "com.example.persisted"
	const signer = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const manifestTree = `N: android=http://schemas.android.com/apk/res/android
  E: manifest (line=0)
    A: package="com.example.persisted" (Raw: "com.example.persisted")
    A: android:versionCode(0x0101021b)=(type 0x10)0x7
    A: android:versionName(0x0101021c)="1.0" (Raw: "1.0")
    E: uses-sdk (line=1)
      A: android:minSdkVersion(0x0101020c)=(type 0x10)0x18
      A: android:targetSdkVersion(0x01010270)=(type 0x10)0x24
    E: uses-permission (line=2)
      A: android:name(0x01010003)="android.permission.INTERNET" (Raw: "android.permission.INTERNET")
    E: application (line=3)
`
	aaptOutput := manifestTree +
		"      A: android:label(0x01010001)=\"" + strings.Repeat("\\\"", 230000) + "\"\n" +
		"      A: android:debuggable(0x0101000f)=(type 0x12)0xffffffff\n"
	root := t.TempDir()
	var apk bytes.Buffer
	zw := zip.NewWriter(&apk)
	for name, content := range map[string][]byte{
		"AndroidManifest.xml":        []byte("binary manifest placeholder"),
		"classes.dex":                []byte{0x64, 0x65, 0x78, 0x0a},
		"lib/arm64-v8a/libsample.so": persistedBaselineELF64(),
	} {
		entry, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	var runnerCalls []string
	runner := func(_ context.Context, spec jobs.ProcessSpec) (jobs.ProcessResult, error) {
		runnerCalls = append(runnerCalls, spec.Executable+" "+strings.Join(spec.Args, " "))
		if strings.Contains(strings.Join(spec.Args, " "), "print-certs") {
			return jobs.ProcessResult{ExitCode: 0, Stdout: []byte("Number of signers: 1\nSigner #1 certificate SHA-256 digest: " + signer + "\n")}, nil
		}
		return jobs.ProcessResult{ExitCode: 0, Stdout: []byte(aaptOutput)}, nil
	}
	newService := func() *Service {
		t.Helper()
		s, err := New(Config{
			WorkspaceRoot: filepath.Join(root, "workspace"),
			Inspector:     ingest.Options{ScratchDir: root, APKSignerPath: "/fixture/apksigner", AAPTPath: "/fixture/aapt", Runner: runner},
			LabBackend:    fakeLab{},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		return s
	}
	ctx := context.Background()
	before := newService()
	artifact, err := before.Upload(ctx, operator, bytes.NewReader(apk.Bytes()), "owned-fixture.apk", nil)
	if err != nil {
		_ = before.Close(ctx)
		t.Fatalf("Upload synthetic APK: %v; inspector calls=%v", err, runnerCalls)
	}
	if artifact.Identity.AppID != appID || artifact.Identity.Signing == nil || artifact.Identity.Signing.SHA256 != signer {
		_ = before.Close(ctx)
		t.Fatalf("fixture identity was not inspected: %+v", artifact.Identity)
	}
	_, retained, err := before.loadInspected(ctx, artifact.Identity.ID)
	if err != nil {
		_ = before.Close(ctx)
		t.Fatalf("load uploaded inspection: %v", err)
	}
	manifests := retained.Inspection.AndroidManifests()
	if len(manifests) != 1 || len(manifests[0].XML()) <= 1<<20 {
		_ = before.Close(ctx)
		t.Fatalf("synthetic AAPT fixture did not produce a >1 MiB decoded manifest: count=%d", len(manifests))
	}
	grant, err := before.Consent(ctx, operator, consentFor(artifact, string(model.Detect)))
	if err != nil {
		_ = before.Close(ctx)
		t.Fatalf("Consent: %v", err)
	}
	job, err := before.CreateJob(ctx, operator, model.JobRequest{Operation: model.Detect, ArtifactID: artifact.Identity.ID, ConsentID: grant.Consent.ID})
	if err != nil {
		_ = before.Close(ctx)
		t.Fatalf("CreateJob: %v", err)
	}
	finished := waitTerminal(t, before, job.ID)
	if finished.State != model.Succeeded {
		_ = before.Close(ctx)
		t.Fatalf("analysis job did not complete: %+v", finished)
	}
	warm, err := before.Baseline(ctx, finished.ID)
	if err != nil {
		_ = before.Close(ctx)
		t.Fatalf("pre-restart consumer baseline: %v", err)
	}
	warmNative := nativeLibraryInventory(warm.Inventory)
	if len(warmNative) != 1 {
		_ = before.Close(ctx)
		t.Fatalf("warm consumer baseline native libraries = %+v", warmNative)
	}
	if !warm.Inventory.ManifestParsed || warm.Inventory.TargetSDK != 36 ||
		warm.Inventory.AndroidDebuggable == nil || !*warm.Inventory.AndroidDebuggable ||
		len(warm.Inventory.Permissions) != 1 || warm.Inventory.Permissions[0] != "android.permission.INTERNET" {
		_ = before.Close(ctx)
		t.Fatalf("warm consumer baseline lacks expected manifest-derived facts: parsed=%t target_sdk=%d debuggable=%v permissions=%v",
			warm.Inventory.ManifestParsed, warm.Inventory.TargetSDK, warm.Inventory.AndroidDebuggable, warm.Inventory.Permissions)
	}
	for _, file := range warmNative {
		if len(file.SHA256) != 64 || file.ABI != "arm64-v8a" || file.SourceArtifact != artifact.Identity.SHA256 {
			_ = before.Close(ctx)
			t.Fatalf("warm baseline lacks native-library hash or provenance: %+v", file)
		}
	}
	closeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	if err = before.Close(closeCtx); err != nil {
		cancel()
		t.Fatalf("close service: %v", err)
	}
	cancel()

	after := newService()
	defer func() {
		closeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		_ = after.Close(closeCtx)
	}()
	cold, err := after.Baseline(ctx, finished.ID)
	if err != nil {
		t.Fatalf("post-restart consumer baseline: %v", err)
	}
	coldNative := nativeLibraryInventory(cold.Inventory)
	if len(coldNative) != len(warmNative) {
		t.Fatalf("native-library inventory changed across restart: warm=%+v cold=%+v", warmNative, coldNative)
	}
	for path, warmFile := range warmNative {
		coldFile, ok := coldNative[path]
		if !ok || coldFile != warmFile {
			t.Errorf("native library hash/provenance changed across restart for %q: warm=%+v cold=%+v", path, warmFile, coldFile)
		}
	}
	if cold.Inventory.ManifestParsed != warm.Inventory.ManifestParsed ||
		cold.Inventory.TargetSDK != warm.Inventory.TargetSDK ||
		!sameOptionalBool(cold.Inventory.AndroidDebuggable, warm.Inventory.AndroidDebuggable) ||
		len(cold.Inventory.ManifestSources) != len(warm.Inventory.ManifestSources) ||
		len(cold.Inventory.Permissions) != len(warm.Inventory.Permissions) ||
		len(cold.Inventory.PermissionSources) != len(warm.Inventory.PermissionSources) {
		t.Errorf("manifest-derived inventory changed across restart: warm parsed=%t sdk=%d permissions=%v sources=%+v; cold parsed=%t sdk=%d permissions=%v sources=%+v",
			warm.Inventory.ManifestParsed, warm.Inventory.TargetSDK, warm.Inventory.Permissions, warm.Inventory.ManifestSources,
			cold.Inventory.ManifestParsed, cold.Inventory.TargetSDK, cold.Inventory.Permissions, cold.Inventory.ManifestSources)
	}
	for i := range warm.Inventory.Permissions {
		if cold.Inventory.Permissions[i] != warm.Inventory.Permissions[i] {
			t.Errorf("permission changed across restart: warm=%q cold=%q", warm.Inventory.Permissions[i], cold.Inventory.Permissions[i])
		}
	}
	for i := range warm.Inventory.ManifestSources {
		if cold.Inventory.ManifestSources[i] != warm.Inventory.ManifestSources[i] {
			t.Errorf("manifest source provenance changed across restart: warm=%+v cold=%+v", warm.Inventory.ManifestSources[i], cold.Inventory.ManifestSources[i])
		}
	}
	for i := range warm.Inventory.PermissionSources {
		if cold.Inventory.PermissionSources[i] != warm.Inventory.PermissionSources[i] {
			t.Errorf("permission provenance changed across restart: warm=%+v cold=%+v", warm.Inventory.PermissionSources[i], cold.Inventory.PermissionSources[i])
		}
	}
}

func sameOptionalBool(a, b *bool) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func persistedBaselineELF64() []byte {
	data := make([]byte, 64)
	copy(data, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	binary.LittleEndian.PutUint16(data[16:18], 3)
	binary.LittleEndian.PutUint16(data[18:20], 183)
	binary.LittleEndian.PutUint32(data[20:24], 1)
	binary.LittleEndian.PutUint16(data[52:54], 64)
	binary.LittleEndian.PutUint16(data[54:56], 56)
	binary.LittleEndian.PutUint16(data[58:60], 64)
	return data
}

func nativeLibraryInventory(inv analysis.Inventory) map[string]analysis.InventoryFile {
	native := make(map[string]analysis.InventoryFile)
	for _, file := range inv.Files {
		if filepath.Ext(file.Path) == ".so" {
			native[file.Path] = file
		}
	}
	return native
}
