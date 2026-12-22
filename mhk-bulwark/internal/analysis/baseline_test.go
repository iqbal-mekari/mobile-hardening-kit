package analysis

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/jobs"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

func TestRootAPKNativeLibraryProvenanceReachesBaselineConsumer(t *testing.T) {
	scratch := t.TempDir()
	input := filepath.Join(t.TempDir(), "fixture.apk")
	manifest := []byte(`<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.fixture"><uses-sdk android:minSdkVersion="24" android:targetSdkVersion="36"/><application/></manifest>`)
	library := fixtureELF64(183)
	apk := fixtureZipBytesFromMap(t, map[string][]byte{
		"AndroidManifest.xml":     manifest,
		"lib/arm64-v8a/libapp.so": library,
	})
	if err := os.WriteFile(input, apk, 0600); err != nil {
		t.Fatal(err)
	}
	inspector := ingest.Inspector{Options: ingest.Options{
		ScratchDir: scratch, APKSignerPath: filepath.Join(scratch, "apksigner"),
		AAPTPath: filepath.Join(scratch, "aapt"),
		Runner: func(_ context.Context, spec jobs.ProcessSpec) (jobs.ProcessResult, error) {
			if strings.Contains(strings.Join(spec.Args, " "), "print-certs") {
				return jobs.ProcessResult{ExitCode: 0, Stdout: []byte("Number of signers: 1\nSigner #1 certificate SHA-256 digest: " + strings.Repeat("b", 64) + "\n")}, nil
			}
			return jobs.ProcessResult{ExitCode: 0, Stdout: []byte(fixtureManifestTree("", true))}, nil
		},
	}}
	inspection, err := inspector.Inspect(context.Background(), input)
	if err != nil {
		t.Fatalf("inspect valid root APK fixture: %v", err)
	}
	artifactDigest := sha256.Sum256(apk)
	artifactHash := hex.EncodeToString(artifactDigest[:])
	result, err := Analyze(context.Background(), Request{
		Artifact:   model.Artifact{Identity: model.ArtifactIdentity{ID: "root-apk", SHA256: artifactHash, AppID: "com.example.fixture", Platform: model.Android}},
		Inspection: inspection, Root: scratch, SecretKey: []byte(strings.Repeat("k", 32)),
		Now: time.Date(2026, 11, 8, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := GenerateBaseline(result.Inventory, "2026-11-08T00:00:00Z")
	if err != nil {
		t.Fatalf("valid root APK native library could not produce a baseline: %v (inventory: %#v)", err, result.Inventory)
	}
	if len(baseline.Inventory.Files) != 2 {
		t.Fatalf("baseline files = %#v, want manifest and native library", baseline.Inventory.Files)
	}
	for _, file := range baseline.Inventory.Files {
		if file.Path == "lib/arm64-v8a/libapp.so" {
			digest := sha256.Sum256(library)
			if file.ABI != "arm64-v8a" || file.SHA256 != hex.EncodeToString(digest[:]) || file.SourceArtifact != artifactHash {
				t.Fatalf("native library provenance = %#v", file)
			}
			return
		}
	}
	t.Fatal("baseline omitted root APK native library")
}

func TestGenerateBaselineRejectsIncompleteAndMissingABIDocumentation(t *testing.T) {
	hash := strings.Repeat("a", 64)
	inv := Inventory{Schema: "bulwark/inventory@1", ArtifactSHA256: hash, Platform: "android", Files: []InventoryFile{{Path: "lib/arm64/libx.so", SHA256: strings.Repeat("b", 64), SourceArtifact: hash}}, Limitations: []string{}}
	if _, e := GenerateBaseline(inv, "2026-11-06T00:00:00Z"); e == nil {
		t.Fatal("Android library without ABI provenance accepted")
	}
	inv.Files[0].ABI = "arm64-v8a"
	inv.Limitations = []string{"unknown coverage"}
	if _, e := GenerateBaseline(inv, "2026-11-06T00:00:00Z"); e == nil {
		t.Fatal("incomplete baseline accepted")
	}
	inv.Limitations = nil
	if _, e := GenerateBaseline(inv, "2026-11-06T00:00:00+00:00"); e == nil {
		t.Fatal("non-canonical UTC timestamp accepted")
	}
}
func TestDiffInventoryIsRootRelocationIndependent(t *testing.T) {
	file := InventoryFile{Path: "Payload/App/lib/arm64/libx.so", SHA256: strings.Repeat("b", 64), ABI: "arm64-v8a", SourceArtifact: strings.Repeat("a", 64)}
	a := Inventory{Schema: "bulwark/inventory@1", Files: []InventoryFile{file}, Permissions: []string{"internet"}, Frameworks: []string{"A.framework"}, Provenance: Provenance{Analyzer: "1", Catalog: "1"}}
	b := a
	b.Files = []InventoryFile{file}
	d, e := DiffInventory(a, b)
	if e != nil || len(d.Changes) != 0 {
		t.Fatalf("relocation changed stable inventory: %#v %v", d, e)
	}
	a.Permissions = []string{"internet", "camera"}
	d, e = DiffInventory(a, b)
	if e != nil || len(d.Changes) != 1 || d.Changes[0].Classification != "new" {
		t.Fatalf("permission addition missing: %#v %v", d, e)
	}
}
func TestDiffInventoryVariantFingerprintDoesNotChangeLogicalFileIdentity(t *testing.T) {
	hash := strings.Repeat("a", 64)
	file := InventoryFile{
		Path: "lib/arm64-v8a/libexample.so", ABI: "arm64-v8a", Module: "base",
		Split: "config.arm64_v8a", SHA256: strings.Repeat("b", 64),
		ContainerPath:   "splits/config.arm64_v8a.apk",
		ContainerSHA256: strings.Repeat("c", 64),
	}
	before := Inventory{
		Schema: "bulwark/inventory@1", ArtifactSHA256: hash, Platform: "android",
		Variant: strings.Repeat("1", 64), Files: []InventoryFile{file},
	}
	after := before
	after.ArtifactSHA256 = strings.Repeat("d", 64)
	after.Variant = strings.Repeat("2", 64)
	after.Files = []InventoryFile{file}
	diff, err := DiffInventory(after, before)
	if err != nil || len(diff.Changes) != 0 {
		t.Fatalf("selection fingerprint or artifact identity changed logical file comparison: %#v %v", diff, err)
	}
}
func TestAndroidNativeBaselineRejectsDuplicateStableEntryIDs(t *testing.T) {
	artifact := strings.Repeat("a", 64)
	file := InventoryFile{
		Path: "lib/arm64-v8a/libshared.so", ABI: "arm64-v8a", SHA256: strings.Repeat("b", 64),
		SourceArtifact: artifact, Module: "base", ContainerPath: "splits/base.apk",
		ContainerSHA256: strings.Repeat("c", 64),
	}
	inv := Inventory{
		Schema: "bulwark/inventory@1", ArtifactSHA256: artifact, Platform: "android",
		Files: []InventoryFile{file, {Path: file.Path, ABI: file.ABI, SHA256: file.SHA256,
			SourceArtifact: artifact, Module: "feature", Split: "feature_x"}},
		Limitations: []string{},
	}
	if _, err := GenerateBaseline(inv, "2026-11-06T00:00:00Z"); err == nil {
		t.Fatal("duplicate Android native-library EntryIDs accepted")
	}
}

func TestDiffNativeLibraryIdentityIgnoresContainerProvenanceButRejectsDuplicateCompositeKeys(t *testing.T) {
	file := InventoryFile{
		Path: "lib/arm64-v8a/libshared.so", ABI: "arm64-v8a", Module: "base",
		Split: "config.arm64_v8a", SHA256: strings.Repeat("b", 64),
		ContainerPath: "splits/base.apk", ContainerSHA256: strings.Repeat("c", 64),
	}
	before := Inventory{Schema: "bulwark/inventory@1", Files: []InventoryFile{file}}
	afterFile := file
	afterFile.ContainerPath = "splits/base-v2.apk"
	afterFile.ContainerSHA256 = strings.Repeat("d", 64)
	after := Inventory{Schema: "bulwark/inventory@1", Files: []InventoryFile{afterFile}}
	diff, err := DiffInventory(after, before)
	if err != nil || len(diff.Changes) != 0 {
		t.Fatalf("container provenance change altered unchanged library identity: %#v %v", diff, err)
	}
	after.Files = append(after.Files, afterFile)
	if _, err := DiffInventory(after, before); err == nil {
		t.Fatal("duplicate composite native-library identity silently overwrote an entry")
	}
}
