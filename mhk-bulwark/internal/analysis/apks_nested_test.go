package analysis

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/jobs"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

type apksFixtureEntry struct {
	name string
	data []byte
}

func TestAnalyzeAPKSNativeLibrariesRetainSplitAndContainerProvenance(t *testing.T) {
	baseLibrary := fixtureELF64(183)
	configLibrary := fixtureELF64(183)
	baseAPK := fixtureAPK(t, fixtureManifestTree("", true), map[string][]byte{"lib/arm64-v8a/libbase.so": baseLibrary})
	configAPK := fixtureAPK(t, fixtureManifestTree("config.arm64_v8a", false), map[string][]byte{"lib/arm64-v8a/libconfig.so": configLibrary})
	inspection, root := inspectFixtureAPKS(t, map[string][]byte{"splits/base.apk": baseAPK, "splits/config.apk": configAPK})
	if inspection.Android == nil || inspection.Android.Split != "" || inspection.Android.Module != "base" ||
		inspection.Android.TargetSDK != 36 {
		t.Fatalf("aggregate split metadata = %#v", inspection.Android)
	}
	if len(inspection.Limitations) != 0 {
		t.Fatalf("unexpected APKS limitations: %#v", inspection.Limitations)
	}
	if hasSplitInspectionStage(root) {
		t.Fatal("split inspection APKs remained in the extracted inventory root")
	}
	if len(inspection.NestedFiles) != 2 {
		t.Fatalf("nested library evidence count = %d, want 2: %#v", len(inspection.NestedFiles), inspection.NestedFiles)
	}
	want := map[string]struct {
		bytes         []byte
		container     []byte
		containerPath string
		split         string
	}{
		"lib/arm64-v8a/libbase.so":   {baseLibrary, baseAPK, "splits/base.apk", ""},
		"lib/arm64-v8a/libconfig.so": {configLibrary, configAPK, "splits/config.apk", "config.arm64_v8a"},
	}
	for _, file := range inspection.NestedFiles {
		expected, ok := want[file.EntryID]
		if !ok {
			t.Fatalf("unexpected nested EntryID %q", file.EntryID)
		}
		delete(want, file.EntryID)
		h := sha256.Sum256(expected.bytes)
		containerHash := sha256.Sum256(expected.container)
		if file.SHA256 != hex.EncodeToString(h[:]) || file.Size != int64(len(expected.bytes)) ||
			file.ContainerSHA256 != hex.EncodeToString(containerHash[:]) || file.SplitID != expected.split ||
			file.ABI != "arm64-v8a" || file.Module != "base" || file.Architecture != "aarch64" ||
			file.ContainerPath != expected.containerPath ||
			!strings.HasPrefix(file.RelativeExtractedPath, ".split-content/") ||
			!strings.HasSuffix(file.RelativeExtractedPath, "/"+file.EntryID) ||
			strings.Contains(file.RelativeExtractedPath, file.ContainerPath) {
			t.Fatalf("nested evidence for %s = %#v", file.EntryID, file)
		}
		materialized, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(file.RelativeExtractedPath)))
		if err != nil || !bytes.Equal(materialized, expected.bytes) {
			t.Fatalf("materialized bytes for %s differ: err=%v", file.EntryID, err)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing nested library evidence: %#v", want)
	}

	artifactHash := strings.Repeat("f", 64)
	result, err := Analyze(context.Background(), Request{
		Artifact:   model.Artifact{Identity: model.ArtifactIdentity{ID: "apks-fixture", SHA256: artifactHash, AppID: "com.example.fixture", Platform: model.Android}},
		Inspection: inspection, Root: root, SecretKey: bytes.Repeat([]byte{'k'}, 32),
		Now: time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	libraries := map[string]InventoryFile{}
	for _, file := range result.Inventory.Files {
		if strings.HasSuffix(file.Path, ".so") {
			libraries[file.Path] = file
		}
		if file.Path == "splits/base.apk" || file.Path == "splits/config.apk" {
			t.Fatalf("opaque selected APK container entered semantic inventory: %#v", file)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "splits", "base.apk")); err != nil || len(libraries) != 2 {
		t.Fatalf("selected APK backend input missing or libraries incomplete: err=%v files=%#v", err, result.Inventory.Files)
	}
	for entryID, expectedSplit := range map[string]string{
		"lib/arm64-v8a/libbase.so":   "",
		"lib/arm64-v8a/libconfig.so": "config.arm64_v8a",
	} {
		file, ok := libraries[entryID]
		if !ok || file.ABI != "arm64-v8a" || file.Split != expectedSplit || file.Module != "base" ||
			file.ContainerPath == "" || file.ContainerSHA256 == "" || file.SourceArtifact != artifactHash {
			t.Fatalf("inventory provenance for %s = %#v", entryID, file)
		}
	}
	baseline, err := GenerateBaseline(result.Inventory, "2026-11-06T00:00:00Z")
	if err != nil {
		t.Fatalf("coherent unique-library APKS inventory was not baselineable: %v; limitations=%#v", err, result.Inventory.Limitations)
	}
	for _, file := range baseline.Inventory.Files {
		if strings.HasSuffix(file.Path, ".so") && !strings.HasPrefix(file.Path, "lib/") {
			t.Fatalf("baseline native EntryID was not stable: %q", file.Path)
		}
	}
}

func TestAnalyzeAPKSDuplicateNativeEntryIDRemainsBaselineAmbiguous(t *testing.T) {
	library := fixtureELF64(183)
	baseAPK := fixtureAPK(t, fixtureManifestTree("", true), map[string][]byte{"lib/arm64-v8a/libshared.so": library})
	configAPK := fixtureAPK(t, fixtureManifestTree("config.arm64_v8a", false), map[string][]byte{"lib/arm64-v8a/libshared.so": library})
	inspection, root := inspectFixtureAPKS(t, map[string][]byte{"splits/base.apk": baseAPK, "splits/config.apk": configAPK})
	removeSplitInspectionStages(t, root)
	result, err := Analyze(context.Background(), Request{
		Artifact:   model.Artifact{Identity: model.ArtifactIdentity{ID: "duplicate-apks", SHA256: strings.Repeat("e", 64), AppID: "com.example.fixture", Platform: model.Android}},
		Inspection: inspection, Root: root, SecretKey: bytes.Repeat([]byte{'k'}, 32),
		Now: time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	var duplicates int
	for _, file := range result.Inventory.Files {
		if file.Path == "lib/arm64-v8a/libshared.so" {
			duplicates++
		}
	}
	if duplicates != 2 {
		t.Fatalf("duplicate native EntryIDs were collapsed: got %d entries", duplicates)
	}
	if _, err := GenerateBaseline(result.Inventory, "2026-11-06T00:00:00Z"); err == nil {
		t.Fatal("ambiguous duplicate native EntryID produced a baseline")
	}
}

func TestInspectAPKSRequiresExplicitSelectionForMultipleConfigs(t *testing.T) {
	base := fixtureAPK(t, fixtureManifestTree("", true), nil)
	first := fixtureAPK(t, fixtureManifestTree("config.arm64_v8a", false), nil)
	second := fixtureAPK(t, fixtureManifestTree("config.en", false), nil)
	_, _, err := runFixtureAPKS(t, map[string][]byte{
		"splits/base.apk": base, "splits/arm64.apk": first, "splits/en.apk": second,
	})
	var selectionRequired *ingest.SelectionRequiredError
	if !errors.As(err, &selectionRequired) || len(selectionRequired.Candidates) != 3 {
		t.Fatalf("ambiguous APKS did not return candidate choices: %#v, %v", selectionRequired, err)
	}
}
func TestInspectAPKSUsesExactSelectedMembers(t *testing.T) {
	base := fixtureAPK(t, fixtureManifestTree("", true), map[string][]byte{"lib/arm64-v8a/libbase.so": fixtureELF64(183)})
	config := fixtureAPK(t, fixtureManifestTree("config.arm64_v8a", false), map[string][]byte{"lib/arm64-v8a/libconfig.so": fixtureELF64(183)})
	unselected := fixtureAPK(t, fixtureManifestTree("config.en", false), map[string][]byte{"assets/secret.txt": []byte("secret=unselected")})
	members := map[string][]byte{
		"splits/base.apk": base, "splits/config.apk": config, "splits/unselected.apk": unselected,
	}
	inspection, root, err := runFixtureAPKSVariant(t, members, []string{"splits/base.apk", "splits/config.apk"})
	if err != nil {
		t.Fatal(err)
	}
	if len(inspection.NestedFiles) != 2 || len(inspection.SelectedAPKs) != 2 || inspection.VariantSHA256 == "" {
		t.Fatalf("selected APKS evidence incomplete: %#v", inspection)
	}
	for path, expected := range map[string][]byte{"splits/base.apk": base, "splits/config.apk": config} {
		materialized, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(path)))
		if err != nil || !bytes.Equal(materialized, expected) {
			t.Fatalf("selected APK %q missing or changed: err=%v", path, err)
		}
		digest := sha256.Sum256(materialized)
		expectedDigest := sha256.Sum256(expected)
		if hex.EncodeToString(digest[:]) != hex.EncodeToString(expectedDigest[:]) {
			t.Fatalf("selected APK %q digest mismatch", path)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "splits", "unselected.apk")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unselected APK was materialized: %v", err)
	}
}

func TestUnselectedAPKComponentsDoNotInfluenceAnalysis(t *testing.T) {
	base := fixtureAPK(t, fixtureManifestTree("", true), nil)
	unselectedMarker := append(fixtureELF64(183), []byte("frida_agent_main")...)
	config := fixtureAPK(t, fixtureManifestTree("config.arm64_v8a", false), map[string][]byte{
		"assets/private-secret.txt":        []byte("secret=secret-token-123"),
		"lib/arm64-v8a/libfrida-gadget.so": unselectedMarker,
	})
	members := map[string][]byte{"splits/base.apk": base, "splits/config.apk": config}
	artifactBytes := fixtureZipBytesFromMap(t, map[string][]byte{"toc.pb": []byte("fixture toc"), "splits/base.apk": base, "splits/config.apk": config})
	rawDigest := sha256.Sum256(artifactBytes)
	rawHash := hex.EncodeToString(rawDigest[:])
	analyzeSelection := func(selected []string) Result {
		inspection, root, err := runFixtureAPKSVariant(t, members, selected)
		if err != nil {
			t.Fatal(err)
		}
		result, err := Analyze(context.Background(), Request{
			Artifact:   model.Artifact{Identity: model.ArtifactIdentity{ID: "selection-fixture", SHA256: rawHash, AppID: "com.example.fixture", Platform: model.Android}},
			Inspection: inspection, Root: root, SecretKey: bytes.Repeat([]byte{'k'}, 32),
			Now: time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC),
		})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	baseOnly := analyzeSelection([]string{"splits/base.apk"})
	withConfig := analyzeSelection([]string{"splits/base.apk", "splits/config.apk"})
	if baseOnly.Inventory.ArtifactSHA256 != withConfig.Inventory.ArtifactSHA256 ||
		baseOnly.Inventory.Variant == withConfig.Inventory.Variant {
		t.Fatalf("selection identities = artifact %q/%q variant %q/%q", baseOnly.Inventory.ArtifactSHA256, withConfig.Inventory.ArtifactSHA256, baseOnly.Inventory.Variant, withConfig.Inventory.Variant)
	}
	if len(baseOnly.Inventory.InstrumentationIndicators) != 0 || len(withConfig.Inventory.InstrumentationIndicators) == 0 {
		t.Fatalf("unselected instrumentation leaked or selected marker missed: A=%#v B=%#v", baseOnly.Inventory.InstrumentationIndicators, withConfig.Inventory.InstrumentationIndicators)
	}
	baseSecret, selectedSecret := false, false
	for _, finding := range baseOnly.Report.Findings {
		baseSecret = baseSecret || finding.CheckID == "secrets.detected"
	}
	for _, finding := range withConfig.Report.Findings {
		selectedSecret = selectedSecret || finding.CheckID == "secrets.detected"
	}
	if baseSecret || !selectedSecret {
		t.Fatalf("unselected secret influenced A or selected secret was missed: A=%t B=%t", baseSecret, selectedSecret)
	}
	for _, file := range baseOnly.Inventory.Files {
		if strings.Contains(file.Path, "private-secret") || strings.Contains(file.Path, "frida-gadget") {
			t.Fatalf("unselected config file entered inventory: %#v", file)
		}
	}
	selectedResource := false
	for _, file := range withConfig.Inventory.Files {
		if file.Path == "assets/private-secret.txt" && file.Split == "config.arm64_v8a" && file.ContainerPath == "splits/config.apk" {
			selectedResource = true
		}
	}
	if !selectedResource {
		t.Fatalf("selected config resource missing component provenance: %#v", withConfig.Inventory.Files)
	}
}

func TestAPKSIdentityCoherenceUsesBaseAndAllCandidateVersions(t *testing.T) {
	baseManifest := fixtureManifestTree("", true)
	versionName := `    A: android:versionName(0x0101021c)="1.0" (Raw: "1.0")` + "\n"
	configManifest := strings.Replace(fixtureManifestTree("config.arm64_v8a", false), versionName, "", 1)
	base := fixtureAPK(t, baseManifest, nil)
	config := fixtureAPK(t, configManifest, nil)
	inspection, _, err := runFixtureAPKS(t, map[string][]byte{
		"a-config.apk": config, "z-base.apk": base,
	})
	if err != nil || inspection.Identity.Version != "1.0" {
		t.Fatalf("config-first coherent set did not inherit base version: version=%q err=%v", inspection.Identity.Version, err)
	}

	conflictingBaseManifest := strings.Replace(baseManifest, `="1.0" (Raw: "1.0")`, `="2.0" (Raw: "2.0")`, 1)
	conflictingBase := fixtureAPK(t, conflictingBaseManifest, nil)
	_, _, err = runFixtureAPKS(t, map[string][]byte{
		"a-config.apk": config, "z-base-one.apk": base, "zz-base-two.apk": conflictingBase,
	})
	if err == nil || !strings.Contains(err.Error(), "split candidate version conflict") {
		t.Fatalf("conflicting unselected base version was not rejected: %v", err)
	}

	conflictingBuildManifest := strings.Replace(baseManifest, `0x7`, `0x8`, 1)
	_, _, err = runFixtureAPKS(t, map[string][]byte{
		"a-config.apk": config, "z-base-one.apk": base,
		"zz-base-two.apk": fixtureAPK(t, conflictingBuildManifest, nil),
	})
	if err == nil || !strings.Contains(err.Error(), "split candidate version-code conflict") {
		t.Fatalf("conflicting unselected base version code was not rejected: %v", err)
	}
}

func TestInspectAPKSRequiresSelectionForDuplicateSplitIdentities(t *testing.T) {
	base := fixtureAPK(t, fixtureManifestTree("", true), nil)
	first := fixtureAPK(t, fixtureManifestTree("config.arm64_v8a", false), nil)
	duplicate := fixtureAPK(t, fixtureManifestTree("config.arm64_v8a", false), nil)
	members := map[string][]byte{
		"splits/base.apk": base, "splits/one.apk": first, "splits/two.apk": duplicate,
	}
	_, _, err := runFixtureAPKS(t, members)
	var selectionRequired *ingest.SelectionRequiredError
	if !errors.As(err, &selectionRequired) || len(selectionRequired.Candidates) != 3 {
		t.Fatalf("duplicate split candidates did not require selection: %v", err)
	}
	_, _, err = runFixtureAPKSVariant(t, members, []string{"splits/base.apk", "splits/one.apk", "splits/two.apk"})
	if err == nil || !strings.Contains(err.Error(), "duplicate split manifest identity") {
		t.Fatalf("duplicate split identities were accepted in explicit selection: %v", err)
	}
}

func TestInspectAPKSRejectsNativeELFThatDisagreesWithPathABI(t *testing.T) {
	base := fixtureAPK(t, fixtureManifestTree("", true), nil)
	wrongELF := fixtureELF64(3)
	config := fixtureAPK(t, fixtureManifestTree("config.arm64_v8a", false), map[string][]byte{
		"lib/arm64-v8a/libwrong.so": wrongELF,
	})
	_, _, err := runFixtureAPKS(t, map[string][]byte{"splits/base.apk": base, "splits/config.apk": config})
	if err == nil || !strings.Contains(err.Error(), "does not match ABI arm64-v8a") {
		t.Fatalf("ELF/path ABI mismatch accepted: %v", err)
	}
}

func TestInspectAPKSRejectsIncoherentPackageVersionAndSigner(t *testing.T) {
	base := fixtureAPK(t, fixtureManifestTree("", true), nil)
	configManifest := fixtureManifestTree("config.arm64_v8a", false)
	for _, tc := range []struct {
		name, manifest, signer string
	}{
		{
			name:     "package",
			manifest: strings.Replace(configManifest, "com.example.fixture", "com.example.other", 1),
			signer:   strings.Repeat("a", 64),
		},
		{
			name:     "version code",
			manifest: strings.Replace(configManifest, "0x7", "0x8", 1),
			signer:   strings.Repeat("a", 64),
		},
		{
			name:     "signer",
			manifest: configManifest,
			signer:   strings.Repeat("b", 64),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := fixtureAPKWithSigner(t, tc.manifest, nil, tc.signer)
			inspection, _, err := runFixtureAPKS(t, map[string][]byte{"splits/base.apk": base, "splits/config.apk": config})
			if err == nil {
				t.Fatalf("incoherent candidates were accepted: %#v", inspection)
			}
		})
	}
}
func TestInspectAPKSAssignsFeatureModulesFromManifestSemantics(t *testing.T) {
	base := fixtureAPK(t, fixtureManifestTree("", true), nil)
	featureManifest := `  E: manifest (line=0)
    A: package="com.example.fixture" (Raw: "com.example.fixture")
    A: split="feature_chat" (Raw: "feature_chat")
    A: android:isFeatureSplit(0x0101055b)=(type 0x12)0xffffffff
`
	configManifest := `  E: manifest (line=0)
    A: package="com.example.fixture" (Raw: "com.example.fixture")
    A: split="config.feature_chat.arm64" (Raw: "config.feature_chat.arm64")
    A: android:configForSplit(0x0101055c)="feature_chat" (Raw: "feature_chat")
`
	feature := fixtureAPK(t, featureManifest, map[string][]byte{"lib/arm64-v8a/libfeature.so": fixtureELF64(183)})
	config := fixtureAPK(t, configManifest, map[string][]byte{"lib/arm64-v8a/libfeatureconfig.so": fixtureELF64(183)})
	inspection, _, err := runFixtureAPKSVariant(t, map[string][]byte{
		"splits/base.apk": base, "splits/feature.apk": feature, "splits/config.apk": config,
	}, []string{"splits/base.apk", "splits/feature.apk", "splits/config.apk"})
	if err != nil {
		t.Fatalf("inspect selected feature APK set: %v", err)
	}
	modules := map[string]string{}
	splits := map[string]string{}
	for _, file := range inspection.NestedFiles {
		modules[file.EntryID] = file.Module
		splits[file.EntryID] = file.SplitID
	}
	if modules["lib/arm64-v8a/libfeature.so"] != "feature_chat" ||
		modules["lib/arm64-v8a/libfeatureconfig.so"] != "feature_chat" ||
		splits["lib/arm64-v8a/libfeature.so"] != "feature_chat" ||
		splits["lib/arm64-v8a/libfeatureconfig.so"] != "config.feature_chat.arm64" {
		t.Fatalf("feature module/split provenance = modules %#v splits %#v", modules, splits)
	}
}

func inspectFixtureAPKS(t *testing.T, apkMembers map[string][]byte) (ingest.Inspection, string) {
	t.Helper()
	inspection, root, err := runFixtureAPKS(t, apkMembers)
	if err != nil {
		t.Fatalf("inspect APKS fixture: %v", err)
	}
	return inspection, root
}

func runFixtureAPKS(t *testing.T, apkMembers map[string][]byte) (ingest.Inspection, string, error) {
	return runFixtureAPKSVariant(t, apkMembers, nil)
}

func runFixtureAPKSVariant(t *testing.T, apkMembers map[string][]byte, selected []string) (ingest.Inspection, string, error) {
	t.Helper()
	entries := map[string][]byte{"toc.pb": []byte("fixture toc")}
	for path, data := range apkMembers {
		entries[path] = data
	}
	input := filepath.Join(t.TempDir(), "fixture.apks")
	if err := os.WriteFile(input, fixtureZipBytesFromMap(t, entries), 0600); err != nil {
		t.Fatal(err)
	}
	scratch := t.TempDir()
	inspector := ingest.Inspector{Options: ingest.Options{
		ScratchDir: scratch, APKSignerPath: filepath.Join(scratch, "apksigner"),
		AAPTPath: filepath.Join(scratch, "aapt"), SelectedAPKs: selected,
	}}
	inspector.Options.Runner = func(_ context.Context, spec jobs.ProcessSpec) (jobs.ProcessResult, error) {
		joined := strings.Join(spec.Args, " ")
		if strings.Contains(joined, "print-certs") {
			marker, err := readFixtureAPKMember(spec.Args[len(spec.Args)-1], "META-INF/fixture-signer")
			if err != nil {
				return jobs.ProcessResult{}, err
			}
			return jobs.ProcessResult{ExitCode: 0, Stdout: []byte("Number of signers: 1\nSigner #1 certificate SHA-256 digest: " + string(marker) + "\n")}, nil
		}
		manifest, err := readFixtureAPKMember(spec.Args[2], "AndroidManifest.xml")
		if err != nil {
			return jobs.ProcessResult{}, err
		}
		return jobs.ProcessResult{ExitCode: 0, Stdout: manifest}, nil
	}
	inspection, err := inspector.Inspect(context.Background(), input)
	return inspection, scratch, err
}
func fixtureZipBytesFromMap(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	ordered := make([]apksFixtureEntry, 0, len(entries))
	for name, data := range entries {
		ordered = append(ordered, apksFixtureEntry{name: name, data: data})
	}
	return fixtureZipBytes(t, ordered...)
}

func fixtureAPK(t *testing.T, manifest string, libraries map[string][]byte) []byte {
	return fixtureAPKWithSigner(t, manifest, libraries, strings.Repeat("a", 64))
}

func fixtureAPKWithSigner(t *testing.T, manifest string, libraries map[string][]byte, signer string) []byte {
	t.Helper()
	entries := []apksFixtureEntry{
		{name: "AndroidManifest.xml", data: []byte(manifest)},
		{name: "META-INF/fixture-signer", data: []byte(signer)},
	}
	for name, data := range libraries {
		entries = append(entries, apksFixtureEntry{name: name, data: data})
	}
	return fixtureZipBytes(t, entries...)
}

func fixtureZipBytes(t *testing.T, entries ...apksFixtureEntry) []byte {
	t.Helper()
	var data bytes.Buffer
	writer := zip.NewWriter(&data)
	for _, entry := range entries {
		member, err := writer.Create(entry.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := member.Write(entry.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return data.Bytes()
}

func fixtureManifestTree(split string, base bool) string {
	manifest := `  E: manifest (line=0)
    A: package="com.example.fixture" (Raw: "com.example.fixture")
    A: android:versionCode(0x0101021b)=(type 0x10)0x7
    A: android:versionName(0x0101021c)="1.0" (Raw: "1.0")
`
	if split != "" {
		manifest += `    A: split="` + split + `" (Raw: "` + split + `")
`
	}
	if base {
		manifest += `    E: uses-sdk (line=0)
      A: android:minSdkVersion(0x0101020c)=(type 0x10)0x20
      A: android:targetSdkVersion(0x01010270)=(type 0x10)0x24
    E: application (line=0)
      A: android:debuggable(0x0101000f)=(type 0x12)0x0
`
	}
	return manifest
}

func fixtureELF64(machine uint16) []byte {
	data := make([]byte, 64)
	copy(data, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	binary.LittleEndian.PutUint16(data[16:18], 3)
	binary.LittleEndian.PutUint16(data[18:20], machine)
	binary.LittleEndian.PutUint32(data[20:24], 1)
	binary.LittleEndian.PutUint16(data[52:54], 64)
	binary.LittleEndian.PutUint16(data[54:56], 56)
	binary.LittleEndian.PutUint16(data[58:60], 64)
	return data
}

func readFixtureAPKMember(apkPath, memberName string) ([]byte, error) {
	archive, err := zip.OpenReader(apkPath)
	if err != nil {
		return nil, err
	}
	defer archive.Close()
	for _, member := range archive.File {
		if member.Name != memberName {
			continue
		}
		file, err := member.Open()
		if err != nil {
			return nil, err
		}
		data, readErr := io.ReadAll(file)
		closeErr := file.Close()
		if readErr != nil {
			return nil, readErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		return data, nil
	}
	return nil, os.ErrNotExist
}

func hasSplitInspectionStage(root string) bool {
	entries, err := os.ReadDir(root)
	if err != nil {
		return true
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "split-inspect-") {
			return true
		}
	}
	return false
}
func removeSplitInspectionStages(t *testing.T, root string) {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "split-inspect-") {
			if err := os.RemoveAll(filepath.Join(root, entry.Name())); err != nil {
				t.Fatal(err)
			}
		}
	}
}
