package ingest

import (
	"archive/zip"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/jobs"
)

func testInspector(t *testing.T) Inspector {
	t.Helper()
	return Inspector{Options: Options{ScratchDir: t.TempDir()}}
}

func makeZip(t *testing.T, entries map[string][]byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "artifact.bin")
	f, e := os.Create(p)
	if e != nil {
		t.Fatal(e)
	}
	z := zip.NewWriter(f)
	for n, b := range entries {
		w, e := z.Create(n)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = w.Write(b); e != nil {
			t.Fatal(e)
		}
	}
	if e = z.Close(); e != nil {
		t.Fatal(e)
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	return p
}
func TestRejectsHostileArchiveBeforeInspection(t *testing.T) {
	for _, name := range []string{"../escape", "/absolute", "C:/drive", "A:", "./A:", "./a:/file", "a\\..\\b"} {
		t.Run(name, func(t *testing.T) {
			p := makeZip(t, map[string][]byte{name: []byte("x"), "AndroidManifest.xml": []byte("x")})
			_, e := testInspector(t).Inspect(context.Background(), p)
			if e == nil || !strings.Contains(e.Error(), "unsafe") && !strings.Contains(e.Error(), "traversal") {
				t.Fatalf("expected path rejection, got %v", e)
			}
		})
	}
}
func TestRejectsCaseFoldDuplicate(t *testing.T) {
	p := makeZip(t, map[string][]byte{"AndroidManifest.xml": []byte("x"), "androidmanifest.xml": []byte("y")})
	_, e := testInspector(t).Inspect(context.Background(), p)
	if e == nil || !strings.Contains(e.Error(), "duplicate") {
		t.Fatalf("got %v", e)
	}
}
func TestResourceCaseTwinsAreExtractedApart(t *testing.T) {
	files := map[string]string{
		"res/9N.xml": "upper", "res/9n.xml": "lower",
		"res/Ab/one.xml": "one", "res/ab/two.xml": "two",
	}
	content := map[string][]byte{}
	for name, body := range files {
		content[name] = []byte(body)
	}
	zr, err := zip.OpenReader(makeZip(t, content))
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	members, err := validateZip(zr.File)
	if err != nil || len(members) != len(files) {
		t.Fatalf("members = %d, %v", len(members), err)
	}
	scratch := t.TempDir()
	if err := extractValidated(members, scratch); err != nil {
		t.Fatal(err)
	}
	twins := 0
	for _, m := range members {
		if m.stored != "" {
			twins++
		}
		got, err := os.ReadFile(filepath.Join(scratch, filepath.FromSlash(m.diskPath())))
		if err != nil || string(got) != files[m.name] {
			t.Errorf("%s holds %q, %v", m.name, got, err)
		}
	}
	if twins != 2 {
		t.Errorf("%d members stored apart, want 2", twins)
	}
}

func TestOtherDuplicatesStayRejected(t *testing.T) {
	for _, names := range [][]string{
		{"res/a.xml", "res/a.xml"},
		{"res/a.xml", "res/A.xml", "res/A.xml"},
		{"res/a.xml", "res//a.xml"},
		{"res/a.xml", "Res/a.xml"},
		{"Res/a.xml", "res/a.xml"},
		{"classes.dex", "Classes.dex"},
		{"lib/arm64-v8a/libapp.so", "lib/arm64-v8a/libApp.so"},
		{"assets/a", "assets/A"},
	} {
		var files []*zip.File
		for _, name := range names {
			files = append(files, &zip.File{FileHeader: zip.FileHeader{Name: name}})
		}
		if _, err := validateZip(files); err == nil || !strings.Contains(err.Error(), "duplicate") {
			t.Errorf("%q gave %v", names, err)
		}
	}
}

func TestRequiredToolIsStructured(t *testing.T) {
	p := makeZip(t, map[string][]byte{"AndroidManifest.xml": []byte("x")})
	_, e := testInspector(t).Inspect(context.Background(), p)
	if RequiredTool(e) != "apksigner" {
		t.Fatalf("required tool = %q, err=%v", RequiredTool(e), e)
	}
}
func TestRejectsMalformedMachO(t *testing.T) {
	_, e := inspectMachO("Payload/App.app/App", []byte{0xcf, 0xfa, 0xed, 0xfe, 1, 2, 3, 4})
	if e == nil {
		t.Fatal("expected malformed Mach-O rejection")
	}
}
func TestRejectsInvalidPlist(t *testing.T) {
	var out Inspection
	if e := decodeIOS(&out, []byte("not plist")); e == nil {
		t.Fatal("expected plist parse error")
	}
}
func TestAndroidSignerOutputParser(t *testing.T) {
	if got := signerDigest("Verifies\nNumber of signers: 1\nSigner #1 certificate DN: CN=Fixture\nSigner #1 certificate SHA-256 digest: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nSigner #1 certificate SHA-1 digest: deadbeef\nSigner #1 public key SHA-256 digest: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\nSigner #1 public key algorithm: RSA\n"); got != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("digest = %q", got)
	}
}

func TestSignerDigestRequiresOneUnambiguousWellFormedSigner(t *testing.T) {
	for _, output := range []string{
		"Signer #1 certificate SHA-256 digest: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nSigner #2 certificate SHA-256 digest: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\nNumber of signers: 2\n",
		"Number of signers: 2\nSigner #1 certificate SHA-256 digest: aaaa\n",
		"Number of signers: 1\nSigner #1 certificate SHA-256 digest: not-a-sha256\n",
		"Number of signers: 1\nSigner #1 certificate SHA-256 digest: aaaa\nSigner #1 certificate SHA-256 digest: aaaa\n",
		"Signer #1 certificate SHA-256 digest: aaaa\n",
	} {
		if got := signerDigest(output); got != "" {
			t.Errorf("signerDigest(%q) = %q, want unavailable", output, got)
		}
	}
}

func TestCodeIdentityDoesNotTreatAdhocOrAuthorityAsVerifiedIdentity(t *testing.T) {
	for _, output := range []string{
		"TeamIdentifier=not set\nAuthority=Apple Development: Example\n",
		"Authority=Apple Development: Example\n",
		"",
	} {
		if got := parseCodeIdentity(output); got != "" {
			t.Errorf("parseCodeIdentity(%q) = %q, want unavailable", output, got)
		}
	}
}

func TestIOSAppPlistRootMatchesOnlyMainPayloadApp(t *testing.T) {
	for _, path := range []string{
		"Payload/Runner.app/Watch/Watch.app/Info.plist",
		"Payload/Runner.app/AppClips/Clip.app/Info.plist",
		"Payload/Runner.app/PlugIns/Share.appex/Info.plist",
	} {
		if got, ok := iosAppPlistRoot(path); ok {
			t.Errorf("iosAppPlistRoot(%q) = %q, true; nested bundle must not be main root", path, got)
		}
	}
}
func TestRejectsMalformedMachOContainer(t *testing.T) {
	if !isMachO([]byte{0xcf, 0xfa, 0xed, 0xfe}) {
		t.Fatal("expected Mach-O magic recognition")
	}
	_, e := inspectMachO("bad", []byte{0xcf, 0xfa, 0xed, 0xfe})
	if e == nil {
		t.Fatal("malformed Mach-O accepted")
	}
}
func TestMachOEncryptionLoadUsesRawCommand(t *testing.T) {
	b := make([]byte, 28+20+4)
	copy(b, []byte{0xce, 0xfa, 0xed, 0xfe})
	binary.LittleEndian.PutUint32(b[4:8], 12)
	binary.LittleEndian.PutUint32(b[12:16], 2)
	binary.LittleEndian.PutUint32(b[16:20], 1)
	binary.LittleEndian.PutUint32(b[20:24], 20)
	binary.LittleEndian.PutUint32(b[28:32], 0x21)
	binary.LittleEndian.PutUint32(b[32:36], 20)
	binary.LittleEndian.PutUint32(b[36:40], 48)
	binary.LittleEndian.PutUint32(b[40:44], 4)
	binary.LittleEndian.PutUint32(b[44:48], 1)
	got, err := inspectMachO("encrypted", b)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Encrypted || len(got.EncryptionInfo) != 1 {
		t.Fatalf("encryption metadata = %#v", got)
	}
}

func TestMachOBoundsRejectSymbolOverflowAndFatCount(t *testing.T) {
	thin := make([]byte, 28+24)
	copy(thin, []byte{0xce, 0xfa, 0xed, 0xfe})
	binary.LittleEndian.PutUint32(thin[16:20], 1)
	binary.LittleEndian.PutUint32(thin[20:24], 24)
	binary.LittleEndian.PutUint32(thin[28:32], 2)
	binary.LittleEndian.PutUint32(thin[32:36], 24)
	binary.LittleEndian.PutUint32(thin[36:40], 0xfffffff0)
	binary.LittleEndian.PutUint32(thin[40:44], 0xffffffff)
	if err := validateMachOContainer(thin); err == nil {
		t.Fatal("accepted out-of-range symbol table")
	}
	fat := make([]byte, 8)
	copy(fat, []byte{0xca, 0xfe, 0xba, 0xbe})
	binary.BigEndian.PutUint32(fat[4:8], machMaxFatArchitectures+1)
	if err := validateMachOContainer(fat); err == nil {
		t.Fatal("accepted excessive fat-architecture count")
	}
}
func TestIOSAppPlistRootExcludesFrameworkAndExtension(t *testing.T) {
	cases := []struct {
		path string
		want string
		ok   bool
	}{
		{"Payload/Runner.app/Info.plist", "Payload/Runner.app/", true},
		{"Payload/Runner.app/Frameworks/Flutter.framework/Info.plist", "", false},
		{"Payload/Runner.app/PlugIns/Share.appex/Info.plist", "", false},
	}
	for _, tc := range cases {
		got, ok := iosAppPlistRoot(tc.path)
		if got != tc.want || ok != tc.ok {
			t.Errorf("iosAppPlistRoot(%q) = %q, %v; want %q, %v", tc.path, got, ok, tc.want, tc.ok)
		}
	}
}

func TestMultipleMainAppRootsAreAmbiguous(t *testing.T) {
	p := makeZip(t, map[string][]byte{
		"Payload/One.app/Info.plist": []byte("one"),
		"Payload/Two.app/Info.plist": []byte("two"),
	})
	_, err := testInspector(t).Inspect(context.Background(), p)
	if err == nil || !strings.Contains(err.Error(), "ambiguous app roots") {
		t.Fatalf("expected ambiguous app-root error, got %v", err)
	}
}

func TestIPAFrameworkAndExtensionPlistsAreNotMainRoots(t *testing.T) {
	plist := []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.example.fixture</string><key>CFBundleVersion</key><string>1</string><key>CFBundleShortVersionString</key><string>1.0</string><key>CFBundleExecutable</key><string>Runner</string></dict></plist>`)
	p := makeZip(t, map[string][]byte{
		"Payload/Runner.app/Info.plist":                              plist,
		"Payload/Runner.app/Frameworks/Flutter.framework/Info.plist": plist,
		"Payload/Runner.app/PlugIns/Share.appex/Info.plist":          plist,
	})
	_, err := testInspector(t).Inspect(context.Background(), p)
	if err != nil && strings.Contains(err.Error(), "ambiguous app roots") {
		t.Fatalf("framework/extension plist incorrectly treated as app root: %v", err)
	}
}
func TestAPKClassResourceWithFatMachOMagicIsNotParsedAsCodeImage(t *testing.T) {
	p := makeZip(t, map[string][]byte{
		"AndroidManifest.xml":      []byte("manifest"),
		"assets/DebugProbesKt.bin": {0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 1},
	})
	inspector := testInspector(t)
	inspector.Options.APKSignerPath = filepath.Join(inspector.Options.ScratchDir, "apksigner")
	inspector.Options.AAPTPath = filepath.Join(inspector.Options.ScratchDir, "aapt")
	inspector.Options.Runner = func(_ context.Context, spec jobs.ProcessSpec) (jobs.ProcessResult, error) {
		if strings.Contains(strings.Join(spec.Args, " "), "print-certs") {
			return jobs.ProcessResult{
				ExitCode: 0,
				Stdout:   []byte("Verifies\nVerified using v1 scheme (JAR signing): false\nVerified using v2 scheme (APK Signature Scheme v2): true\nVerified using v3 scheme (APK Signature Scheme v3): false\nVerified using v3.1 scheme (APK Signature Scheme v3.1): false\nVerified using v4 scheme (APK Signature Scheme v4): false\nVerified for SourceStamp: false\nNumber of signers: 1\nSigner #1 certificate DN: C=US, O=Android, CN=Android Debug\nSigner #1 certificate SHA-256 digest: ce7c661414450ab8af17dbd33860987c8c1ea749701cf58772407410e069be9e\nSigner #1 certificate SHA-1 digest: c75265b4ab8b47014c17f06d16711ca55549fc26\nSigner #1 certificate MD5 digest: 0f87b460f453a2fc91dcf08290d853f3\nSigner #1 key algorithm: RSA\nSigner #1 key size (bits): 2048\nSigner #1 public key SHA-256 digest: d373fcea1ce8bf08925b467b0f131ce1bce4b4184cba6ff7657de5850fbcfb71\nSigner #1 public key SHA-1 digest: fbea01d687c64bbdc966d969c5040d23da74086f\nSigner #1 public key MD5 digest: 7628912c252777563e74962467379844\n"),
			}, nil
		}
		return jobs.ProcessResult{ExitCode: 0, Stdout: []byte(`  E: manifest (line=2)
    A: package="com.example.app" (Raw: "com.example.app")
`)}, nil
	}
	got, err := inspector.Inspect(context.Background(), p)
	if err != nil {
		t.Fatalf("valid APK with class resource was rejected: %v", err)
	}
	if len(got.CodeImages) != 0 {
		t.Fatalf("Android resource was treated as Mach-O code: %#v", got.CodeImages)
	}
}
func TestInspectRejectsInvalidRootAPKNativeLibraries(t *testing.T) {
	validELF := make([]byte, 64)
	copy(validELF, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	binary.LittleEndian.PutUint16(validELF[16:18], 3)
	binary.LittleEndian.PutUint16(validELF[18:20], 183)
	binary.LittleEndian.PutUint32(validELF[20:24], 1)
	binary.LittleEndian.PutUint16(validELF[52:54], 64)
	binary.LittleEndian.PutUint16(validELF[54:56], 56)
	binary.LittleEndian.PutUint16(validELF[58:60], 64)

	for _, tc := range []struct {
		name string
		path string
		data []byte
	}{
		{name: "ELF machine mismatches ABI directory", path: "lib/arm64-v8a/libwrong.so", data: func() []byte {
			wrong := append([]byte(nil), validELF...)
			binary.LittleEndian.PutUint16(wrong[18:20], 62)
			return wrong
		}()},
		{name: "unsupported ABI directory", path: "lib/arm64/libwrong.so", data: validELF},
		{name: "truncated ELF", path: "lib/arm64-v8a/libtruncated.so", data: validELF[:20]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := makeZip(t, map[string][]byte{
				"AndroidManifest.xml": []byte("manifest"),
				tc.path:               tc.data,
			})
			if _, err := testInspector(t).Inspect(context.Background(), path); err == nil {
				t.Fatal("invalid root APK native library was accepted")
			}
		})
	}
}
func TestAndroidManifestUsesAAPTXMLTree(t *testing.T) {
	output := `N: android=http://schemas.android.com/apk/res/android
  E: manifest (line=2)
    A: android:versionCode(0x0101021b)=(type 0x10)0x1
    A: android:versionName(0x0101021c)="1.0" (Raw: "1.0")
    A: android:compileSdkVersion(0x01010572)=(type 0x10)0x24
    A: android:compileSdkVersionCodename(0x01010573)="16" (Raw: "16")
    A: package="com.mekari.mobile_hardening_kit.sample.lab" (Raw: "com.mekari.mobile_hardening_kit.sample.lab")
    A: platformBuildVersionCode=(type 0x10)0x24
    A: platformBuildVersionName=(type 0x10)0x10
    E: uses-sdk (line=7)
      A: android:minSdkVersion(0x0101020c)=(type 0x10)0x18
      A: android:targetSdkVersion(0x01010270)=(type 0x10)0x24
    E: uses-permission (line=11)
      A: android:name(0x01010003)="android.permission.DETECT_SCREEN_CAPTURE" (Raw: "android.permission.DETECT_SCREEN_CAPTURE")
    E: uses-permission (line=12)
      A: android:name(0x01010003)="android.permission.DETECT_SCREEN_RECORDING" (Raw: "android.permission.DETECT_SCREEN_RECORDING")
    E: queries (line=14)
      E: package (line=15)
        A: android:name(0x01010003)="com.topjohnwu.magisk" (Raw: "com.topjohnwu.magisk")
      E: package (line=16)
        A: android:name(0x01010003)="me.weishu.kernelsu" (Raw: "me.weishu.kernelsu")
      E: package (line=17)
        A: android:name(0x01010003)="me.bmax.apatch" (Raw: "me.bmax.apatch")
    E: application (line=20)
      A: android:theme(0x01010000)=@0x01030241
      A: android:label(0x01010001)="MHK Owned Integrity Lab" (Raw: "MHK Owned Integrity Lab")
      A: android:icon(0x01010002)=@0x01080093
      A: android:debuggable(0x0101000f)=(type 0x12)0xffffffff
      A: android:extractNativeLibs(0x010104ea)=(type 0x12)0x0
      E: activity (line=26)
        A: android:name(0x01010003)="com.mekari.mobile_hardening_kit.sample.lab.LabActivity" (Raw: "com.mekari.mobile_hardening_kit.sample.lab.LabActivity")
        A: android:exported(0x01010010)=(type 0x12)0xffffffff
        A: android:launchMode(0x0101001d)=(type 0x10)0x1
        E: intent-filter (line=30)
          E: action (line=31)
            A: android:name(0x01010003)="android.intent.action.MAIN" (Raw: "android.intent.action.MAIN")
          E: category (line=33)
            A: android:name(0x01010003)="android.intent.category.LAUNCHER" (Raw: "android.intent.category.LAUNCHER")
`
	var out Inspection
	args := []string(nil)
	i := Inspector{Options: Options{
		ScratchDir: t.TempDir(),
		AAPTPath:   filepath.Join(t.TempDir(), "aapt"),
		Runner: func(_ context.Context, spec jobs.ProcessSpec) (jobs.ProcessResult, error) {
			args = spec.Args
			return jobs.ProcessResult{ExitCode: 0, Stdout: []byte(output)}, nil
		},
	}}
	if err := i.androidManifest(context.Background(), "/tmp/fixture.apk", &out); err != nil {
		t.Fatalf("parse valid XML-tree manifest: %v", err)
	}
	if strings.Join(args, " ") != "dump xmltree /tmp/fixture.apk AndroidManifest.xml" {
		t.Fatalf("aapt args = %q", args)
	}
	if out.Identity.AppID != "com.mekari.mobile_hardening_kit.sample.lab" || out.Identity.Version != "1.0" || out.Identity.Build != "1" {
		t.Fatalf("identity = %#v", out.Identity)
	}
	if out.Android == nil || out.Android.MinSDK != 24 || out.Android.TargetSDK != 36 || !out.Android.Debuggable {
		t.Fatalf("android metadata = %#v", out.Android)
	}
}

func TestAndroidManifestTreeRejectsMalformedAndMissingRoot(t *testing.T) {
	for _, output := range []string{
		"not an aapt xmltree",
		`N: android=http://schemas.android.com/apk/res/android
  E: application (line=1)
    A: package="com.example.fake" (Raw: "com.example.fake")
`,
	} {
		var out Inspection
		i := Inspector{Options: Options{
			ScratchDir: t.TempDir(),
			AAPTPath:   filepath.Join(t.TempDir(), "aapt"),
			Runner: func(_ context.Context, _ jobs.ProcessSpec) (jobs.ProcessResult, error) {
				return jobs.ProcessResult{ExitCode: 0, Stdout: []byte(output)}, nil
			},
		}}
		if err := i.androidManifest(context.Background(), "/tmp/fixture.apk", &out); err == nil {
			t.Errorf("accepted malformed or missing-root XML tree %q", output)
		}
	}
}

func TestAndroidManifestTreeIgnoresNestedTypedAttributesAndUnresolvedVersion(t *testing.T) {
	output := `N: android=http://schemas.android.com/apk/res/android
  E: manifest (line=2)
    A: package="com.example.fixture" (Raw: "com.example.fixture")
    A: android:versionName(0x0101021c)=@0x7f120001
    E: application (line=3)
      E: activity (line=4)
        A: android:minSdkVersion(0x0101020c)=(type 0x10)0x1
        A: android:debuggable(0x0101000f)=(type 0x12)0xffffffff
`
	var out Inspection
	i := Inspector{Options: Options{
		ScratchDir: t.TempDir(),
		AAPTPath:   filepath.Join(t.TempDir(), "aapt"),
		Runner: func(_ context.Context, _ jobs.ProcessSpec) (jobs.ProcessResult, error) {
			return jobs.ProcessResult{ExitCode: 0, Stdout: []byte(output)}, nil
		},
	}}
	if err := i.androidManifest(context.Background(), "/tmp/fixture.apk", &out); err != nil {
		t.Fatalf("parse manifest tree: %v", err)
	}
	if out.Identity.Version != "" || out.Android == nil || out.Android.MinSDK != 0 || out.Android.Debuggable {
		t.Fatalf("nested or unresolved values were inferred: identity=%#v android=%#v", out.Identity, out.Android)
	}
	if len(out.Limitations) == 0 {
		t.Fatal("unresolved versionName was not reported as a limitation")
	}
}
func TestAndroidManifestTreeRejectsInjectedAndDuplicateCriticalValues(t *testing.T) {
	for _, output := range []string{
		`  E: manifest (line=2)
    A: package="com.example.fixture" (Raw: "com.example.fixture")
    A: android:versionName(0x0101021c)="1.0\n  E: manifest (line=1)" (Raw: "1.0")
`,
		`  E: manifest (line=2)
    A: package="com.example.fixture" (Raw: "com.example.fixture")
    A: package="com.attacker.fixture" (Raw: "com.attacker.fixture")
`,
		`  E: manifest (line=2)
    A: package="com.example.fixture" (Raw: "com.example.fixture")
    A: android:versionCode(0x0101021b)=(type 0x12)0x1
`,
	} {
		var out Inspection
		if err := parseAndroidManifestTree(output, &out); err == nil {
			t.Errorf("accepted hostile or malformed critical manifest values: %q", output)
		}
	}
}
func TestAndroidManifestRejectsNonzeroAAPTXMLTreeOutput(t *testing.T) {
	var out Inspection
	i := Inspector{Options: Options{
		ScratchDir: t.TempDir(),
		AAPTPath:   filepath.Join(t.TempDir(), "aapt"),
		Runner: func(_ context.Context, _ jobs.ProcessSpec) (jobs.ProcessResult, error) {
			return jobs.ProcessResult{
				ExitCode: 1,
				Stdout:   []byte("  E: manifest (line=2)\n    A: package=\"com.example.fixture\" (Raw: \"com.example.fixture\")\n"),
			}, nil
		},
	}}
	if err := i.androidManifest(context.Background(), "/tmp/fixture.apk", &out); err == nil {
		t.Fatal("accepted manifest output from failed aapt process")
	}
}
func TestAndroidManifestMetadataUpdatePreservesSplitAndModule(t *testing.T) {
	out := Inspection{Android: &AndroidMetadata{Split: "config.arm64_v8a", Module: "feature_chat"}}
	output := `  E: manifest (line=2)
    A: package="com.example.fixture" (Raw: "com.example.fixture")
`
	if err := parseAndroidManifestTree(output, &out); err != nil {
		t.Fatal(err)
	}
	if out.Android == nil || out.Android.Split != "config.arm64_v8a" || out.Android.Module != "feature_chat" {
		t.Fatalf("existing split/module metadata was lost: %#v", out.Android)
	}
}
func TestAndroidSplitManifestMetadataDistinguishesBaseAndConfig(t *testing.T) {
	base := `  E: manifest (line=2)
    A: android:versionCode(0x0101021b)=(type 0x10)0x1
    A: package="com.mekari.mobile_hardening_kit_example.lab" (Raw: "com.mekari.mobile_hardening_kit_example.lab")
    E: uses-sdk (line=7)
      A: android:minSdkVersion(0x0101020c)=(type 0x10)0x20
      A: android:targetSdkVersion(0x01010270)=(type 0x10)0x24
    E: application (line=42)
      A: android:debuggable(0x0101000f)=(type 0x12)0xffffffff
`
	config := `  E: manifest (line=0)
    A: android:versionCode(0x0101021b)=(type 0x10)0x1
    A: package="com.mekari.mobile_hardening_kit_example.lab" (Raw: "com.mekari.mobile_hardening_kit_example.lab")
    A: split="config.arm64_v8a" (Raw: "config.arm64_v8a")
    E: application (line=0)
      A: android:hasCode(0x0101000c)=(type 0x12)0x0
    E: uses-sdk (line=0)
      A: android:minSdkVersion(0x0101020c)=(type 0x10)0x20
`
	var baseInfo, configInfo Inspection
	if err := parseAndroidManifestTree(base, &baseInfo); err != nil {
		t.Fatal(err)
	}
	configInfo.Android = &AndroidMetadata{Module: "base"}
	if err := parseAndroidManifestTree(config, &configInfo); err != nil {
		t.Fatal(err)
	}
	if baseInfo.Android.Split != "" || !baseInfo.Android.hasTargetSDK || !baseInfo.Android.hasDebuggable {
		t.Fatalf("base manifest metadata = %#v", baseInfo.Android)
	}
	if configInfo.Android.Split != "config.arm64_v8a" || configInfo.Android.Module != "base" ||
		!configInfo.Android.hasMinSDK || configInfo.Android.hasTargetSDK || configInfo.Android.hasDebuggable {
		t.Fatalf("config manifest metadata = %#v", configInfo.Android)
	}
}

func TestAndroidManifestTreeRejectsDuplicateAndMalformedSplitIDs(t *testing.T) {
	for _, output := range []string{
		`  E: manifest (line=0)
    A: package="com.example.fixture" (Raw: "com.example.fixture")
    A: split="config.arm64_v8a" (Raw: "config.arm64_v8a")
    A: split="config.x86_64" (Raw: "config.x86_64")
`,
		`  E: manifest (line=0)
    A: package="com.example.fixture" (Raw: "com.example.fixture")
    A: split="config/arm64_v8a" (Raw: "config/arm64_v8a")
`,
	} {
		var out Inspection
		if err := parseAndroidManifestTree(output, &out); err == nil {
			t.Errorf("accepted duplicate or malformed split metadata: %q", output)
		}
	}
}
func TestSplitMetadataInheritsAndPrefersBaseGlobalValues(t *testing.T) {
	base := &AndroidMetadata{
		MinSDK: 32, TargetSDK: 36, Debuggable: true, Module: "base",
		hasMinSDK: true, hasTargetSDK: true, hasDebuggable: true,
	}
	config := &AndroidMetadata{
		MinSDK: 32, Split: "config.arm64_v8a",
		hasMinSDK: true, hasManifestSplit: true,
	}
	if err := mergeSplitAndroidMetadata(&base, config); err != nil {
		t.Fatal(err)
	}
	if base.MinSDK != 32 || base.TargetSDK != 36 || !base.Debuggable ||
		base.Split != "config.arm64_v8a" || base.Module != "base" {
		t.Fatalf("merged config metadata = %#v", base)
	}
	configFirst := &AndroidMetadata{
		MinSDK: 18, TargetSDK: 0, Debuggable: false, Split: "config.arm64_v8a",
		hasMinSDK: true, hasTargetSDK: true, hasDebuggable: true, hasManifestSplit: true,
	}
	baseInfo := &AndroidMetadata{
		MinSDK: 32, TargetSDK: 36, Debuggable: true, Module: "base",
		hasMinSDK: true, hasTargetSDK: true, hasDebuggable: true,
	}
	if err := mergeSplitAndroidMetadata(&configFirst, baseInfo); err != nil {
		t.Fatal(err)
	}
	if configFirst.MinSDK != 32 || configFirst.TargetSDK != 36 || !configFirst.Debuggable ||
		configFirst.Split != "config.arm64_v8a" || configFirst.Module != "base" {
		t.Fatalf("base global metadata did not win: %#v", configFirst)
	}
}
func TestInspectFatMachOUsesCanonicalSliceArchitecture(t *testing.T) {
	thin := make([]byte, 32)
	copy(thin, []byte{0xcf, 0xfa, 0xed, 0xfe})
	binary.LittleEndian.PutUint32(thin[4:8], 0x0100000c)
	binary.LittleEndian.PutUint32(thin[8:12], 0)
	fat := make([]byte, 28+len(thin))
	copy(fat, []byte{0xca, 0xfe, 0xba, 0xbe})
	binary.BigEndian.PutUint32(fat[4:8], 1)
	binary.BigEndian.PutUint32(fat[8:12], 0x0100000c)
	binary.BigEndian.PutUint32(fat[12:16], 0)
	binary.BigEndian.PutUint32(fat[16:20], 28)
	binary.BigEndian.PutUint32(fat[20:24], uint32(len(thin)))
	copy(fat[28:], thin)

	image, err := inspectMachO("Payload/App.app/App", fat)
	if err != nil {
		t.Fatal(err)
	}
	if len(image.Architectures) != 1 || image.Architectures[0] != "arm64" {
		t.Fatalf("fat image architectures = %#v, want [arm64]", image.Architectures)
	}
}

func TestInspectMachOArchitecturePreservesArm64eAndRejectsUnknownCPU(t *testing.T) {
	for _, tc := range []struct {
		name string
		cpu  uint32
		sub  uint32
		want string
		bad  bool
	}{
		{name: "arm64e", cpu: 0x0100000c, sub: 2, want: "arm64e"},
		{name: "unknown CPU", cpu: 0x12345678, bad: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := make([]byte, 32)
			copy(b, []byte{0xcf, 0xfa, 0xed, 0xfe})
			binary.LittleEndian.PutUint32(b[4:8], tc.cpu)
			binary.LittleEndian.PutUint32(b[8:12], tc.sub)
			image, err := inspectMachO("Payload/App.app/App", b)
			if tc.bad {
				if err == nil {
					t.Fatalf("unknown CPU accepted with architectures %#v", image.Architectures)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(image.Architectures) != 1 || image.Architectures[0] != tc.want {
				t.Fatalf("architectures = %#v, want [%s]", image.Architectures, tc.want)
			}
		})
	}
}
func TestAndroidManifestTreeDerivesFeatureAndConfigModules(t *testing.T) {
	feature := `  E: manifest (line=0)
    A: package="com.example.fixture" (Raw: "com.example.fixture")
    A: split="feature_chat" (Raw: "feature_chat")
    A: android:isFeatureSplit(0x0101055b)=(type 0x12)0xffffffff
`
	var featureInfo Inspection
	if err := parseAndroidManifestTree(feature, &featureInfo); err != nil {
		t.Fatal(err)
	}
	if featureInfo.Android.Module != "feature_chat" {
		t.Fatalf("feature module = %q", featureInfo.Android.Module)
	}
	config := `  E: manifest (line=0)
    A: package="com.example.fixture" (Raw: "com.example.fixture")
    A: split="config.feature_chat.arm64" (Raw: "config.feature_chat.arm64")
    A: android:configForSplit(0x0101055c)="feature_chat" (Raw: "feature_chat")
`
	var configInfo Inspection
	if err := parseAndroidManifestTree(config, &configInfo); err != nil {
		t.Fatal(err)
	}
	if configInfo.Android.Module != "feature_chat" {
		t.Fatalf("config module = %q", configInfo.Android.Module)
	}
}
func TestNestedLibraryExpansionBudgetsFailClosed(t *testing.T) {
	archivePath := makeZip(t, map[string][]byte{"lib/arm64-v8a/libfixture.so": []byte("x")})
	archive, err := zip.OpenReader(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	members, err := validateZip(archive.File)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		budget nestedBudget
	}{
		{name: "count", budget: nestedBudget{files: MaxFiles}},
		{name: "expanded bytes", budget: nestedBudget{bytes: MaxExpandedBytes}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out Inspection
			err := materializeNestedLibraries(
				context.Background(), t.TempDir(), "splits/base.apk", strings.Repeat("a", 64),
				"", "base", members, &tc.budget, &out,
			)
			if err == nil || !strings.Contains(err.Error(), "budget exceeded") {
				t.Fatalf("over-budget nested library accepted: %v", err)
			}
			if len(out.NestedFiles) != 0 {
				t.Fatalf("over-budget library entered inventory: %#v", out.NestedFiles)
			}
		})
	}
}
