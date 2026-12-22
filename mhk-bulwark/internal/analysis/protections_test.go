package analysis

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/axml"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/axml/axmltest"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/catalog"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/dex/dextest"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

var (
	protectionNow = time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	fixturePin    = pinStringMarker + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
)

const (
	pinnerClass   = "Lokhttp3/CertificatePinner;"
	pinnerBuilder = "Lokhttp3/CertificatePinner$Builder;"
	windowClass   = "Landroid/view/Window;"
)

func protectionRequest(t *testing.T, files map[string][]byte) Request {
	t.Helper()
	root := t.TempDir()
	if files["AndroidManifest.xml"] == nil {
		files["AndroidManifest.xml"] = []byte(`<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application/></manifest>`)
	}
	inspection := ingest.Inspection{Android: &ingest.AndroidMetadata{TargetSDK: 36}}
	for name, data := range files {
		full := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		inspection.Files = append(inspection.Files, ingest.File{Path: name, Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:])})
	}
	return Request{
		Artifact:   model.Artifact{Identity: model.ArtifactIdentity{ID: "protections", SHA256: strings.Repeat("a", 64), AppID: "com.example.app", Platform: model.Android}},
		Inspection: inspection, Root: root, SecretKey: bytes.Repeat([]byte{'k'}, 32), Now: protectionNow,
	}
}

func protectionsOf(t *testing.T, req Request) map[string]model.Protection {
	t.Helper()
	result, err := Analyze(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if err := result.Report.Validate(); err != nil {
		t.Fatal(err)
	}
	out := map[string]model.Protection{}
	for _, p := range result.Report.Protections {
		out[p.ID] = p
	}
	return out
}

func scanFiles(t *testing.T, files map[string][]byte) map[string]model.Protection {
	t.Helper()
	return protectionsOf(t, protectionRequest(t, files))
}

func scanClasses(t *testing.T, classes ...dextest.Class) map[string]model.Protection {
	t.Helper()
	return scanFiles(t, map[string][]byte{"classes.dex": dextest.Build(dextest.File{Classes: classes})})
}

func class(descriptor string, ops ...dextest.Op) dextest.Class {
	return dextest.Class{Descriptor: descriptor, Methods: [][]dextest.Op{append(ops, dextest.ReturnVoid())}}
}

func expect(t *testing.T, p model.Protection, state model.ProtectionState, owner, reason string) {
	t.Helper()
	if p.State != state || p.Owner != owner || !strings.Contains(p.Reason, reason) {
		t.Fatalf("%s = %s/%q %q, want %s/%q with %q; evidence %+v", p.ID, p.State, p.Owner, p.Reason, state, owner, reason, p.Evidence)
	}
}

func TestEveryProtectionIsUnknownWithAReasonWhenNothingIsFound(t *testing.T) {
	got := scanClasses(t, class("Lcom/example/app/Main;"))
	c, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, e := range c.Entries {
		if strings.HasPrefix(e.ID, "android.protection.") {
			listed[e.ID] = true
		}
	}
	if len(got) != 13 || len(listed) != 13 {
		t.Fatalf("inventory has %d entries, catalog %d", len(got), len(listed))
	}
	for id, p := range got {
		if !listed[id] {
			t.Errorf("%s is not in the catalog", id)
		}
		if p.State != model.ProtectionUnknown || p.Reason == "" || p.Owner != "" {
			t.Errorf("%s = %s/%q %q", id, p.State, p.Owner, p.Reason)
		}
	}
}

func TestIOSArtifactHasNoProtectionInventory(t *testing.T) {
	req := protectionRequest(t, map[string][]byte{"Info.plist": []byte("x")})
	req.Inspection.Android = nil
	req.Inspection.IOS = &ingest.IOSMetadata{BundleID: "com.example.app"}
	if got := protectionsOf(t, req); len(got) != 0 {
		t.Fatalf("protections = %+v", got)
	}
}

func TestOkHttpPinning(t *testing.T) {
	library := []dextest.Class{
		{Descriptor: pinnerClass},
		class(pinnerBuilder, dextest.Invoke(pinnerBuilder, "add", 0, 1, 2)),
	}
	add := func(value string) []dextest.Op {
		return []dextest.Op{dextest.ConstString(2, value), dextest.Invoke(pinnerBuilder, "add", 0, 1, 2)}
	}
	for _, tc := range []struct {
		name    string
		classes []dextest.Class
		state   model.ProtectionState
		owner   string
		reason  string
	}{
		{"library only", library, model.ProtectionPresent, ownerThirdParty, "ships it whether or not"},
		{"referenced but not defined", []dextest.Class{class("Lcom/other/X;", dextest.Invoke(pinnerClass, "check", 0))}, model.ProtectionUnknown, "", "no OkHttp"},
		{"app adds a literal", append(library, class("Lcom/example/net/Client;", add(fixturePin)...)), model.ProtectionConfigured, ownerApp, "app code calls"},
		{"app adds, literal elsewhere", append(library, class("Lcom/example/net/Client;", dextest.Invoke(pinnerBuilder, "add", 0, 1, 2)), class("La/b;", dextest.ConstString(0, fixturePin))), model.ProtectionConfigured, ownerApp, "app code calls"},
		{"app adds without a literal", append(library, class("Lcom/example/net/Client;", dextest.Invoke(pinnerBuilder, "add", 0, 1, 2))), model.ProtectionPresent, ownerApp, "no pin literal"},
		{"malformed literal", append(library, class("Lcom/example/net/Client;", add("sha256/AAAA")...)), model.ProtectionPresent, ownerApp, "no pin literal"},
		{"unattributed class adds a literal", append(library, class("Lsdk/vendor/Net;", add(fixturePin)...)), model.ProtectionConfigured, ownerUnknown, "only an SDK's traffic"},
		{"unattributed class, literal elsewhere", append(library, class("Lsdk/vendor/Net;", dextest.Invoke(pinnerBuilder, "add", 0, 1, 2)), class("La/b;", dextest.ConstString(0, fixturePin))), model.ProtectionPresent, ownerUnknown, "belong to an SDK"},
		{"known library adds a literal", append(library, class("Lcom/google/x/Net;", add(fixturePin)...)), model.ProtectionPresent, ownerThirdParty, "belong to an SDK"},
		{"literal without the class", []dextest.Class{class("La/b;", dextest.ConstString(0, fixturePin))}, model.ProtectionPresent, ownerUnknown, "may be renamed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := scanClasses(t, tc.classes...)[protectionOkHttpPinning]
			expect(t, p, tc.state, tc.owner, tc.reason)
			if text := fmt.Sprint(p); strings.Contains(text, strings.TrimPrefix(fixturePin, pinStringMarker)) {
				t.Fatalf("pin value leaked: %s", text)
			}
		})
	}
}

func TestMultidexAttributesCallsAcrossFiles(t *testing.T) {
	got := scanFiles(t, map[string][]byte{
		"classes.dex":        dextest.Build(dextest.File{Classes: []dextest.Class{{Descriptor: pinnerClass}}}),
		"classes2.dex":       dextest.Build(dextest.File{Classes: []dextest.Class{class("Lcom/example/Net;", dextest.ConstString(2, fixturePin), dextest.Invoke(pinnerBuilder, "add", 0, 1, 2))}}),
		"assets/classes.dex": []byte("ignored"),
	})
	p := got[protectionOkHttpPinning]
	expect(t, p, model.ProtectionConfigured, ownerApp, "app code calls")
	if p.Evidence[0].Location != "classes.dex" || p.Evidence[1].Location != "classes2.dex" {
		t.Fatalf("evidence = %+v", p.Evidence)
	}
	if strings.Contains(got[protectionRoot].Reason, "incomplete") {
		t.Fatalf("a DEX in assets affected coverage: %q", got[protectionRoot].Reason)
	}
}

func TestDamagedDEXMakesNegativesExplicit(t *testing.T) {
	good := dextest.Build(dextest.File{Classes: []dextest.Class{class("Lcom/example/A;")}})
	for name, bad := range map[string][]byte{"truncated": good[:len(good)-4], "corrupt": []byte("dex\n035\x00 garbage"), "empty": {}} {
		t.Run(name, func(t *testing.T) {
			req := protectionRequest(t, map[string][]byte{"classes.dex": good, "classes2.dex": bad})
			result, err := Analyze(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range result.Report.Protections {
				if p.ID == protectionRoot {
					expect(t, p, model.ProtectionUnknown, "", "DEX coverage is incomplete")
				}
			}
			if !strings.Contains(strings.Join(result.Report.Limitations, "\n"), "1 of 2 DEX file(s)") {
				t.Fatalf("limitations = %q", result.Report.Limitations)
			}
			if strings.Contains(strings.Join(result.Inventory.Limitations, "\n"), "DEX") {
				t.Fatal("a protection gap entered the baseline inventory")
			}
		})
	}
	got := scanFiles(t, map[string][]byte{})
	expect(t, got[protectionRoot], model.ProtectionUnknown, "", "no DEX file was available")
}

func TestPackerQualifiesDEXNegatives(t *testing.T) {
	got := scanFiles(t, map[string][]byte{
		"classes.dex":             dextest.Build(dextest.File{Classes: []dextest.Class{{Descriptor: "Lcom/stub/StubApp;"}}}),
		"assets/libjiagu.so":      []byte("x"),
		"lib/arm64-v8a/libapp.so": []byte("no markers"),
	})
	expect(t, got[protectionRASP], model.ProtectionPresent, ownerThirdParty, "Jiagu")
	expect(t, got[protectionPlayIntegrity], model.ProtectionUnknown, "", "may be encrypted or loaded at runtime")
}

func TestRootAndInstrumentationChecks(t *testing.T) {
	got := scanClasses(t, class("Lcom/scottyab/rootbeer/RootBeer;", dextest.ConstString(0, "com.topjohnwu.magisk")))
	expect(t, got[protectionRoot], model.ProtectionPresent, ownerThirdParty, "known root-detection library")

	got = scanClasses(t, class("Lcom/google/firebase/crashlytics/CommonUtils;", dextest.ConstString(0, "/system/xbin/su")))
	expect(t, got[protectionRoot], model.ProtectionPresent, ownerThirdParty, "crash-reporting SDK rather than an app protection")

	got = scanClasses(t, class("Lcom/example/Guard;", dextest.ConstString(0, "/system/xbin/su"), dextest.ConstString(0, "frida-server")))
	expect(t, got[protectionRoot], model.ProtectionPresent, ownerApp, "root-related paths")
	expect(t, got[protectionInstrumentation], model.ProtectionPresent, ownerApp, "instrumentation frameworks")
}

func TestPlayIntegrityAndKeystore(t *testing.T) {
	const manager = "Lcom/google/android/play/core/integrity/IntegrityManager;"
	request := dextest.Invoke(manager, "requestIntegrityToken", 0, 1)
	library := class(manager, request)
	got := scanClasses(t, library)
	expect(t, got[protectionPlayIntegrity], model.ProtectionPresent, ownerThirdParty, "no token request from outside")
	got = scanClasses(t, library, class("Lcom/google/firebase/appcheck/P;", request))
	expect(t, got[protectionPlayIntegrity], model.ProtectionPresent, ownerThirdParty, "SDK may be the caller")
	got = scanClasses(t, library, class("Lcom/example/Attest;", request))
	expect(t, got[protectionPlayIntegrity], model.ProtectionConfigured, ownerApp, "token request")

	spec := dextest.Invoke("Landroid/security/keystore/KeyGenParameterSpec$Builder;", "<init>", 0, 1, 2)
	got = scanClasses(t, class("Landroidx/security/crypto/MasterKeys;", dextest.ConstString(0, "AndroidKeyStore"), spec))
	expect(t, got[protectionKeystore], model.ProtectionPresent, ownerThirdParty, "library may be the user")
	expect(t, got[protectionStorage], model.ProtectionPresent, ownerThirdParty, "encrypted-storage library")
	got = scanClasses(t, class("Lcom/example/Keys;", dextest.ConstString(0, "AndroidKeyStore"), spec))
	expect(t, got[protectionKeystore], model.ProtectionConfigured, ownerApp, "KeyGenParameterSpec")
}

func TestScreenCaptureNeedsTheSecureConstantToReachTheWindow(t *testing.T) {
	addFlags := dextest.Invoke(windowClass, "addFlags", 0, 1)
	for _, tc := range []struct {
		name  string
		class string
		ops   []dextest.Op
		state model.ProtectionState
	}{
		{"addFlags", "Lcom/example/A;", []dextest.Op{dextest.Const16(1, 0x2000), addFlags}, model.ProtectionConfigured},
		{"combined flags", "Lcom/example/A;", []dextest.Op{dextest.Const16(1, 0x2080), addFlags}, model.ProtectionConfigured},
		{"setFlags", "Lcom/example/A;", []dextest.Op{dextest.Const16(1, 0x2000), dextest.Invoke(windowClass, "setFlags", 0, 1, 1)}, model.ProtectionConfigured},
		{"range call", "Lcom/example/A;", []dextest.Op{dextest.Const16(21, 0x2000), dextest.InvokeRange(windowClass, "addFlags", 20, 2)}, model.ProtectionConfigured},
		{"setFlags clears the bit", "Lcom/example/A;", []dextest.Op{dextest.Const16(1, 0), dextest.Const16(2, 0x2000), dextest.Invoke(windowClass, "setFlags", 0, 1, 2)}, model.ProtectionUnknown},
		{"clearFlags", "Lcom/example/A;", []dextest.Op{dextest.Const16(1, 0x2000), dextest.Invoke(windowClass, "clearFlags", 0, 1)}, model.ProtectionUnknown},
		{"other flag", "Lcom/example/A;", []dextest.Op{dextest.Const16(1, 0x80), addFlags}, model.ProtectionUnknown},
		{"register overwritten", "Lcom/example/A;", []dextest.Op{dextest.Const16(1, 0x2000), dextest.Raw(0x010a), addFlags}, model.ProtectionUnknown},
		{"constant before a branch", "Lcom/example/A;", []dextest.Op{dextest.Const16(1, 0x2000), dextest.Raw(0x0128), addFlags}, model.ProtectionUnknown},
		{"arithmetic between", "Lcom/example/A;", []dextest.Op{dextest.Const16(1, 0x2000), dextest.Raw(0x01d8, 0x0101), addFlags}, model.ProtectionUnknown},
		{"library code", "Landroidx/compose/ui/window/D;", []dextest.Op{dextest.Const16(1, 0x2000), addFlags}, model.ProtectionPresent},
		{"unattributed code", "La/b;", []dextest.Op{dextest.Const16(1, 0x2000), addFlags}, model.ProtectionPresent},
		{"recents only", "Lcom/example/A;", []dextest.Op{dextest.Invoke("Landroid/app/Activity;", "setRecentsScreenshotEnabled", 0, 1)}, model.ProtectionPresent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if p := scanClasses(t, class(tc.class, tc.ops...))[protectionScreen]; p.State != tc.state {
				t.Fatalf("state = %s, want %s: %+v", p.State, tc.state, p)
			}
		})
	}
}

func TestCodeShrinkingReportsMarkerAndRatio(t *testing.T) {
	marker := `~~R8{"compilation-mode":"release"}`
	var classes []dextest.Class
	for i := range 60 {
		name := fmt.Sprintf("Lcom/example/Screen%d;", i)
		if i < 30 {
			name = fmt.Sprintf("La/a%c$x;", 'a'+i%26)
		}
		classes = append(classes, dextest.Class{Descriptor: name})
	}
	p := scanFiles(t, map[string][]byte{"classes.dex": dextest.Build(dextest.File{Strings: []string{marker}, Classes: classes})})[protectionR8]
	expect(t, p, model.ProtectionPresent, ownerUnknown, "suggests renaming")
	if !strings.Contains(p.Evidence[1].Detail, "30 of 60 classes") {
		t.Fatalf("evidence = %+v", p.Evidence)
	}
	p = scanFiles(t, map[string][]byte{"classes.dex": dextest.Build(dextest.File{Strings: []string{marker}, Classes: classes[30:]})})[protectionR8]
	expect(t, p, model.ProtectionPresent, ownerUnknown, "too few classes")
	for i := range 40 {
		classes = append(classes, dextest.Class{Descriptor: fmt.Sprintf("Lcom/example/Model%d;", i)})
	}
	p = scanFiles(t, map[string][]byte{"classes.dex": dextest.Build(dextest.File{Strings: []string{marker}, Classes: classes[30:]})})[protectionR8]
	expect(t, p, model.ProtectionPresent, ownerUnknown, "few class names are shortened")
}

func TestClassNameRatioIgnoresLongAndGeneratedNames(t *testing.T) {
	var long, generated, renamed []dextest.Class
	for i := range 60 {
		long = append(long, dextest.Class{Descriptor: fmt.Sprintf("Lcom/example/p%d/EndpointURLs;", i)})
		generated = append(generated, dextest.Class{Descriptor: fmt.Sprintf("Lcom/example/p%d/R$id;", i)})
		renamed = append(renamed, dextest.Class{Descriptor: fmt.Sprintf("La/b%c%d;", 'a'+i%26, i%10)})
	}
	expect(t, scanClasses(t, long...)[protectionR8], model.ProtectionUnknown, "", "too few")
	expect(t, scanClasses(t, append(generated, long...)...)[protectionR8], model.ProtectionUnknown, "", "too few")
	expect(t, scanClasses(t, renamed...)[protectionR8], model.ProtectionPresent, ownerUnknown, "many class names are shortened")
}

func TestAppPackageStopsAtTheOwner(t *testing.T) {
	for id, want := range map[string]string{
		"com.example.app": "Lcom/example/", "co.id.example.app": "Lco/id/example/",
		"io.github.alice.notes": "Lio/github/alice/", "io.github": "", "single": "",
	} {
		if got := appClassPrefix(id); got != want {
			t.Errorf("appClassPrefix(%q) = %q, want %q", id, got, want)
		}
	}
}

func TestDartMarkers(t *testing.T) {
	const lib = "lib/arm64-v8a/libapp.so"
	got := scanFiles(t, map[string][]byte{lib: []byte("\x00package:http_certificate_pinning/x.dart\x00package:mobile_hardening_kit/a.dart\x00")})
	expect(t, got[protectionDartPinning], model.ProtectionPresent, ownerThirdParty, "known Dart pinning package")
	expect(t, got[protectionKit], model.ProtectionPresent, ownerThirdParty, "mobile_hardening_kit")
	expect(t, got[protectionDartObfuscation], model.ProtectionUnknown, "", "cannot be decided")
	if got[protectionKit].Layer != "dart" {
		t.Fatalf("layer = %q", got[protectionKit].Layer)
	}
	got = scanFiles(t, map[string][]byte{lib: []byte("x" + fixturePin + "\x00-----BEGIN CERTIFICATE-----\nMIIB")})
	expect(t, got[protectionDartPinning], model.ProtectionPresent, ownerUnknown, "embeds pin literals or certificates")
	got = scanFiles(t, map[string][]byte{lib: []byte("-----BEGIN CERTIFICATE-----\x00sha256/\x00")})
	expect(t, got[protectionDartPinning], model.ProtectionUnknown, "", "no known pinning package")
}

func TestDartNegativesNameTheBuildType(t *testing.T) {
	debug := scanFiles(t, map[string][]byte{"assets/flutter_assets/kernel_blob.bin": []byte("kernel")})
	release := scanFiles(t, map[string][]byte{"lib/arm64-v8a/libapp.so": []byte("no markers")})
	native := scanFiles(t, map[string][]byte{})
	expect(t, debug[protectionDartPinning], model.ProtectionUnknown, "", "Flutter debug build")
	expect(t, debug[protectionDartObfuscation], model.ProtectionUnknown, "", "Flutter debug build")
	expect(t, release[protectionDartPinning], model.ProtectionUnknown, "", "obfuscate Dart symbols drop package names")
	expect(t, native[protectionDartPinning], model.ProtectionUnknown, "", "there is no Dart code")
}

func pinSetXML(attributes, trailer string) string {
	return `<domain-config><domain includeSubdomains="true">api.example.com</domain><pin-set` + attributes + `><pin digest="SHA-256">` +
		strings.TrimPrefix(fixturePin, pinStringMarker) + `</pin></pin-set>` + trailer + `</domain-config>`
}

func TestNetworkSecurityConfigPinning(t *testing.T) {
	override := `<trust-anchors><certificates src="system" overridePins="true"/></trust-anchors>`
	debug := `<debug-overrides><trust-anchors><certificates src="user"/></trust-anchors></debug-overrides>`
	for _, tc := range []struct {
		name, body string
		debuggable bool
		state      model.ProtectionState
		reason     string
	}{
		{name: "valid", body: pinSetXML("", ""), state: model.ProtectionConfigured, reason: "1 domain"},
		{name: "future expiration", body: pinSetXML(` expiration="2027-01-01"`, ""), state: model.ProtectionConfigured, reason: "unexpired"},
		{name: "expired", body: pinSetXML(` expiration="2026-12-21"`, ""), state: model.ProtectionPresent, reason: "expired"},
		{name: "invalid expiration", body: pinSetXML(` expiration="21/12/2027"`, ""), state: model.ProtectionPresent, reason: "yyyy-MM-dd"},
		{name: "one of two expired", body: strings.Replace(pinSetXML(` expiration="2026-12-21"`, ""), "api.", "old.", 1) + pinSetXML("", ""), state: model.ProtectionConfigured, reason: "1 other"},
		{name: "single digit expiration fields", body: pinSetXML(` expiration="2027-1-1"`, ""), state: model.ProtectionConfigured, reason: "unexpired"},
		{name: "impossible expiration", body: pinSetXML(` expiration="2027-02-30"`, ""), state: model.ProtectionPresent, reason: "yyyy-MM-dd"},
		{name: "duplicate domain", body: `<domain-config><domain> API.example.com </domain></domain-config>` + pinSetXML("", ""), state: model.ProtectionPresent, reason: "a domain is listed more than once"},
		{name: "two pin-sets", body: pinSetXML("", `<pin-set/>`), state: model.ProtectionPresent, reason: "more than one pin-set"},
		{name: "two trust-anchors", body: pinSetXML("", `<trust-anchors/><trust-anchors/>`), state: model.ProtectionPresent, reason: "more than one trust-anchors"},
		{name: "two base-configs", body: `<base-config/><base-config/>` + pinSetXML("", ""), state: model.ProtectionPresent, reason: "more than one base-config"},
		{name: "nested config without a domain", body: pinSetXML("", `<domain-config/>`), state: model.ProtectionPresent, reason: "names no domain"},
		{name: "pin-set without a domain", body: `<domain-config><pin-set/></domain-config>`, state: model.ProtectionPresent, reason: "names no domain"},
		{name: "empty domain", body: pinSetXML("", `<domain/>`), state: model.ProtectionPresent, reason: "domain element is empty"},
		{name: "pin-set in base-config", body: `<base-config><pin-set/></base-config>`, state: model.ProtectionPresent, reason: "pin-set in base-config"},
		{name: "domain-config in debug-overrides", body: pinSetXML("", "") + `<debug-overrides><domain-config/></debug-overrides>`, state: model.ProtectionConfigured, reason: "unexpired"},
		{name: "domain-config in active debug-overrides", body: pinSetXML("", "") + `<debug-overrides><domain-config/></debug-overrides>`, debuggable: true, state: model.ProtectionPresent, reason: "domain-config in debug-overrides"},
		{name: "overridden", body: pinSetXML("", override), state: model.ProtectionPresent, reason: "overridePins"},
		{name: "overridden by base config", body: pinSetXML("", "") + `<base-config>` + override + `</base-config>`, state: model.ProtectionPresent, reason: "overridePins"},
		{name: "own anchors replace base override", body: `<base-config>` + override + `</base-config>` + pinSetXML("", `<trust-anchors><certificates src="system"/></trust-anchors>`), state: model.ProtectionConfigured, reason: "unexpired"},
		{name: "debug anchors in a release build", body: pinSetXML("", "") + debug, state: model.ProtectionConfigured, reason: "unexpired"},
		{name: "debug anchors in a debuggable build", body: pinSetXML("", "") + debug, debuggable: true, state: model.ProtectionPresent, reason: "overridePins"},
		{name: "only under debug-overrides", body: `<debug-overrides>` + pinSetXML("", "") + `</debug-overrides>`, state: model.ProtectionPresent, reason: "debug-overrides"},
		{name: "empty pin-set", body: `<domain-config><domain>example.com</domain><pin-set/></domain-config>`, state: model.ProtectionPresent, reason: "empty"},
		{name: "nested override", body: pinSetXML("", `<domain-config><domain>a.example.com</domain>`+override+`</domain-config>`), state: model.ProtectionConfigured, reason: "1 other"},
		{name: "wrong digest", body: `<domain-config><domain>example.com</domain><pin-set><pin digest="SHA-1">AAAA</pin></pin-set></domain-config>`, state: model.ProtectionPresent, reason: "not a SHA-256"},
		{name: "no pins", body: `<base-config cleartextTrafficPermitted="false"/>`, state: model.ProtectionUnknown, reason: "declares no pin-set"},
		{name: "malformed", body: `<domain-config>`, state: model.ProtectionUnknown, reason: "could not be decoded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := protectionRequest(t, map[string][]byte{
				"AndroidManifest.xml": []byte(fmt.Sprintf(`<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application android:debuggable="%t" android:networkSecurityConfig="@xml/network"/></manifest>`, tc.debuggable)),
				"res/xml/network.xml": []byte(`<network-security-config>` + tc.body + `</network-security-config>`),
			})
			p := protectionsOf(t, req)[protectionNSCPinning]
			if p.State != tc.state || !strings.Contains(p.Reason, tc.reason) {
				t.Fatalf("got %s %q", p.State, p.Reason)
			}
			if strings.Contains(fmt.Sprint(p), strings.TrimPrefix(fixturePin, pinStringMarker)) {
				t.Fatal("pin value leaked")
			}
		})
	}
}

func TestCompiledSplitAPKIsResolvedThroughTheResourceTable(t *testing.T) {
	config, err := axml.Parse([]byte(`<network-security-config>` + pinSetXML(` expiration="2027-01-01"`, "") + `</network-security-config>`))
	if err != nil {
		t.Fatal(err)
	}
	// The application element is last in the fixture tree.
	manifest := fixtureManifestTree("", true) + "      A: android:networkSecurityConfig(0x01010527)=@0x7f150001\n"
	base := fixtureAPK(t, manifest, map[string][]byte{
		"lib/arm64-v8a/libbase.so": fixtureELF64(183),
		"classes.dex":              dextest.Build(dextest.File{Classes: []dextest.Class{class("Lcom/scottyab/rootbeer/RootBeer;")}}),
		"resources.arsc":           axmltest.Table(0x7f150001, axmltest.Dense, "res/aB.xml"),
		"res/aB.xml":               axmltest.XML(config, true),
	})
	split := fixtureAPK(t, fixtureManifestTree("config.arm64_v8a", false), map[string][]byte{"lib/arm64-v8a/libconfig.so": fixtureELF64(183)})
	inspection, root := inspectFixtureAPKS(t, map[string][]byte{"splits/base.apk": base, "splits/config.apk": split})
	removeSplitInspectionStages(t, root)
	req := Request{
		Artifact:   model.Artifact{Identity: model.ArtifactIdentity{ID: "split-protections", SHA256: strings.Repeat("e", 64), AppID: "com.example.fixture", Platform: model.Android}},
		Inspection: inspection, Root: root, SecretKey: bytes.Repeat([]byte{'k'}, 32), Now: protectionNow,
	}
	got := protectionsOf(t, req)
	expect(t, got[protectionNSCPinning], model.ProtectionConfigured, ownerApp, "unexpired")
	expect(t, got[protectionDartPinning], model.ProtectionUnknown, "", "there is no Dart code")
	expect(t, got[protectionRoot], model.ProtectionPresent, ownerThirdParty, "known root-detection library")
	if at := got[protectionRoot].Evidence[0].Location; at != "splits/base.apk!/classes.dex" {
		t.Fatalf("location = %q", at)
	}

	if err := os.WriteFile(filepath.Join(root, "splits", "base.apk"), split, 0600); err != nil {
		t.Fatal(err)
	}
	got = protectionsOf(t, req)
	expect(t, got[protectionNSCPinning], model.ProtectionUnknown, "", "could not be opened")
	expect(t, got[protectionDartPinning], model.ProtectionUnknown, "", "may hold it")
}

func TestConfigurationSplitCanWeakenNetworkPinning(t *testing.T) {
	tree := func(body string) []byte {
		n, err := axml.Parse([]byte(`<network-security-config>` + body + `</network-security-config>`))
		if err != nil {
			t.Fatal(err)
		}
		return axmltest.XML(n, true)
	}
	base := fixtureAPK(t, fixtureManifestTree("", true)+"      A: android:networkSecurityConfig(0x01010527)=@0x7f150001\n", map[string][]byte{
		"lib/arm64-v8a/libbase.so": fixtureELF64(183), "resources.arsc": axmltest.Table(0x7f150001, axmltest.Dense, "res/a.xml"), "res/a.xml": tree(pinSetXML("", "")),
	})
	split := fixtureAPK(t, fixtureManifestTree("config.arm64_v8a", false), map[string][]byte{
		"lib/arm64-v8a/libconfig.so": fixtureELF64(183), "resources.arsc": axmltest.Table(0x7f150001, axmltest.Dense, "res/b.xml"), "res/b.xml": tree(`<base-config/>`),
	})
	inspection, root := inspectFixtureAPKS(t, map[string][]byte{"splits/base.apk": base, "splits/config.apk": split})
	removeSplitInspectionStages(t, root)
	req := Request{
		Artifact:   model.Artifact{Identity: model.ArtifactIdentity{ID: "weak-split", SHA256: strings.Repeat("e", 64), AppID: "com.example.fixture", Platform: model.Android}},
		Inspection: inspection, Root: root, SecretKey: bytes.Repeat([]byte{'k'}, 32), Now: protectionNow,
	}
	expect(t, protectionsOf(t, req)[protectionNSCPinning], model.ProtectionUnknown, "", "declares no pin-set")
	if err := os.WriteFile(filepath.Join(root, "splits", "config.apk"), base, 0600); err != nil {
		t.Fatal(err)
	}
	expect(t, protectionsOf(t, req)[protectionNSCPinning], model.ProtectionPresent, ownerApp, "could not be read")
}

func TestAppBundleNetworkPinning(t *testing.T) {
	config, err := axml.Parse([]byte(`<network-security-config>` + pinSetXML("", "") + `</network-security-config>`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		table []byte
		state model.ProtectionState
	}{
		{axmltest.ProtoTable("network", "res/xml/network.xml"), model.ProtectionConfigured},
		{axmltest.ProtoTable("network", "res/xml/network.xml", "@"), model.ProtectionPresent},
		{nil, model.ProtectionConfigured},
	} {
		files := map[string][]byte{
			"AndroidManifest.xml":      []byte(`<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application android:networkSecurityConfig="@xml/network"/></manifest>`),
			"base/res/xml/network.xml": axmltest.ProtoXML(config),
		}
		if tc.table != nil {
			files["base/resources.pb"] = tc.table
		}
		req := protectionRequest(t, files)
		req.Inspection.Kind = "aab"
		expect(t, protectionsOf(t, req)[protectionNSCPinning], tc.state, ownerApp, "unexpired pin-set")
	}
}

func TestOnlyLoadedDEXFilesAreScanned(t *testing.T) {
	for _, tc := range []struct {
		bundle      bool
		names, want []string
	}{
		{false, []string{"assets/dex/classes.dex", "classes.dex", "classes0.dex", "classes02.dex", "classes10.dex", "classes2.dex", "classes3.dex", "classes5.dex"}, []string{"classes.dex", "classes2.dex", "classes3.dex"}},
		{false, []string{"classes2.dex"}, nil},
		{true, []string{"base/assets/dex/classes.dex", "base/dex/classes.dex", "base/dex/classes2.dex", "classes.dex", "feature/dex/classes.dex"}, []string{"base/dex/classes.dex", "base/dex/classes2.dex", "feature/dex/classes.dex"}},
	} {
		p := packageFiles{bundle: tc.bundle, names: tc.names}
		if got := p.primaryDEX(); !slices.Equal(got, tc.want) {
			t.Errorf("primaryDEX(%v) = %v, want %v", tc.names, got, tc.want)
		}
	}
}

func TestUnresolvedConfigurationLowersNetworkPinning(t *testing.T) {
	config := []byte(`<network-security-config>` + pinSetXML("", "") + `</network-security-config>`)
	manifest := &axml.Node{Name: "manifest", Children: []*axml.Node{{Name: "application", AndroidAttrs: map[string]string{"networkSecurityConfig": "@0x7f150001"}}}}
	for _, tc := range []struct {
		paths []string
		state model.ProtectionState
	}{{[]string{"res/a.xml"}, model.ProtectionConfigured}, {[]string{"res/a.xml", "@"}, model.ProtectionPresent}} {
		got := scanFiles(t, map[string][]byte{
			"AndroidManifest.xml": axmltest.XML(manifest, false), "res/a.xml": config,
			"resources.arsc": axmltest.Table(0x7f150001, axmltest.Dense, tc.paths...),
		})
		expect(t, got[protectionNSCPinning], tc.state, ownerApp, "unexpired pin-set")
	}
}

func TestCompiledManifestIsReadWhenDecodedEvidenceIsMissing(t *testing.T) {
	config := `<network-security-config>` + pinSetXML("", "") + `</network-security-config>`
	manifest := &axml.Node{Name: "manifest", Children: []*axml.Node{{Name: "application", AndroidAttrs: map[string]string{"networkSecurityConfig": "@xml/network"}}}}
	got := scanFiles(t, map[string][]byte{"AndroidManifest.xml": axmltest.XML(manifest, false), "res/xml/network.xml": []byte(config)})
	expect(t, got[protectionNSCPinning], model.ProtectionConfigured, ownerApp, "unexpired")
	got = scanFiles(t, map[string][]byte{"AndroidManifest.xml": []byte("\x03\x00broken"), "res/xml/network.xml": []byte(config)})
	expect(t, got[protectionNSCPinning], model.ProtectionUnknown, "", "base manifest could not be read")
}

func TestProtectionScanHonorsCancellation(t *testing.T) {
	req := protectionRequest(t, map[string][]byte{"classes.dex": dextest.Build(dextest.File{Classes: []dextest.Class{class("LA;")}})})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := analyzeProtections(ctx, req, &Inventory{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v", err)
	}
}

func FuzzScanDEX(f *testing.F) {
	f.Add(dextest.Build(dextest.File{Strings: []string{fixturePin}, Classes: []dextest.Class{
		class("Lcom/example/A;", dextest.ConstString(2, fixturePin), dextest.Invoke(pinnerBuilder, "add", 0, 1, 2),
			dextest.Const16(1, 0x2000), dextest.InvokeRange(windowClass, "addFlags", 0, 2)),
	}}))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			t.Skip()
		}
		facts := newProtectionFacts("com.example.app")
		_ = facts.scanDEX(context.Background(), "classes.dex", data)
		report := model.Report{
			Schema: model.ReportSchema, ID: "fuzz", Operation: model.Detect, Outcome: model.Unavailable,
			Protections: facts.protections(unknownPinning("not read")), GeneratedAt: protectionNow,
		}
		if err := report.Validate(); err != nil {
			t.Fatal(err)
		}
	})
}
