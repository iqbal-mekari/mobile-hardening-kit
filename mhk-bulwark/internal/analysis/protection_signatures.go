package analysis

import "strings"

// Identifiers match catalog/catalog.json.
const (
	protectionNSCPinning      = "android.protection.pinning.network_security_config"
	protectionOkHttpPinning   = "android.protection.pinning.okhttp"
	protectionDartPinning     = "android.protection.pinning.dart"
	protectionRoot            = "android.protection.root_checks"
	protectionInstrumentation = "android.protection.instrumentation_checks"
	protectionKit             = "android.protection.hardening_kit"
	protectionPlayIntegrity   = "android.protection.play_integrity"
	protectionScreen          = "android.protection.screen_capture"
	protectionKeystore        = "android.protection.keystore"
	protectionStorage         = "android.protection.encrypted_storage"
	protectionR8              = "android.protection.code_shrinking"
	protectionDartObfuscation = "android.protection.dart_obfuscation"
	protectionRASP            = "android.protection.rasp_or_packer"
)

const (
	ownerApp        = "app"
	ownerThirdParty = "third_party"
	ownerUnknown    = "unknown"
)

type classSignature struct {
	protection string
	prefix     string
	name       string
	packer     bool
}

// classSignatures match classes the APK defines. Package names come from the
// published libraries and plugin manifests. Packer names come from public
// write-ups: Qihoo from the PackerGrind paper, SecNeo from published analyses
// of applications it protects.
var classSignatures = []classSignature{
	{protection: protectionOkHttpPinning, prefix: "Lokhttp3/CertificatePinner;", name: "OkHttp CertificatePinner"},
	{protection: protectionOkHttpPinning, prefix: "Lcom/squareup/okhttp/CertificatePinner;", name: "OkHttp 2 CertificatePinner"},
	{protection: protectionDartPinning, prefix: "Ldiefferson/http_certificate_pinning/", name: "http_certificate_pinning plugin"},
	{protection: protectionDartPinning, prefix: "Lcom/macif/plugin/sslpinningplugin/", name: "ssl_pinning_plugin"},
	{protection: protectionRoot, prefix: "Lcom/scottyab/rootbeer/", name: "RootBeer"},
	{protection: protectionRoot, prefix: "Lappmire/be/flutterjailbreakdetection/", name: "flutter_jailbreak_detection plugin"},
	{protection: protectionRoot, prefix: "Lcom/xamdesign/safe_device/", name: "safe_device plugin"},
	{protection: protectionRoot, prefix: "Lcom/example/root_checker_plus/", name: "root_checker_plus plugin"},
	{protection: protectionKit, prefix: "Lcom/mekari/mobile_hardening_kit/", name: "mobile_hardening_kit"},
	{protection: protectionPlayIntegrity, prefix: "Lcom/google/android/play/core/integrity/", name: "Play Integrity client library"},
	{protection: protectionScreen, prefix: "Lcom/prongbang/screen_protector/", name: "screen_protector plugin"},
	{protection: protectionScreen, prefix: "Lcom/flutterplaza/no_screenshot/", name: "no_screenshot plugin"},
	{protection: protectionScreen, prefix: "Lio/adaptant/labs/flutter_windowmanager/", name: "flutter_windowmanager plugin"},
	{protection: protectionScreen, prefix: "Lorg/jezequel/secure_application/", name: "secure_application plugin"},
	{protection: protectionStorage, prefix: "Landroidx/security/crypto/", name: "Jetpack Security Crypto"},
	{protection: protectionStorage, prefix: "Lcom/it_nomads/fluttersecurestorage/", name: "flutter_secure_storage plugin"},
	{protection: protectionStorage, prefix: "Lnet/sqlcipher/", name: "SQLCipher"},
	{protection: protectionStorage, prefix: "Lnet/zetetic/database/sqlcipher/", name: "SQLCipher"},
	{protection: protectionStorage, prefix: "Lcom/davidmartos96/sqflite_sqlcipher/", name: "sqflite_sqlcipher plugin"},
	{protection: protectionRASP, prefix: "Lapp/talsec/rasp/", name: "Talsec freeRASP"},
	{protection: protectionRASP, prefix: "Lio/approov/", name: "Approov"},
	{protection: protectionRASP, prefix: "Lcom/stub/StubApp;", name: "Qihoo 360 Jiagu packer", packer: true},
	{protection: protectionRASP, prefix: "Lcom/secneo/", name: "SecNeo/Bangcle packer", packer: true},
}

var nativeSignatures = []struct {
	protection string
	file       string
	name       string
	packer     bool
}{
	{protection: protectionRoot, file: "libtoolchecker.so", name: "RootBeer native library"},
	{protection: protectionStorage, file: "libsqlcipher.so", name: "SQLCipher native library"},
	{protection: protectionRASP, file: "libjiagu.so", name: "Qihoo 360 Jiagu packer", packer: true},
	{protection: protectionRASP, file: "libjiagu_64.so", name: "Qihoo 360 Jiagu packer", packer: true},
	{protection: protectionRASP, file: "libdexhelper.so", name: "SecNeo/Bangcle packer", packer: true},
	{protection: protectionRASP, file: "libexecmain.so", name: "Ijiami packer", packer: true},
}

var dartSignatures = []struct{ protection, uri string }{
	{protectionDartPinning, "package:http_certificate_pinning/"},
	{protectionDartPinning, "package:ssl_pinning_plugin/"},
	{protectionRoot, "package:flutter_jailbreak_detection/"},
	{protectionRoot, "package:safe_device/"},
	{protectionRoot, "package:root_checker_plus/"},
	{protectionKit, "package:mobile_hardening_kit/"},
	{protectionScreen, "package:screen_protector/"},
	{protectionScreen, "package:no_screenshot/"},
	{protectionScreen, "package:flutter_windowmanager/"},
	{protectionScreen, "package:secure_application/"},
	{protectionStorage, "package:flutter_secure_storage/"},
	{protectionStorage, "package:sqflite_sqlcipher/"},
	{protectionStorage, "package:sqlcipher_flutter_libs/"},
	{protectionRASP, "package:freerasp/"},
}

var exactStrings = map[string]string{
	"/system/bin/su":                        protectionRoot,
	"/system/xbin/su":                       protectionRoot,
	"/sbin/su":                              protectionRoot,
	"/data/local/bin/su":                    protectionRoot,
	"/data/local/xbin/su":                   protectionRoot,
	"/data/adb/magisk":                      protectionRoot,
	"/data/adb/ksu":                         protectionRoot,
	"/system/app/Superuser.apk":             protectionRoot,
	"com.topjohnwu.magisk":                  protectionRoot,
	"me.weishu.kernelsu":                    protectionRoot,
	"eu.chainfire.supersu":                  protectionRoot,
	"com.noshufou.android.su":               protectionRoot,
	"com.koushikdutta.superuser":            protectionRoot,
	"frida-agent":                           protectionInstrumentation,
	"frida-gadget":                          protectionInstrumentation,
	"frida-server":                          protectionInstrumentation,
	"de.robv.android.xposed.XposedBridge":   protectionInstrumentation,
	"de.robv.android.xposed.installer":      protectionInstrumentation,
	"XposedBridge.jar":                      protectionInstrumentation,
	"xposedbridge":                          protectionInstrumentation,
	"com.saurik.substrate":                  protectionInstrumentation,
	"mobile_hardening_kit/events":           protectionKit,
	"mobile_hardening_kit/integrity_events": protectionKit,
	"AndroidKeyStore":                       protectionKeystore,
	"Certificate pinning failure!":          protectionOkHttpPinning,
}

type callKind int

const (
	callPinnerAdd callKind = iota + 1
	callIntegrityToken
	callKeySpec
	callAddFlags
	callSetFlags
	callRecents
)

func classifyCall(class, name string) callKind {
	switch {
	case name == "add" && (class == "Lokhttp3/CertificatePinner$Builder;" || class == "Lcom/squareup/okhttp/CertificatePinner$Builder;"):
		return callPinnerAdd
	case name == "requestIntegrityToken" && class == "Lcom/google/android/play/core/integrity/IntegrityManager;",
		name == "prepareIntegrityToken" && class == "Lcom/google/android/play/core/integrity/StandardIntegrityManager;",
		name == "request" && class == "Lcom/google/android/play/core/integrity/StandardIntegrityManager$StandardIntegrityTokenProvider;":
		return callIntegrityToken
	case name == "<init>" && class == "Landroid/security/keystore/KeyGenParameterSpec$Builder;":
		return callKeySpec
	case name == "addFlags" && class == "Landroid/view/Window;":
		return callAddFlags
	case name == "setFlags" && class == "Landroid/view/Window;":
		return callSetFlags
	case name == "setRecentsScreenshotEnabled":
		return callRecents
	}
	return 0
}

var thirdPartyPrefixes = []string{
	"Landroid/", "Landroidx/", "Ljava/", "Ljavax/", "Lkotlin/", "Lkotlinx/", "Lcom/google/",
	"Lokhttp3/", "Lokio/", "Lcom/squareup/", "Lio/flutter/", "Lcom/facebook/", "Lio/sentry/", "Lcom/bugsnag/",
}

// classOwner attributes a class. Known library packages win over the
// application ID; anything matching neither stays unknown, which includes
// classes that R8 renamed.
func classOwner(descriptor, appPrefix string) string {
	for _, p := range thirdPartyPrefixes {
		if strings.HasPrefix(descriptor, p) {
			return ownerThirdParty
		}
	}
	for _, s := range classSignatures {
		if strings.HasPrefix(descriptor, s.prefix) {
			return ownerThirdParty
		}
	}
	if appPrefix != "" && strings.HasPrefix(descriptor, appPrefix) {
		return ownerApp
	}
	return ownerUnknown
}

// appClassPrefix derives the package that app code is assumed to live under:
// the first two segments of the application ID, or three when the second is a
// generic registry label such as in co.id.example, or a shared code host.
func appClassPrefix(appID string) string {
	parts := strings.Split(appID, ".")
	n := 2
	if len(parts) > 1 {
		switch parts[1] {
		case "ac", "co", "com", "edu", "go", "gov", "id", "io", "my", "net", "or", "org", "web",
			"github", "gitlab", "bitbucket", "sourceforge", "googlecode":
			n = 3
		}
	}
	if len(parts) < n {
		return ""
	}
	return "L" + strings.Join(parts[:n], "/") + "/"
}
