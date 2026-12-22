package analysis

import (
	"fmt"
	"sort"
	"strings"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

// An app is treated as renamed when at least this share of its classes has a
// name of at most three characters; R8 needs the third in large apps. The
// threshold is a heuristic.
const (
	minNamedClasses  = 50
	shortNamePercent = 25
	maxShortName     = 3
)

const maxProtectionEvidence = 16

const unrecognizedCode = "; renamed classes, native code and custom implementations are not recognized"

type protectionBuilder struct {
	facts *protectionFacts
	entry model.Protection
}

func (f *protectionFacts) entry(id, name, layer, limitation string, references ...string) *protectionBuilder {
	return &protectionBuilder{facts: f, entry: model.Protection{
		ID: id, Name: name, Layer: layer, State: model.ProtectionUnknown, Limitation: limitation,
		References: references, Evidence: []model.Evidence{},
	}}
}

func (b *protectionBuilder) evidence(kind, layer, detail, location string) {
	if len(b.entry.Evidence) < maxProtectionEvidence {
		b.entry.Evidence = append(b.entry.Evidence, model.Evidence{Kind: kind, Source: layer, Detail: detail, Location: location})
	}
}

// artifacts records library classes, native libraries and Dart package URIs
// for this protection and reports whether any was found.
func (b *protectionBuilder) artifacts() bool {
	before := len(b.entry.Evidence)
	for i, s := range classSignatures {
		if c := b.facts.classes[i]; s.protection == b.entry.ID && c != nil {
			b.evidence("library_classes", "dex", fmt.Sprintf("%s: %d class(es) defined", s.name, c.count), c.location)
		}
	}
	for i, s := range nativeSignatures {
		if location := b.facts.nativeFiles[i]; s.protection == b.entry.ID && location != "" {
			b.evidence("native_library", "native", s.name, location)
		}
	}
	for i, s := range dartSignatures {
		if s.protection == b.entry.ID && b.facts.dartURIs[i] {
			b.evidence("dart_package", "dart", s.uri, b.facts.libapp)
		}
	}
	return len(b.entry.Evidence) > before
}

// knownStrings records matched marker strings with the classes that load them.
func (b *protectionBuilder) knownStrings() (found int, loaders map[string]int) {
	loaders = map[string]int{}
	var values []string
	for value := range b.facts.strings {
		if exactStrings[value] == b.entry.ID {
			values = append(values, value)
		}
	}
	sort.Strings(values)
	for _, value := range values {
		h := b.facts.strings[value]
		detail := fmt.Sprintf("string %q", value)
		for owner, n := range h.loaders.count {
			loaders[owner] += n
		}
		if class, owner := firstExample(&h.loaders); class.class != "" {
			detail += " loaded by " + class.class + " (" + owner + ")"
		}
		b.evidence("dex_string", "dex", detail, h.location)
	}
	return len(values), loaders
}

func firstExample(c *callers) (hit, string) {
	for _, owner := range []string{ownerApp, ownerUnknown, ownerThirdParty} {
		if len(c.examples[owner]) > 0 {
			return c.examples[owner][0], owner
		}
	}
	return hit{}, ""
}

// calls records references by owner and returns how many each owner has.
func (b *protectionBuilder) calls(what string, c *callers) (app, unknown, thirdParty int) {
	if c == nil {
		return 0, 0, 0
	}
	for _, owner := range []string{ownerApp, ownerUnknown, ownerThirdParty} {
		if n := c.count[owner]; n > 0 {
			example := c.examples[owner][0]
			b.evidence("code_reference", "dex", fmt.Sprintf("%s: %d reference(s), owner %s, for example in %s", what, n, owner, example.class), example.location)
		}
	}
	return c.count[ownerApp], c.count[ownerUnknown], c.count[ownerThirdParty]
}

func (b *protectionBuilder) set(state model.ProtectionState, owner, reason string) model.Protection {
	b.entry.State, b.entry.Owner, b.entry.Reason = state, owner, reason
	if state != model.ProtectionUnknown && len(b.entry.Evidence) > 0 {
		b.entry.Layer = b.entry.Evidence[0].Source
	}
	return b.entry
}

func (b *protectionBuilder) unknown(reason string) model.Protection {
	return b.set(model.ProtectionUnknown, "", reason)
}

// notFound explains why a DEX search without a match is not evidence of
// absence for this particular artifact.
func (f *protectionFacts) notFound(what string) string {
	switch {
	case f.dexFiles == 0:
		return what + ": no DEX file was available to search"
	case f.dexIncomplete > 0 || f.unreadable > 0:
		what += "; DEX coverage is incomplete, so a match may have been missed"
	}
	for i, s := range classSignatures {
		if s.packer && f.classes[i] != nil {
			return what + "; " + s.name + " was identified, so app code may be encrypted or loaded at runtime"
		}
	}
	for i, s := range nativeSignatures {
		if s.packer && f.nativeFiles[i] != "" {
			return what + "; " + s.name + " was identified, so app code may be encrypted or loaded at runtime"
		}
	}
	return what + unrecognizedCode
}

func ownerOf(app, thirdParty bool) string {
	switch {
	case app:
		return ownerApp
	case thirdParty:
		return ownerThirdParty
	}
	return ownerUnknown
}

func (f *protectionFacts) protections(pinning networkPinning) []model.Protection {
	return []model.Protection{
		f.networkPinning(pinning), f.okHttpPinning(), f.dartPinning(), f.rootChecks(), f.instrumentationChecks(),
		f.hardeningKit(), f.playIntegrity(), f.screenCapture(), f.keystore(), f.encryptedStorage(),
		f.codeShrinking(), f.dartObfuscation(), f.rasp(),
	}
}

func (f *protectionFacts) networkPinning(p networkPinning) model.Protection {
	b := f.entry(protectionNSCPinning, "Certificate pinning (network security config)", "resource",
		"Applies to platform TLS stacks that honor the network security config. It does not cover Flutter/Dart traffic, native TLS stacks, or whether pinned domains are the ones the app uses.",
		"MASTG-KNOW-0014", "MASTG-KNOW-0015")
	b.entry.Evidence = append(b.entry.Evidence, p.evidence...)
	owner := ""
	if p.state != model.ProtectionUnknown {
		owner = ownerApp
	}
	return b.set(p.state, owner, p.reason)
}

func (f *protectionFacts) okHttpPinning() model.Protection {
	b := f.entry(protectionOkHttpPinning, "Certificate pinning (OkHttp)", "dex",
		"OkHttp ships CertificatePinner whether or not an app uses it. Static references do not show which clients or hosts are pinned, that the code runs, or that the pins are current.",
		"MASTG-KNOW-0015")
	library := b.artifacts()
	if h := f.strings["Certificate pinning failure!"]; h != nil {
		b.evidence("dex_string", "dex", "OkHttp CertificatePinner failure message", h.location)
		library = true
	}
	if f.pins > 0 {
		b.evidence("pin_literals", "dex", fmt.Sprintf("%d well-formed sha256/ pin literal(s); values withheld", f.pins), f.pinsAt)
	}
	app, unknown, third := b.calls("CertificatePinner.Builder.add", f.calls[callPinnerAdd])
	pinnedApp, pinnedUnknown, _ := b.calls("CertificatePinner.Builder.add in a method that loads a pin literal", &f.pinInCall)
	switch {
	case pinnedApp > 0 || app > 0 && f.pins > 0:
		return b.set(model.ProtectionConfigured, ownerApp, "app code calls CertificatePinner.Builder.add and the DEX holds well-formed pin literals")
	case pinnedUnknown > 0:
		return b.set(model.ProtectionConfigured, ownerUnknown, "code outside known libraries adds a pin literal to CertificatePinner.Builder, but the class is outside the app's own package, so it may cover only an SDK's traffic")
	case app+unknown+third > 0:
		return b.set(model.ProtectionPresent, ownerOf(app > 0, app+unknown == 0), "CertificatePinner.Builder.add is referenced, but no pin literal could be tied to app code; pins may come from elsewhere or belong to an SDK")
	case library:
		return b.set(model.ProtectionPresent, ownerThirdParty, "OkHttp's CertificatePinner is in the artifact; OkHttp ships it whether or not it is used, and no code that configures pins was found")
	case f.pins > 0:
		return b.set(model.ProtectionPresent, ownerUnknown, "pin literals are in the artifact, but no CertificatePinner class was recognized; it may be renamed or another library may use them")
	}
	return b.unknown(f.notFound("no OkHttp CertificatePinner class or pin literal was found"))
}

func (f *protectionFacts) dartPinning() model.Protection {
	b := f.entry(protectionDartPinning, "Certificate pinning (Dart)", "dart",
		"Markers do not show that pinning is enabled. An embedded certificate or pin literal may serve another purpose, and pinning written directly against dart:io leaves no reliable marker.",
		"MASTG-KNOW-0015")
	library := b.artifacts()
	if f.dartPins > 0 {
		b.evidence("pin_literals", "dart", fmt.Sprintf("%d well-formed sha256/ pin literal(s); values withheld", f.dartPins), f.libapp)
	}
	if f.dartPEMs > 0 {
		b.evidence("embedded_certificate", "dart", fmt.Sprintf("%d embedded PEM certificate(s); values withheld", f.dartPEMs), f.libapp)
	}
	switch {
	case library:
		return b.set(model.ProtectionPresent, ownerThirdParty, "a known Dart pinning package is in the artifact; its use was not established")
	case f.dartPins+f.dartPEMs > 0:
		return b.set(model.ProtectionPresent, ownerUnknown, "the Dart code embeds pin literals or certificates that pinning commonly uses; their use was not established")
	}
	return b.unknown(f.dartNotFound("no known pinning package, pin literal or embedded certificate was found in the Dart code"))
}

func (f *protectionFacts) dartNotFound(what string) string {
	switch {
	case f.libapp == "" && f.dartKernel:
		return "this is a Flutter debug build, whose Dart code (kernel_blob.bin) is not inspected; analyze a release build instead"
	case f.libapp == "" && f.unreadable > 0:
		return "no Dart AOT library (libapp.so) was found, but a split that could not be opened may hold it"
	case f.libapp == "":
		return "no Dart AOT library (libapp.so) was found, so there is no Dart code to inspect"
	case f.libappSkipped:
		return "the Dart AOT library could not be read within the analysis limit"
	}
	return what + "; builds that strip or obfuscate Dart symbols drop package names, and custom Dart code is not decompiled"
}

func (f *protectionFacts) rootChecks() model.Protection {
	b := f.entry(protectionRoot, "Root checks", "dex",
		"Presence does not show that a check runs or what the app does with the result. Logging and crash-reporting SDKs can contain the same strings, and so can an app that runs su itself.",
		"MASTG-KNOW-0027")
	library := b.artifacts()
	found, loaders := b.knownStrings()
	switch {
	case library:
		return b.set(model.ProtectionPresent, ownerOf(loaders[ownerApp] > 0, true), "a known root-detection library is in the artifact")
	case found > 0 && loaders[ownerThirdParty] > 0 && loaders[ownerApp]+loaders[ownerUnknown] == 0:
		return b.set(model.ProtectionPresent, ownerThirdParty, "root-related strings are loaded only by known third-party classes, which may be a logging or crash-reporting SDK rather than an app protection")
	case found > 0:
		return b.set(model.ProtectionPresent, ownerOf(loaders[ownerApp] > 0, false), "root-related paths or package names that root checks commonly use are in the artifact")
	}
	return b.unknown(f.notFound("no known root-detection library or root-related string was found"))
}

func (f *protectionFacts) instrumentationChecks() model.Protection {
	b := f.entry(protectionInstrumentation, "Instrumentation checks", "dex",
		"Presence does not show that a check runs. The same strings can appear in bundled instrumentation tooling or in unrelated SDKs.",
		"MASTG-KNOW-0030")
	found, loaders := b.knownStrings()
	if found == 0 {
		return b.unknown(f.notFound("no known instrumentation-framework string was found"))
	}
	owner := ownerOf(loaders[ownerApp] > 0, loaders[ownerThirdParty] > 0 && loaders[ownerUnknown] == 0)
	return b.set(model.ProtectionPresent, owner, "names of instrumentation frameworks that such checks commonly look for are in the artifact")
}

func (f *protectionFacts) hardeningKit() model.Protection {
	b := f.entry(protectionKit, "Mobile hardening kit", "dex",
		"The kit reports heuristic signals only. Presence does not show that the app starts monitoring or acts on the results.")
	library := b.artifacts()
	found, _ := b.knownStrings()
	if library || found > 0 {
		return b.set(model.ProtectionPresent, ownerThirdParty, "mobile_hardening_kit code or channel names are in the artifact")
	}
	return b.unknown(f.notFound("no mobile_hardening_kit class or channel name was found"))
}

func (f *protectionFacts) playIntegrity() model.Protection {
	b := f.entry(protectionPlayIntegrity, "Play Integrity API", "dex",
		"A token request in code does not show that it runs, or that a server verifies the token and enforces the verdict.",
		"MASTG-KNOW-0035")
	library := b.artifacts()
	app, unknown, third := b.calls("Play Integrity token request", f.calls[callIntegrityToken])
	switch {
	case app > 0:
		return b.set(model.ProtectionConfigured, ownerApp, "app code calls a Play Integrity token request method")
	case unknown+third > 0:
		return b.set(model.ProtectionPresent, ownerOf(false, unknown == 0), "a Play Integrity token request is referenced only outside the app's own package, so an SDK may be the caller")
	case library:
		return b.set(model.ProtectionPresent, ownerThirdParty, "the Play Integrity client library is in the artifact; no token request from outside the library was found")
	}
	return b.unknown(f.notFound("no Play Integrity client class was found"))
}

func (f *protectionFacts) screenCapture() model.Protection {
	b := f.entry(protectionScreen, "Screen capture protection", "dex",
		"Static references do not show which screens are protected or when protection is switched on or off. Flags computed at runtime or set through window attributes are not recognized.",
		"MASTG-KNOW-0053")
	library := b.artifacts()
	app, unknown, third := b.calls("FLAG_SECURE passed to Window.addFlags or setFlags", &f.secure)
	recentsApp, recentsUnknown, recentsThird := b.calls("setRecentsScreenshotEnabled", f.calls[callRecents])
	switch {
	case app > 0:
		return b.set(model.ProtectionConfigured, ownerApp, "app code passes the constant FLAG_SECURE to its window")
	case library || unknown+third+recentsApp+recentsUnknown+recentsThird > 0:
		return b.set(model.ProtectionPresent, ownerOf(recentsApp > 0, unknown+recentsUnknown == 0), "code that can restrict screen capture is in the artifact, but app code that applies FLAG_SECURE was not shown")
	}
	return b.unknown(f.notFound("no FLAG_SECURE use, recents-screenshot call or known screen-protection plugin was found"))
}

func (f *protectionFacts) keystore() model.Protection {
	b := f.entry(protectionKeystore, "Android Keystore", "dex",
		"Keystore use does not show which data the key protects, how it is protected, or that the key is hardware-backed.",
		"MASTG-KNOW-0043")
	found, loaders := b.knownStrings()
	app, unknown, third := b.calls("KeyGenParameterSpec.Builder", f.calls[callKeySpec])
	switch {
	case app > 0:
		return b.set(model.ProtectionConfigured, ownerApp, "app code builds a KeyGenParameterSpec for a Keystore key")
	case found > 0 || unknown+third > 0:
		thirdOnly := loaders[ownerThirdParty]+third > 0 && loaders[ownerUnknown]+unknown == 0
		return b.set(model.ProtectionPresent, ownerOf(loaders[ownerApp] > 0, thirdOnly), "Android Keystore is referenced, but app code that creates a key specification was not found; a library may be the user")
	}
	return b.unknown(f.notFound("no Android Keystore reference was found"))
}

func (f *protectionFacts) encryptedStorage() model.Protection {
	b := f.entry(protectionStorage, "Encrypted storage library", "dex",
		"Presence does not show that sensitive data is stored through the library, or how its keys are managed.",
		"MASTG-KNOW-0036", "MASTG-KNOW-0038")
	if b.artifacts() {
		return b.set(model.ProtectionPresent, ownerThirdParty, "a known encrypted-storage library is in the artifact; its use was not established")
	}
	return b.unknown(f.notFound("no known encrypted-storage library was found"))
}

func (f *protectionFacts) codeShrinking() model.Protection {
	b := f.entry(protectionR8, "R8 processing and shortened class names", "dex",
		"The marker shows that R8 processed code, not that renaming was enabled. The short-name share is a heuristic, and some libraries ship already shortened names.",
		"MASTG-KNOW-0033")
	if f.r8Marker != "" {
		b.evidence("r8_marker", "dex", "R8 compiler marker", f.r8Marker)
	}
	share := 0
	if f.namedClasses > 0 {
		share = f.shortClasses * 100 / f.namedClasses
		b.evidence("class_name_ratio", "dex", fmt.Sprintf("%d of %d classes outside known libraries (%d%%) have a name of one to three characters", f.shortClasses, f.namedClasses, share), "")
	}
	renamed := f.namedClasses >= minNamedClasses && share >= shortNamePercent
	switch {
	case f.r8Marker != "" && renamed:
		return b.set(model.ProtectionPresent, ownerUnknown, "an R8 marker is in the DEX and many class names are shortened, which suggests renaming")
	case f.r8Marker != "" && f.namedClasses < minNamedClasses:
		return b.set(model.ProtectionPresent, ownerUnknown, "an R8 marker is in the DEX; there are too few classes to judge renaming")
	case f.r8Marker != "":
		return b.set(model.ProtectionPresent, ownerUnknown, "an R8 marker is in the DEX, but few class names are shortened, so renaming may be off or limited")
	case renamed:
		return b.set(model.ProtectionPresent, ownerUnknown, "many class names are shortened, although no R8 marker was found; another tool may have renamed them")
	}
	return b.unknown(strings.TrimSuffix(f.notFound("no R8 marker was found, and too few classes or shortened names to suggest renaming"), unrecognizedCode))
}

func (f *protectionFacts) dartObfuscation() model.Protection {
	b := f.entry(protectionDartObfuscation, "Dart symbol obfuscation", "dart",
		"The Flutter --obfuscate option leaves no marker that this analysis can rely on. Confirm it from the build configuration.",
		"MASTG-KNOW-0033")
	if f.libapp != "" && !f.libappSkipped {
		return b.unknown("whether Dart symbols were obfuscated cannot be decided from the artifact")
	}
	return b.unknown(f.dartNotFound(""))
}

func (f *protectionFacts) rasp() model.Protection {
	b := f.entry(protectionRASP, "RASP SDK or packer", "dex",
		"Only a few products are recognized by class or file name, and most commercial products rename or hide themselves. Presence does not show that the product is active.",
		"MASTG-KNOW-0118")
	if !b.artifacts() {
		return b.unknown(f.notFound("none of the few recognized RASP SDKs or packers was found"))
	}
	var names []string
	for _, e := range b.entry.Evidence {
		name, _, _ := strings.Cut(e.Detail, ":")
		if e.Source != "dart" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	names = uniqueStrings(names)
	if len(names) == 0 {
		names = []string{"a known RASP package"}
	}
	return b.set(model.ProtectionPresent, ownerThirdParty, "identified by class or file name: "+strings.Join(names, ", "))
}
