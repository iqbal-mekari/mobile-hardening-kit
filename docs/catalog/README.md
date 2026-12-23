# Bulwark catalog and evidence

The canonical catalog is [`catalog.json`](../../catalog/catalog.json) (schema `bulwark/catalog@1`, version `2026.12.2`). Each stable ID records platforms, modes, technique, implementation, prerequisites, limitations, and verification state. `mhk-bulwark catalog` lists entries; `mhk-bulwark catalog <ID>` prints one. `verification: not_exercised` means not exercised. Source/tests are not equivalent to a successful device or release-artifact evaluation.

## Capability evidence map

Links identify the relevant source/test or public evidence; status is explicitly bounded. A unit test proves only that tested code path. **Current overall status:** static backend real-artifact acceptance is not green; no production profile/readiness is claimed absent an evaluated release artifact.

| Catalog ID | Current evidence and boundary |
|---|---|
| `android.signer.matches_expected` | [Kotlin report tests](../../kit/native/android/core/src/test/kotlin/com/mekari/mobile_hardening_kit/MobileHardeningReportTest.kt) and [Flutter report tests](../../kit/test/mobile_hardening_kit_test.dart) exercise signer comparison; [physical runtime evidence](../architecture/runtime-integrity-report.md) includes a POCO/API 32 debug-signer match. This is not release-artifact acceptance. |
| `android.install_source.matches_expected` | [Kotlin report tests](../../kit/native/android/core/src/test/kotlin/com/mekari/mobile_hardening_kit/MobileHardeningReportTest.kt); no physical install-source matrix claimed. |
| `android.native_libraries.match_expected` | [Installed-artifact tests](../../kit/native/android/core/src/test/kotlin/com/mekari/mobile_hardening_kit/InstalledArtifactAccessTest.kt); no broad physical inventory claim. |
| `ios.bundled_images.match_expected` | [iOS bundled-image tests](../../kit/ios/Tests/MobileHardeningKitTests/BundledImageAssessmentTests.swift) and [public simulator evidence](../architecture/runtime-integrity-report.md): native simulation-control versus benign extra-framework comparison, two versus three images/one extra. Not Frida attribution or physical-iOS acceptance. |
| `android.app.virtual_host`, `android.app.secondary_profile` | [Kotlin tests](../../kit/native/android/core/src/test/kotlin/com/mekari/mobile_hardening_kit/) a clean negative and an `observed` result with a simulated guest on one Android 12 device; no real cloning host, work profile, or secondary user was exercised. |
| `ios.signing_identity.matches_expected` | [Swift tests](../../kit/ios/Tests/MobileHardeningKitTests/); no physical device, TestFlight, App Store, or re-signed build was exercised. |
| `android.accessibility.control_risk` | [Kotlin tests](../../kit/native/android/core/src/test/kotlin/com/mekari/mobile_hardening_kit/); on one Android 12 device, `observed` with one remote-control app and with a test service, and `not_detected` once trusted. No malicious service was exercised. See [attack coverage](../security/attack-coverage.md#malicious-accessibility-service-and-remote-control). |
| `android.signer.apk_consistent` | [Kotlin tests](../../kit/native/android/core/src/test/kotlin/com/mekari/mobile_hardening_kit/); on one Android 12 device, consistent for test APKs with schemes v2 and v3, rotated keys, split APKs, and two signers, and `observed` with a simulated PackageManager answer. No real signature-faking tool was exercised. The signature is not cryptographically verified. See [attack coverage](../security/attack-coverage.md#faked-signer-answers). |
| `android.location.mock` | Kotlin tests and a physical positive, negative, and stale-fix result on one Android 12 device. |
| `ios.location.simulated` | Swift tests only. |
| `android.protection.*` (13 entries) | [Protection inventory tests](../../mhk-bulwark/internal/analysis/protections_test.go) with synthetic artifacts, plus a local library-level trial on eight installed development apps, one of them a release build. No production store build, packed app, or app with real pinning from a product was exercised, and the consent-gated `detect` command was not run end to end. |
| `android.root.manager_presence` | [Kotlin report tests](../../kit/native/android/core/src/test/kotlin/com/mekari/mobile_hardening_kit/MobileHardeningReportTest.kt); [physical positive](../architecture/runtime-integrity-report.md) is POCO/API 32/Magisk only. No stock-negative, API 24/latest, KernelSU, or APatch coverage. |
| `android.debugger.attached` | [Kotlin report tests](../../kit/native/android/core/src/test/kotlin/com/mekari/mobile_hardening_kit/MobileHardeningReportTest.kt); [physical JDB positive](../architecture/runtime-integrity-report.md) only. Point-in-time observation is not an absence guarantee. Simulation also reports `lab.debugger.post_detach_clearance` as `unavailable`, `not_detected`, or `observed`, with evidence source and timestamp; this is a report, not an enforcement guarantee. |
| `ios.debugger.attached` | [Swift report tests](../../kit/ios/Tests/MobileHardeningKitTests/IntegrityReportTests.swift); no physical iOS exercise claimed. |
| `android.debuggable` | [Static analysis tests](../../mhk-bulwark/internal/analysis/analysis_test.go) cover code paths; catalog marks `not_exercised`. No accepted real release-artifact result. |
| `android.allow_backup` | [Static analysis tests](../../mhk-bulwark/internal/analysis/analysis_test.go); catalog marks `not_exercised`; no accepted real release-artifact result. |
| `android.cleartext` | [Static analysis tests](../../mhk-bulwark/internal/analysis/analysis_test.go); catalog marks `not_exercised`; no runtime traffic inference. |
| `android.network_security_config` | [Android resource tests](../../mhk-bulwark/internal/analysis/android_resources_test.go); catalog marks `not_exercised`; incomplete evidence is not a clean result. |
| `android.component.exported` | [Static analysis tests](../../mhk-bulwark/internal/analysis/analysis_test.go); catalog marks `not_exercised`; reachability is not exercised. |
| `android.instrumentation_libraries` | [Instrumentation tests](../../mhk-bulwark/internal/analysis/instrumentation_test.go); catalog marks `not_exercised`; embedded signatures do not detect runtime-loaded instrumentation. |
| `ios.signature.matches_expected` | [iOS static-analysis tests](../../mhk-bulwark/internal/analysis/analysis_ios_test.go); catalog marks `not_exercised`. Static artifact signer metadata only, not runtime signer; adhoc/unavailable metadata fails closed. |
| `ios.ats.exceptions` | [iOS static-analysis tests](../../mhk-bulwark/internal/analysis/analysis_ios_test.go); catalog marks `not_exercised`; no runtime network observation. |
| `ios.encryption` | [iOS static-analysis tests](../../mhk-bulwark/internal/analysis/analysis_ios_test.go); catalog marks `not_exercised`; metadata is not runtime integrity or signer evidence. |
| `ios.entitlements` | [Entitlement tests](../../mhk-bulwark/internal/analysis/entitlements_test.go); catalog marks `not_exercised`; only verified expected-bundle evidence qualifies. |
| `flutter.framework.present` | [Static analysis tests](../../mhk-bulwark/internal/analysis/analysis_test.go); catalog marks `not_exercised`; presence does not prove execution. |
| `secrets.detected` | [Static analysis tests](../../mhk-bulwark/internal/analysis/analysis_test.go); catalog marks `not_exercised`; bounded heuristic can miss secrets. |

The unit-test links above are implementation evidence, not broad acceptance. Runtime physical proof is limited to the specific device/technique described; no physical iOS, Frida, KernelSU/APatch, stock-negative matrix, or broad Android API matrix is claimed. The [runtime guide](../architecture/runtime-integrity-report.md) describes kit evidence and its interpretation.

## Report binding

A report can carry a server `challenge` and a `payloadSha256` for Play Integrity or App Attest binding. This is not a catalog check. See [binding a report](../architecture/runtime-integrity-report.md#binding-a-report).

## Static-analysis limits

Static results depend on the supplied artifact and parser evidence. They must not be represented as production-ready or as proving a clean artifact until real release-artifact acceptance is complete. iOS adhoc signing may leave signer metadata unavailable; that is not a match. An Android App Bundle upload key is not the app-signing key Google Play uses for delivered APKs under Play App Signing. Local artifact reconstruction is partial and cannot generally recover original Dart or Swift source. See [tool setup](../../mhk-bulwark/README.md#environment-and-tools).

## Pinned-tool exercise boundaries

The pinned r2flutter 0.5.1 pipeline completed separate Android arm64 and iOS arm64 JSON outputs against synthetic plain and obfuscated canaries. The Android snapshot is word 4 and iOS word 8; exact snapshot hash `0451907c2eaa8467e848c0067bfe8ed4` maps to a Dart 3.13.0 family, not a build SDK version. Backend reference arrays were empty, so referenced calls remain unknown rather than reconstructed; recovered names are partial or missing. Native iOS real arm64 analysis includes literal `__TEXT,__cstring` strings, not Swift source recovery. This is not proof of complete source or pin recovery.

The pinned AOTopsy Android exercise completed and recovered synthetic class names and full token-URL host-pin references to `stub_*` offsets. Those offsets are not original field names/types, method bodies, or source recovery. No iOS AOTopsy support is claimed. The pinned Apktool run completed on an owned native APK. JADX succeeded on an owned compatible Java APK; the indexed source was also browsed in the source UI. A separate JADX run returned exit 3 with 602 partial classes and remains a recorded failure; it does not negate the successful compatible-artifact exercise. These results do not make static backend real-release acceptance or a production profile green.


An obfuscated Android AOTopsy exercise recovered preserved strings and named classes; obfuscated classes still require separate scoring. This does not mean every obfuscated artifact is understood or source recovered. The owned compatible Java APK exercise also demonstrated source indexing/pagination and source-UI browsing. A separate native JADX run returned failure through the CLI boundary while partial source files were indexed; its failure status is retained despite useful partial outputs. Owned-artifact detect metadata, normalized reports, redaction, and export exercises are evidence of those exercised workflows, not proof of production fidelity. No unsupported-backend conclusion should be inferred from a single parser/header case.
For the tested Android AAB install, the generated base and arm64 split set were installed; a real foreground report matched two native-library digests to exact uncompressed entries. The first cold report remained `unavailable` / `app_not_active`; it is not overwritten with a later success. This is not a Google Play signing or Play Integrity claim. No physical iOS run is claimed. Authorized real-release artifact, provenance, and ground truth are unavailable; there is no production-fidelity or default certification.
