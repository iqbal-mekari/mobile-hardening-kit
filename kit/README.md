# Mobile Hardening Kit

A dependency-light library that collects heuristic client-side integrity and display signals through in-house Kotlin and Swift cores. It can be used directly from native Android and iOS apps, or through the Flutter plugin, which is a thin wrapper over the same native cores. **The kit reports signals; it never blocks a user flow or makes a product risk decision.** Client-side checks are bypassable and are not a security boundary. Protection options are opt-in and reduce some risks.

**See [attack coverage](../docs/security/attack-coverage.md) for every attack the kit handles, what it detects or prevents, its limits, and sources.**

## Requirements

- Flutter 3.47.8 or later, Dart 3.13.7 or later (the package floors are `flutter: '>=3.47.8'` and `sdk: '>=3.13.7 <4.0.0'`).
- Android min SDK 24. Consumers build with Android Gradle Plugin 9.0.1 or later, Gradle 9.1.0 or later, Kotlin Gradle plugin 2.3.20, and JDK 17, and compile against SDK 36 (the AAR declares `minCompileSdk` 36; this is the tested combination). The library uses AGP 9 built-in Kotlin; the Flutter plugin builds whether the app sets `android.builtInKotlin` to `true` or `false`.
- iOS deployment target 15.0. Flutter apps built with Xcode 27 must use the UIScene lifecycle; Flutter 3.47.8 migrates an unmodified `AppDelegate` on `flutter build ios` (see [the Flutter UIScene migration guide](https://docs.flutter.dev/release/breaking-changes/uiscenedelegate)).
- No third-party Dart runtime dependencies. The only package development dependency besides Flutter SDK test tools is the Flutter-maintained `flutter_lints` analyzer rules package.

## Add the package

```yaml
dependencies:
  mobile_hardening_kit:
    git:
      url: https://github.com/iqbal-mekari/mobile-hardening-kit.git
      path: kit
      # Pin a new release tag containing the kit/ package layout.
      ref: <release-tag>
```

## Native integration (no Flutter)

The detection logic lives in two Flutter-free cores; the Flutter plugin only adapts them to method/event channels.

| Platform | Core | Flutter adapter |
| --- | --- | --- |
| Android | `kit/native/android/core` (`MobileHardeningKit.kt`, `HardeningSignal.kt`) | `kit/android/.../MobileHardeningKitPlugin.kt` |
| iOS | `kit/ios/Classes/Core` (`MobileHardeningKit.swift`, `HardeningSignal.swift`) | `kit/ios/Classes/MobileHardeningKitPlugin.swift` |

### Android (Kotlin/Java, min SDK 24)

Each tagged release publishes the AAR to this repository's GitHub Packages (Maven) and attaches the AAR, POM, and Gradle metadata to the GitHub Release. GitHub Packages requires a token even for public packages: use a personal access token with `read:packages`, supplied as Gradle properties or environment variables (never commit it).

```gradle
repositories {
  maven {
    url = uri("https://maven.pkg.github.com/iqbal-mekari/mobile-hardening-kit")
    credentials {
      username = providers.gradleProperty("gpr.user").orNull ?: System.getenv("GITHUB_ACTOR")
      password = providers.gradleProperty("gpr.key").orNull ?: System.getenv("GITHUB_TOKEN")
    }
  }
}
dependencies { implementation "com.mekari.mobile_hardening_kit:mobile-hardening-kit:0.5.0" }
```

To build locally instead: `cd kit/native/android && ./gradlew :core:publishReleasePublicationToMavenLocal`, then use `mavenLocal()`.

```kotlin
val kit = MobileHardeningKit(applicationContext)
val signals = kit.snapshot(
  HardeningConfig(
    expectedSigningCertificateSha256 = "0123...abcd", // optional
    trustedAccessibilityPackages = setOf("com.example.approvedaccessibility"),
  )
)

// Optional: events and opt-in FLAG_SECURE need the host activity.
kit.attachActivity(activity)          // onCreate/onStart; pair with detachActivity(activity) in onDestroy
kit.startObserving { signal -> /* HardeningSignal */ }
// Opt-in integrity monitor: re-checks on a schedule, reports new, changed, or cleared findings.
kit.startMonitoring(IntegrityMonitorConfig(intervalMs = 30_000), { signal -> /* metadata: change, trigger, techniques */ })
// Interval is clamped to 5 s to 24 h. Without an attached activity the monitor stays paused after its start pass.
kit.checkIntegrityNow()                  // optional: one pass now, trigger "manual"
// Sensitive flow only; every option is opt-in and independent.
val state = kit.setScreenProtection(
  ScreenProtection(blockCapture = true, obscureWhileCaptured = true, obscureAppSwitcher = true)
)
// state.captureBlocked, state.obscuresWhileCaptured, state.obscuresAppSwitcher
// state.unavailable: "<option>:<reason>" entries for options the platform could not apply
// ...
kit.setScreenProtection(ScreenProtection.OFF)
// Opt-in; see Interaction protection.
kit.setInteractionProtection(InteractionProtection(hideOverlays = true, filterObscuredTouches = true))
kit.setInteractionProtection(InteractionProtection.OFF)
kit.stopMonitoring()
kit.stopObserving()
kit.detachActivity(activity)
```

Call all methods from the main thread. `detachActivity()` undoes the changes of the kit to `FLAG_SECURE`, Recents, and interaction protection. If several activities share one kit, use `detachActivity(activity)`: Android destroys the previous activity after the next one has started, and this form ignores a late call. Use one kit per activity window; two kits on the same window can undo each other. A `FLAG_SECURE` that your app set stays, before or after attach. Two limits: if your app sets a value while the kit already has it on, turning the option off clears it, and so does the end of a recording with `obscureWhileCaptured`; and if your app disabled the Recents screenshot itself, turning `obscureAppSwitcher` off enables it again, because Android has no getter for it. Calling `setScreenProtection` before `attachActivity` reports the requested options as `<option>:noActivity`; they are re-applied when an activity is attached. The library manifest declares `DETECT_SCREEN_CAPTURE` (Android 14+ screenshot events), `DETECT_SCREEN_RECORDING` (Android 15+ screen-recording state), `HIDE_OVERLAY_WINDOWS` (`setInteractionProtection`), and `<queries>` entries for the root manager packages. The permissions are normal permissions, and all entries merge into your app.

### iOS (Swift, iOS 15+)

Swift Package Manager (root `Package.swift`, product `MobileHardeningKit`):

```swift
.package(url: "https://github.com/iqbal-mekari/mobile-hardening-kit", from: "0.5.0")
```

```swift
import MobileHardeningKit

let kit = MobileHardeningKit()
let signals = kit.snapshot()                 // [HardeningSignal]
kit.startObserving { signal in /* capture, screenshot, external display changes */ }
// Opt-in integrity monitor: report-only, foreground only; reports new, changed, or cleared findings.
kit.startMonitoring(IntegrityMonitorConfig(interval: 30)) { signal in /* metadata: change, trigger, techniques */ }
kit.checkIntegrityNow()                  // optional: one pass now, trigger "manual"

// Sensitive flow only; every option is opt-in and independent.
let state = kit.setScreenProtection(
  ScreenProtection(obscureWhileCaptured: true, obscureAppSwitcher: true)
)
// state.captureBlocked, state.obscuresWhileCaptured, state.obscuresAppSwitcher
// state.unavailable: "<option>:<reason>" entries, e.g. "blockCapture:windowNotReady"
// ...
kit.setScreenProtection(.off)
kit.stopMonitoring()
kit.stopObserving()
```

iOS has no signer-certificate config: it cannot read its signing fingerprint. To use the `jailbreak` URL-scheme check, add `cydia` and `sileo` to the host app's `LSApplicationQueriesSchemes`. Call from the main thread.

### Signal schema

Both cores emit `HardeningSignal(type, observedAt, metadata)`; `toMap()` (Kotlin) / `dictionary` (Swift) yield the map the Flutter channel and Dart decoder use. Type names are identical across Kotlin, Swift, and Dart (`HardeningSignalType`).

### Native samples

- **Android** — `../example/android` (framework-only UI). It consumes the released AAR (`mhkVersion` in `gradle.properties`) from the GitHub Release assets, anonymously, using the attached Gradle module metadata: `cd example/android && ./gradlew :app:installDebug`, then launch "Hardening Kit Sample". To try unreleased source, run `./gradlew :core:publishReleasePublicationToMavenLocal -PlibraryVersion=<version>` in `kit/native/android`, then build the sample with `-PmhkUseMavenLocal -PmhkVersion=<version>`.
- **iOS** — `../example/ios/MobileHardeningKitSample.xcodeproj` (SwiftUI, iOS 15+). It consumes the tagged sources of this repository through SPM (`https://github.com/iqbal-mekari/mobile-hardening-kit`, exact version pinned in the project): open it in Xcode and run on a simulator or device, or `xcodebuild -project example/ios/MobileHardeningKitSample.xcodeproj -scheme MobileHardeningKitSample -destination 'platform=iOS Simulator,name=iPhone 17' build`. To try unreleased source, edit the package reference to a branch or a local path in Xcode (do not commit that change).
- **Flutter** — `../example/flutter` (see below).

Both show a snapshot, live events, the opt-in protection toggle (with the returned state), and an opt-in integrity monitor toggle. Because they consume a published version, they demonstrate exactly what an app gets from a release; after each release, bump `mhkVersion` and the iOS package requirement. On the iOS simulator the `jailbreak` finding comes from host-shared paths such as `/usr/bin/ssh`; this is an expected heuristic false positive.

## Collect signals

```dart
import 'package:mobile_hardening_kit/mobile_hardening_kit.dart';

final hardening = MobileHardeningKit(
  // Optional. SHA-256 hex fingerprint of the expected Android signing cert.
  expectedSigningCertificateSha256: '0123...abcd',
  // Android enabled accessibility services not listed here produce
  // ACCESSIBILITY_UNRECOGNIZED observations for the consuming app to handle.
  trustedAccessibilityPackages: const {'com.example.approvedaccessibility'},
);

final findings = await hardening.snapshot();
for (final finding in findings) {
  // Forward to app-owned risk handling; don't assume a clean scan is proof.
  print('${finding.type.name}: ${finding.observedAt.toIso8601String()} ${finding.metadata}');
}

final subscription = hardening.screenEvents.listen((finding) {
  // Receives platform-observable display/capture state changes, not a poll.
  // Integrity findings come from integrityEvents (see Integrity monitor below).
});
// Cancel when the owning screen/service is disposed.
await subscription.cancel();
```

Set `expectedSigningCertificateSha256` to the signing certificate's SHA-256 digest as hexadecimal, with or without colons; an unset fingerprint disables this check. iOS does not expose the app signing-certificate fingerprint to a sandboxed process, so iOS reports an absent Mach-O code-signature load command, not a pinned certificate mismatch. Plan certificate verification and authoritative integrity decisions on the server.

`HardeningSignal.metadata` is bounded, platform-generated, and intended to contain no user identifiers. `observedAt` is UTC. Unsupported or unavailable checks are omitted rather than reported as clean.

## Explicit integrity reports

`report()` is a foreground, pull-only assessment distinct from `snapshot()` and both event streams. It returns a versioned `IntegrityReport` containing the ordinary heuristic `signals` plus a fixed set of baseline `checks`; it does not change monitor or screen-event subscriptions. A check outcome is `observed`, `not_detected`, `unsupported`, `not_configured`, `unavailable`, or `error`. Do not collapse these states into a clean/secure result: only `not_detected` means the configured comparison ran without a mismatch, and even that is local heuristic evidence.

```dart
final report = await hardening.report(
  baseline: const IntegrityBaseline(
    androidInstallerPackages: {'com.android.vending'},
    androidNativeLibraryDigests: {
      'lib/arm64-v8a/libapp.so': '<64 lowercase SHA-256 hex characters>',
    },
    iosBundledImages: {'Frameworks/App.framework/App'},
    iosTeamIdentifiers: {'AAAAAAAAAA'}, // your Apple team identifiers
  ),
);
for (final check in report.checks) {
  print('${check.id}: ${check.outcome.name} (${check.reason}) ${check.evidence}');
}
for (final signal in report.signals) {
  print('${signal.type.name}: ${signal.metadata}');
}
```

The report schema is `mhk/integrity-report@1`: UTC `observedAt`, `signals` (the existing `HardeningSignal` records), and ordered `checks`, each with `id`, `outcome`, `reason`, and bounded `evidence`, plus `challenge` when you supplied one. There are ten checks. The Android check IDs are `android.signer.matches_expected`, `android.install_source.matches_expected`, `android.native_libraries.match_expected`, `android.debuggable`, `android.app.virtual_host`, `android.app.secondary_profile`, `android.accessibility.control_risk`, and `android.signer.apk_consistent`; `android.app.secondary_profile` is context, because company work profiles are legitimate. The iOS check IDs are `ios.bundled_images.match_expected` and `ios.signing_identity.matches_expected`. Platform-inapplicable checks are explicit `unsupported` records. An empty baseline yields `not_configured`, not a successful match. Check `outcome` and `reason` before using evidence.

The two newest Android checks need no baseline:

- `android.accessibility.control_risk` reports `observed` when an enabled service that is not trusted, not a declared accessibility tool, and not a known system app can read window content, perform gestures, or take screenshots (`controlling_service`). If a service enabled in settings has no details from the system, and no risky service was found, the outcome is `unavailable` (`service_details_unreadable`): a service that is starting or has crashed looks the same as one that a hook hides. Evidence holds counts and booleans, never package names. Below API 31 the tool declaration cannot be read.
- `android.signer.apk_consistent` reports `observed` (`signer_differs_from_apk`) when a signer that `PackageManager` returns is not among the certificates in the APK Signing Block (v2, v3, v3.1) of the installed base APK. It does not verify the signature cryptographically. A v1-only APK is `unavailable`.

`android.app.virtual_host` also uses a `foreign_code` indicator (code mapped from another package). It still needs two indicators for `observed`.

### Bind a report to your server

Pass an optional one-time `challenge` from your server (`^[A-Za-z0-9_-]{16,128}$`):

```dart
final report = await hardening.report(challenge: serverChallenge);
// Send report.payload to the server with the attestation token or assertion.
final requestHash = report.payloadSha256;
```

| Field | Meaning |
| --- | --- |
| `challenge` | The value you supplied; absent otherwise. |
| `payload` | Exact JSON string of the report (schema, `observedAt`, signals, checks, and `challenge`). |
| `payloadSha256` | base64url SHA-256 of the UTF-8 `payload`, without padding (43 characters). |

Use `payloadSha256` as the Play Integrity `requestHash`. Its decoded 32 bytes are the App Attest `clientDataHash`. On the server, hash the received `payload`, compare it with the verified token or assertion, accept each challenge once, and read the findings from `payload`. This stops replay and changes in transit. **It does not prove that the findings are true**, because a hooked app can hash false findings.

An invalid challenge fails: Dart throws `FormatException` before the platform call, Kotlin throws `IllegalArgumentException("invalid_challenge")`, and Swift returns `IntegrityReportError.invalidChallenge`.

If the native core cannot produce the report for another reason, Dart receives a `PlatformException` with the code `report_failed`. On iOS that means the findings could not be encoded as JSON (`IntegrityReportError.payloadEncodingFailed`). Treat it as unknown, not as clean.

On Android, the checks need the attached activity to have window focus. An activity has no focus yet in `onCreate` or `onResume`, or around the first Flutter frame, so `report()` waits up to 2 seconds for it. If a dialog, the notification shade, or another app holds focus for longer, or takes it while the report runs, every Android check is `unavailable` with the reason `app_not_active`. Call `report()` again when your app has focus. A waiting report counts as running, so a second call fails with `report_busy`. If the activity is detached or recreated during the wait, for example by a rotation at launch, the wait ends with `app_not_active`. Without an attached activity there is no wait; a native host must call `attachActivity` first. Flutter's `AppLifecycleState.resumed` does not mean that the window has focus.

On iOS, the checks need an active app. During launch, `report()` waits up to 2 seconds for it in the same way. In the background it does not wait, except when iOS launched the app straight into the background.

A missing or failed report is not a clean one. An attacker can block it, so have your server treat it as unknown.

The native APIs return this same logical report. Kotlin callers use `MobileHardeningKit.report(config: HardeningConfig = HardeningConfig(), baseline: IntegrityBaseline = IntegrityBaseline(), challenge: String? = null, completion: (Result<IntegrityReport>) -> Unit)`; inspect `result.getOrThrow()` in the callback. Swift callers use `kit.report(baseline: IntegrityBaseline = IntegrityBaseline(), challenge: nil) { (result: Result<IntegrityReport, Error>) in ... }`. Both callbacks deliver the result asynchronously on the main thread. On Android, `report()` captures small foreground and UTC facts on the caller thread, then runs the full snapshot and remaining report work exactly once on the existing report worker, not the platform/UI thread. Completion and cancellation semantics are unchanged. This moves potentially expensive full-pass work off that thread; it does not make full passes interval checks or guarantee that reporting cannot affect responsiveness. Kotlin rejects a concurrent report immediately with `report_busy`; Swift delivers `IntegrityReportError.reportBusy` asynchronously. Dart `Future<IntegrityReport> report({IntegrityBaseline baseline = const IntegrityBaseline(), String? challenge})` maps platform errors to `PlatformException`. Serialize calls per kit instance: each core permits only one report in flight, while reports remain independent of stream subscriptions. A report is a single assessment, not a scheduled monitor; the opt-in monitor and independently subscribed screen-event stream retain their separate lifecycle. Screen protection is separately opt-in and must be enabled only for a product-selected sensitive flow, then restored.

The current published native examples intentionally remain on their released dependency. For current-source report consumption, use the owned local lab entrypoints; do not infer that released native dependencies already expose this unreleased API.

Choose Android signer expectations from the certificate on installed builds (for Play App Signing, the app-signing key, not the upload key). Installer package IDs express your own accepted attribution policy, not store policy. Native-library hashes should come from final delivered APK entries, including the applicable ABI/split artifacts; refresh the expected values deliberately with each artifact or signing rotation. Never learn a baseline from the running client. On iOS, maintain the relative paths of expected app-bundle images per build; this is not runtime certificate verification. Full baseline selection and rotation guidance is in the [architecture guide](../docs/architecture/runtime-integrity-report.md#selecting-and-maintaining-baselines).

Where available, consumers may compose these local observations with server-verified Android Play Integrity or iOS App Attest evidence, plus their own authorization and transaction context. The kit does not locally verify either attestation, automatically forward reports, or make the consumer's risk decision.

See the [runtime report architecture and evidence guide](../docs/architecture/runtime-integrity-report.md) for baseline selection, platform trust boundaries, delivery caveats, and verified capability levels.


### Location check

`checkLocation()` reports whether a recent location is marked as mock. It is opt-in, never requests permission, and never returns coordinates.

```dart
// After the app has obtained a location with its own permission.
final check = await MobileHardeningKit().checkLocation();
if (check.outcome == IntegrityCheckOutcome.observed) {
  // Send this to the server as one signal; do not block on it alone.
}
```

Android considers fixes from the past five minutes. iOS returns `unsupported` through Flutter; Swift callers pass a `CLLocation` to `checkLocation(_:)`. A rooted device can hide the mock flag. See the [runtime report guide](../docs/architecture/runtime-integrity-report.md#location-check).

## Integrity monitor

The integrity monitor is **opt-in, report-only, and foreground only**. While subscribed, it re-runs integrity checks on a schedule and reports only findings that are new, changed, or cleared. It never blocks, kills, or alters the app, and it does not run while the app is in the background. `snapshot()` is unchanged and remains the choice for one-off reads.

Screen events and integrity findings are separate streams with separate channels, lifecycles, and costs: `screenEvents` for screenshot, capture, and display changes, and `integrityEvents` for the monitor. A display that is already connected when you start listening gives no event, so call `snapshot()` as well.

### Usage

```dart
final subscription = hardening.integrityEvents(
  const IntegrityMonitorConfig(
    interval: Duration(seconds: 30), // clamped to 5 seconds to 24 hours
    checkOnResume: true,
  ),
).listen((finding) {
  // metadata.change:     detected | changed | cleared
  // metadata.trigger:    start | resume | interval | imageLoad (iOS) | manual
  // metadata.techniques: evidence sources, see "Evidence sources" below
});

// Optional, for example before a sensitive action. No-op unless monitoring.
await hardening.checkIntegrityNow();

// Cancel when the owning screen or service is disposed.
await subscription.cancel();
```

- The first pass (`trigger: start`) reports every current finding as `detected`. Later passes report only `detected`, `changed`, or `cleared` findings. A `cleared` event carries the last known metadata.
- A finding is considered the same when its type, sorted `techniques`, and sorted `artifacts` match; iOS also compares sorted `mountMarkers`. Timestamps are excluded.
- `checkIntegrityNow()` results arrive on `integrityEvents` with `trigger: manual`.
- Native callers use `startMonitoring` / `stopMonitoring` / `checkIntegrityNow` (see [Native integration](#native-integration-no-flutter)). Starting the monitor again replaces the running session.

### Shared subscription and `StateError`

All listeners, on every kit instance in the process, share one native monitor session. While it has listeners, calling `integrityEvents` with a different `IntegrityMonitorConfig`, or from an instance with a different `expectedSigningCertificateSha256` or `trustedAccessibilityPackages`, throws a `StateError`. Each stream returned by `integrityEvents` is bound to the session of its own call. Listening to such a stream while a different session is active fails that subscription with a `StateError` (delivered as an error event), and native monitoring does not start for it. After the last listener cancels, a new configuration is allowed. `screenEvents` share one process-wide native subscription the same way: cancelling one listener never stops another.

### Timing: when each tool can enter the process

Attach timing decides the schedule. Interval passes run only the runtime-attach tier (instrumentation and debugger) to bound cost.

| Tool | Enters | Mid-run attach | Schedule |
| --- | --- | --- | --- |
| Frida attach (frida-server) | any time; ptrace inject then detach | yes | start + resume + interval (+ iOS image load) |
| Frida spawn / Gadget | process start | no | start + resume |
| LSPosed (Zygisk/Riru), Xposed, Zygisk modules | before app specialization | no | start + resume |
| Magisk / KernelSU / APatch, jailbreak | device state before launch | rare (assumed) | start + resume |
| Debugger (JDWP, ptrace, lldb) | any time | yes | start + resume + interval |
| Emulator, signature, dev settings, accessibility | device/app state | settings can change | start + resume |

| Pass (`trigger`) | Tier | When |
| --- | --- | --- |
| `start` | full | on subscribe |
| `resume` | full | app returns to the foreground (when `checkOnResume` is true) |
| `interval` | runtime (instrumentation, debugger) | every `interval` (clamped to 5 s to 24 h) while foregrounded; paused while the Android activity is stopped or the iOS app is not active, and on Android until an activity is attached |
| `imageLoad` (iOS) | runtime (instrumentation) | a matching dyld image loads while subscribed |
| `manual` | full | `checkIntegrityNow()` |

The full tier runs every `snapshot()` check except `screenCaptureActive` and `externalDisplay`, which belong to `screenEvents` only. A runtime pass never clears findings of other types.

### Cost

Measured on one device (POCO F1, Android 12, debug build, before the regex-hoisting fix; single-device, debug-build numbers, not a general benchmark): a runtime-tier interval pass had a median of about 114 ms (max about 134 ms), and a full pass a median of about 197 ms (max about 260 ms). Both run on a background thread. Keep the 30 s default outside sensitive screens, and shorten the interval only while a sensitive screen is open.

### Evidence sources (`techniques`)

Every monitor event and every `snapshot()` finding of these types carries `techniques`, the evidence sources behind it. Use them to weight findings; the kit does not rank them.

| Platform | Type | `techniques` values |
| --- | --- | --- |
| Android | `instrumentation` | `maps`, `threadName`, `memfdExec`, `artSegments`, `port` (reported only when one of these hits); `anonRwx` is supporting evidence only and is never reported alone as Frida |
| Android | `debuggerAttach` | `jdwp`, `tracerPid` |
| Android | `root` | `paths`, `buildTags`, `managerPackage`, `mountinfo` |
| iOS | `instrumentation` | `dyldImage`, `dyldImageLoad` (live image-load observer) |
| iOS | `debuggerAttach` | `pTraced` |
| iOS | `jailbreak` | `paths`, `urlSchemes`, `rootlessPaths`, `mounts` |

### Event metadata

Monitor events use the `snapshot()` metadata for their type, plus `change`, `trigger`, and `techniques`. Android `instrumentation` also carries `tracerPort` (API 28 and below, otherwise 0), `anonRwxCount`, and `artTextSegments`. `artifacts` on `instrumentation` (both platforms) hold file names only, never directory paths: at most 8 entries of at most 120 characters. Android entries are mapping file names, memfd entries such as `memfd:frida-agent-64.so`, and thread entries `thread:<name>`. iOS entries are lowercased image file names.

## Limits of the integrity monitor

- **Detection is a race.** Once Frida or another hooker is attached, it can hook the detector's `/proc` reads, `sysctl`, or `dladdr` calls, or the monitor itself. Renamed agents and ports evade name matching. Treat findings as heuristic evidence, not a security boundary.
- **LSPosed is not detected.** Phase 0 on one device (POCO F1, Android 12 / API 32, LSPosed 1.9.2) found no LSPosed name in maps, threads, fds, or mountinfo, and the Java-side `Class.forName` probes are hidden from both class loaders. The only signal is `artSegments`, a low-confidence heuristic (libart text-segment split) that other hookers may also produce. The kit makes no LSPosed detection claim.
- **`/proc/net` is closed to apps from Android 10.** The Frida port probe (`port`) runs only on API 28 and below. The kit adds no `INTERNET` permission and makes no network connection to check ports.
- **Xcode and lldb set `P_TRACED`.** Debugger findings during development are expected on iOS.
- **False positives.** WebView and JS-engine executable mappings can produce `memfdExec` or `anonRwx`; `jit-cache` memfd mappings are excluded by name. Legitimate SDK method swizzling is not checked.
- **Coverage is partial.** Some combinations are untested (see below). Do not assume a clean pass means no tool is present.

### Recommended backend practice

Client-side checks are bypassable, so decide policy on the server:

- Report findings to your backend, not only to the local UI. Keep the decision logic there.
- Treat a client that stops reporting as suspicious, not as clean.
- On sensitive screens, shorten the interval and call `checkIntegrityNow()` before the action.
- Weigh `techniques`; supporting evidence such as `anonRwx` alone is not Frida evidence.

### Data handling

Findings forwarded to a backend may become personal data under UU PDP (Law 27/2022) once they are linked to a user. The kit keeps data minimal: `artifacts` are capped at 8 entries of at most 120 characters each. Instrumentation artifacts are reduced to file names, so install-specific directories and app container IDs are not reported. The `root` and `jailbreak` artifacts are fixed system paths from the kit's own lists. No device identifiers are added. Your privacy and legal owners decide the lawful basis and retention for any link to a user.

### Untested coverage

These areas have no device or simulator verification yet. They stay listed here and in the release PR until verified.

| Area | Not verified | Needs |
| --- | --- | --- |
| Android API 23–28 | `/proc/net/tcp` port probe, legacy behaviour | API ≤ 28 device |
| Android API 33 and later | monitor and detectors on a physical device; checked on API 34 and 36.1 emulators only | Android 13 or later device |
| iOS Frida attach / spawn | agent visibility in the dyld image list and add-image callback; image name | jailbroken iPhone |
| iOS Frida Gadget | load-command / renamed Gadget detection | re-signed build on a physical iPhone |
| iOS jailbreak tweak runtimes | ElleKit / libhooker / Substitute image names | jailbroken iPhone |
| iOS rootless jailbreak evidence | `rootlessPaths` and `mounts` finding on a jailbroken device and clean result on a stock device; markers come from tool source code only | stock and jailbroken iPhone |
| iOS `P_TRACED` on device | Xcode attach/detach transitions (simulator lldb attach verified) | physical iPhone |
| Android false positives | `memfdExec` / `anonRwx` with WebView or JS engines; `artSegments` on other API levels, ROMs, and other hookers | WebView test app; other devices |
| Android classic Xposed / EdXposed, Frida Gadget (repackaged APK), Magisk DenyList | no setup on the device | dedicated test setups |
| Android `trigger: manual` on a real change | observed only without a change (no duplicates) | rerun with a slower interval |

Resolved by Phase 0: `memfdExec` ships with the `jit-cache` name exclusion, and `mountinfo` is in the `root` start and resume tier.

## Capabilities and platform constraints

| Signal | Android | iOS |
| --- | --- | --- |
| Root / jailbreak | `su`, Magisk/KernelSU paths, test-key build tags, Magisk manager package, and Magisk/Zygisk mount markers in `/proc/self/mountinfo` (`mountinfo`; start and resume passes only) | Common jailbreak files and URL schemes (`paths`, `urlSchemes`); scheme detection requires the app's `LSApplicationQueriesSchemes` allowlist. Rootless-jailbreak files (`rootlessPaths`) and known mounts (`mounts`, with fixed names in `mountMarkers`); `deniedPathCount` counts refused lookups and is not evidence by itself. These two checks do not run on the simulator or on a Mac. Hidden or moved locations are not found |
| Instrumentation | Name tokens matched against the mapping file name only (case-insensitive): `frida-agent`, `frida-gadget`, `libfrida`, `libxposed`, `xposedbridge`, `lsposed`, `libsubstrate`, `libhooker`. Thread names (`gum-js-loop`, `pool-frida`) and executable private `memfd` mappings (`memfdExec`, `jit-cache` excluded). Supporting only: anonymous RWX count. Low confidence: libart text-segment split (`artSegments`, "ART hooked", verified on API 32 only). Frida TCP listener probe (`port`, API 28 and below only). Substrate and libhooker map terms are low-signal. LSPosed name terms are matched but LSPosed detection is not claimed (see [Limits](#limits-of-the-integrity-monitor)). | Loaded-image file names only (last path component, case-insensitive): `fridagadget`, `frida-gadget`, `frida-agent`, `libfrida`, `mobilesubstrate`, `cydiasubstrate`, `libsubstitute`, `substitute-loader`, `ellekit`, `libhooker`. There are no Xposed terms on iOS. Live image-load observer in the monitor (`dyldImageLoad`) |
| Debugger | Runtime debugger attachment: JDWP (`jdwp`) and non-zero `TracerPid` (`tracerPid`). `tracerPid` is not a Frida signal: Frida's ptrace is visible only for about 0.2–0.4 s at attach. | `sysctl` traced-process flag `P_TRACED` (`pTraced`); Xcode's debugger sets it |
| Signature integrity | SHA-256 of installed signing certificate compared with caller-supplied fingerprint | Detects absence of Mach-O code-signature command only; cannot expose/compare signing certificate fingerprint |
| Emulator / simulator | Multiple build-property heuristics | Simulator build environment |
| Accessibility / developer settings | Reports enabled external accessibility packages not caller-trusted, developer options, or ADB | Not exposed by the platform APIs used here |
| Capture / display | Android 14+ screenshot callback and Android 15+ screen-recording state (`screenCaptureActive`, `source: screenRecordingCallback`) while `screenEvents` is listened to; secondary presentation displays (virtual displays included) | Screen recording/mirroring state (`screenCaptureActive`, `source`: `sceneCaptureState` on iOS 17+, else `screenIsCaptured`), screenshot event, and external display connection events |
| Protection helper | Per-option, see [Screen protection](#screen-protection): `FLAG_SECURE` on the attached window, Android 15+ recording-time obscuring, Android 13+ Recents opt-out | Per-option: app-switcher blur, reactive capture cover, and opt-in best-effort capture blanking (unsupported by Apple) |

Detection limitations and false positives are expected. A rooted device may hide artefacts; legitimate development builds, emulators (including their virtual presentation displays), accessibility services, screen sharing, and external displays can produce signals. Android screenshot event detection requires API 34+; screen-recording state events require API 35+ and `DETECT_SCREEN_RECORDING`. Known limitation (per Guardsquare research): the Android 15 recording callback can miss capture that does not go through the system recorder, such as scrcpy and `adb shell screenrecord`, and recordings that started before observation began. Generic Android screen-recording app detection is not available to ordinary apps and is not claimed. `FLAG_SECURE` works from min SDK 24.

## Screen protection

Protection is disabled by default. Every option is independent; enable them only around product-selected sensitive flows, then restore them when leaving that flow. `setScreenProtection` returns the state the platform actually applied, so check `unavailable` instead of assuming a request took effect.

```dart
final state = await hardening.setScreenProtection(
  const ScreenProtection(
    blockCapture: true,
    obscureWhileCaptured: true,
    obscureAppSwitcher: true,
  ),
);
if (state.unavailable.isNotEmpty) {
  // e.g. ['obscureWhileCaptured:apiLevel'] or ['blockCapture:windowNotReady'].
  // Decide in app code whether to proceed; the kit never blocks a flow.
}
try {
  await showSensitiveFlow();
} finally {
  await hardening.setScreenProtection(ScreenProtection.off);
}
```

`ScreenProtectionState` has `captureBlocked`, `obscuresWhileCaptured`, `obscuresAppSwitcher`, and `unavailable` (a list of `<option>:<reason>` strings).

### Platform mapping

| Option | Android | iOS |
| --- | --- | --- |
| `blockCapture` | `FLAG_SECURE` on the attached activity window. Blanks screenshots, recordings, casting, and Recents. On detach, the kit removes the flag only if it added it. | **Best-effort, not supported by Apple.** Hosts the key window's layer in the secure-text-entry sublayer of an off-screen `UITextField`. Skipped on an iOS app running on a Mac. The original layer tree is restored on disable and teardown. |
| `obscureWhileCaptured` | API 35+: adds `FLAG_SECURE` only while `WindowManager.addScreenRecordingCallback` reports a visible screen recording, then restores it. Below 35: reported applied only if `blockCapture` is also on (it already covers recording), otherwise `unavailable` (`apiLevel`). | Covers the key window with an opaque view while the screen is recorded, mirrored, or AirPlayed. iOS 17+ uses the scene capture state; iOS 15–16 use `UIScreen.isCaptured`. **Reactive: the first frames of a capture can leak.** |
| `obscureAppSwitcher` | API 33+: `Activity.setRecentsScreenshotEnabled(false)`. Below 33: reported applied only if `blockCapture` is also on (`FLAG_SECURE` already hides Recents), otherwise `unavailable` (`apiLevel`). | Blurs the key window while the app is inactive and removes the blur when it becomes active. |

### `unavailable` reasons

The list is empty when every requested option was applied. Entries are `<option>:<reason>`; the reasons each platform emits are:

| Platform | Reasons |
| --- | --- |
| Android | `noActivity` (no activity attached yet; re-applied on `attachActivity`), `apiLevel` (`obscureWhileCaptured` below API 35 or `obscureAppSwitcher` below API 33, without `blockCapture`) |
| iOS | `iosAppOnMac`, `noWindow`, `windowNotReady`, `secureLayerUnavailable` (all for `blockCapture`; `noWindow` and `windowNotReady` are retried each time the app becomes active, and the core's `screenProtectionState` reflects the retry) |

### Warnings and limits

- **iOS `blockCapture` is best-effort.** It relies on undocumented UIKit behaviour, is **not supported by Apple**, and may stop working or misbehave in any iOS release. Never describe it as a guarantee, and verify it on the iOS versions you ship.
- **iOS `obscureWhileCaptured` is reactive.** The cover appears after the system reports capture, so the first frames can leak.
- **Android `FLAG_SECURE` is per window.** Flutter dialogs and bottom sheets render in the Flutter activity's window and are covered. Native dialogs, `PopupWindow`s, Toasts, separate activities, and `SurfaceView`s are not: give them their own `FLAG_SECURE` (or `SurfaceView.setSecure(true)`).
- **Android recording callback gaps.** `obscureWhileCaptured` depends on the Android 15 recording callback and inherits its blind spots (scrcpy, `adb shell screenrecord`, recordings that started before observation). Use `blockCapture` for flows that must not be recorded.
- **Out of scope.** Nothing here defeats an external camera, root/LSPosed/Frida modules that strip `FLAG_SECURE`, or jailbreak tweaks. Correlate with the `root` and `instrumentation` signals instead.

## Interaction protection

Opt-in protection against overlays, obscured touches, and accessibility services. It is disabled by default and independent of screen protection, the event streams, the monitor, and `report()`. Enable it on sensitive screens and check `unavailable`.

```dart
final state = await hardening.setInteractionProtection(
  const InteractionProtection(
    hideOverlays: true,
    filterObscuredTouches: true,
    restrictAccessibility: true,
  ),
);
// state.overlaysHidden, state.obscuredTouchesFiltered,
// state.accessibilityRestricted, state.unavailable
await hardening.setInteractionProtection(InteractionProtection.off);
```

Each call replaces the previous request.

| Option | Android | iOS | `unavailable` reasons |
| --- | --- | --- | --- |
| `hideOverlays` | `Window.setHideOverlayWindows(true)`, API 31+. Hides non-system overlay windows. The library merges the normal permission `HIDE_OVERLAY_WINDOWS`. | Nothing applied | `apiLevel`, `noActivity`, `permission` (your manifest removed `HIDE_OVERLAY_WINDOWS`); iOS `platform` |
| `filterObscuredTouches` | `filterTouchesWhenObscured` on the activity's decor view. | Nothing applied | `noActivity`; iOS `platform` |
| `restrictAccessibility` | Marks the decor view as accessibility data sensitive, API 34+. The platform also blocks injected gestures from API 36. | Nothing applied | `apiLevel`, `noActivity`; iOS `platform` |

- On API 34+ the platform treats a view that filters obscured touches as accessibility data sensitive, so `accessibilityRestricted` can be `true` when you requested only `filterObscuredTouches`.
- `restrictAccessibility` (and, on API 34+, `filterObscuredTouches`) can affect UI test tools and assistive or password apps that are not declared accessibility tools. Test these flows before release.
- Turning an option off, or detaching the activity, restores the original value. A request made without an activity is applied on attach.
- `restrictAccessibility` does not block screenshots taken by an accessibility service. Combine it with `blockCapture`.
- Dialogs and other native windows need their own handling.
- Turning `hideOverlays` off shows overlays again only if the kit hid them. If your app had already hidden them, the kit leaves that setting.
- `overlaysHidden: true` means that the window asks the system to hide overlays; an app cannot see whether the system did. On an API 34 emulator the platform left an overlay visible after a rotation that recreated the activity. On API 34 only, the kit therefore repeats the request 1 and 3 seconds after the activity resumes. This hid the overlay in 95 of 98 emulator runs with rotations or a landscape launch, after up to about 3.5 seconds in the runs that recorded the time. In the other 3, all landscape launches under heavy load, it was still visible after 8 seconds or more. Each repeat can show overlays for about one frame. Use `filterObscuredTouches` together with `hideOverlays`: it dropped the touches that an overlay obscured in that time.
- **Flutter widgets are covered.** Flutter exposes its widgets to accessibility services as virtual nodes below its own view, and the flag on the decor view also applies to them. On emulators, a service that is not a declared accessibility tool could not read or click Flutter or native controls on API 34, 35, 36.1, and 37.1. Its injected gestures still reached the app on API 34 and 35, and were blocked on API 36.1 and 37.1. A declared accessibility tool and `uiautomator` kept full access in every case. Not checked: API 36.0, physical devices, manufacturer builds, platform views, and add-to-app screens.

## Migrating from 0.2.x

0.3.0 was never released; 0.4.0 contains its screen-protection redesign together with the integrity monitor. Android consumers must move to AGP 9.0.1 or later, `compileSdk` 36, and min SDK 24; Flutter consumers need Flutter 3.47.8 / Dart 3.13.7 (see [Requirements](#requirements)).

**Screen protection.** `setScreenProtectionEnabled` is removed (the Flutter channel now answers `notImplemented` for it). Its boolean meant different things per platform, so there is no shorthand.

| 0.2.x | 0.4.0 equivalent |
| --- | --- |
| `setScreenProtectionEnabled(true)` on Android | `setScreenProtection(ScreenProtection(blockCapture: true))` |
| `setScreenProtectionEnabled(true)` on iOS | `setScreenProtection(ScreenProtection(obscureAppSwitcher: true))` |
| `setScreenProtectionEnabled(false)` | `setScreenProtection(ScreenProtection.off)` |
| Recommended for sensitive flows | `ScreenProtection(blockCapture: true, obscureWhileCaptured: true, obscureAppSwitcher: true)` and check `state.unavailable` |

**Events and integrity checks.** `stream` was a `@Deprecated` alias of `screenEvents` in 0.4.0 and is removed in 0.5.0. Native `startObserving` / `stopObserving` now cover screen events only.

| 0.2.x | 0.4.0 |
| --- | --- |
| `kit.stream.listen(...)` | `kit.screenEvents.listen(...)` (`stream` is removed in 0.5.0) |
| Periodic `snapshot()` in app code | `kit.integrityEvents(IntegrityMonitorConfig(interval: ...)).listen(...)`; keep `snapshot()` for one-off reads |
| `snapshot()` before a sensitive action | unchanged, or `checkIntegrityNow()` while monitoring |

`../example/` holds one sample per integration style: `../example/flutter` (Flutter app), `../example/android` (native Android), and `../example/ios` (native iOS, SPM). The Flutter app runs a scan, displays current findings, subscribes to display/capture events, and toggles the opt-in protection helper. Run it on an Android or iOS device/simulator with `cd example/flutter && flutter run`.

The [Flutter sample](../example/flutter/README.md) also demonstrates kit observations alongside independently verified Android Play Integrity verdicts and sample-owned decision policies. Its [Go verification backend](../example/play_integrity_server/README.md) keeps Google credentials server-side. This integration lives entirely in the examples; Play Integrity is not a kit dependency or an offline root detector.


## Testing signal triggers

### Prepare instrumentation test tools

These tools are optional, external test-lab utilities; they do not become package dependencies. Use only disposable, authorized test devices. Rooting, injecting modules, or loading instrumentation can crash or compromise a device.

#### Frida host tools

Install the Frida CLI in an isolated host Python environment and check its version:

```sh
python3 -m venv ~/.venvs/mobile-hardening-frida
source ~/.venvs/mobile-hardening-frida/bin/activate
python -m pip install --upgrade frida-tools
frida --version
```

Use the same Frida version for the host tools and device-side server/Gadget. See the [official Frida Android](https://frida.re/docs/android/), [iOS](https://frida.re/docs/ios/), and [release](https://github.com/frida/frida/releases) instructions.

#### Android: Frida server and Xposed-compatible frameworks

Use a disposable rooted emulator/device. Check its ABI with `adb shell getprop ro.product.cpu.abilist`; download the matching `frida-server` asset for that ABI and the same version shown by `frida --version`, extract it, and name it `frida-server`.

```sh
adb root # only on emulator images that support root adb
adb push frida-server /data/local/tmp/frida-server
adb shell "chmod 755 /data/local/tmp/frida-server"
adb shell "/data/local/tmp/frida-server >/dev/null 2>&1 &"
frida-ps -U
```

If `adb root` is unavailable on a rooted production build, start the server through `su`:

```sh
adb shell "su -c '/data/local/tmp/frida-server >/dev/null 2>&1 &'"
```

Keep it running while the example is open and tap **Scan now**; this detector checks for Frida mappings and thread names. The listener probe on ports 27042/27043 runs only on API 28 and below, because Android 10 and later close `/proc/net` to apps.

`adb root` alone may not trigger the `root` signal; that detector needs a recognized root artifact or build tag, as noted in the Android trigger table below.

For Xposed/LSPosed, use a disposable image rooted with [Magisk](https://topjohnwu.github.io/Magisk/install.html) and follow the [LSPosed installation guide](https://github.com/LSPosed/LSPosed/wiki/How-to-use-it). Enable a compatible module and scope it only to the example package `com.mekari.mobile_hardening_kit_example`; force-stop and relaunch the example before scanning. The detector matches the file names of app process mappings against `libxposed`, `xposedbridge`, and `lsposed`, so installing the framework alone may not produce a finding if no matching mapping is exposed. Xposed-compatible frameworks apply to Android, not iOS.

#### iOS: Frida

On a jailbroken test device, install Frida using its [official iOS instructions](https://frida.re/docs/ios/) and confirm the host can see the device with `frida-ps -U`. On a non-jailbroken device, use a development-signed debuggable build; Frida's official workflow injects Gadget into debuggable apps and Xcode mounts the Developer Disk Image. Use `frida-ps -U` to find the sample process, then attach with `frida -U -n Runner`. Keep Gadget's loaded image file name recognizable (for example, `FridaGadget`) because this detector matches loaded image file names against the tokens listed under Capabilities. Tap **Scan now**, then detach when finished. There is no Xposed setup for iOS.

Stop Frida and disable/uninstall test modules after testing. Root/jailbreak and instrumentation findings remain heuristic: a tool may be installed yet not expose a name or path this kit recognizes.

### Launch the example

From the repository root, start the example on a device or simulator:

```sh
cd example/flutter
flutter pub get
flutter devices
flutter run -d DEVICE_ID   # add --flavor standard on Android
```
The example takes a snapshot on launch and subscribes to `screenEvents`. After changing a device setting, tap **Scan now** to refresh snapshot findings. Screenshot and display changes arrive through `screenEvents`; keep the app open and leave the protection switch off while testing screenshot events. A signal may be absent when a platform or device cannot expose that check.

### Android

Use an API 34+ emulator or device for screenshot-event testing.

On the Android 17/API 37 emulator, **Scan now** reported `emulator` (`indicatorCount: 2`) and `devModeEnabled` (`usbDebugging: true`).

![Android 17 emulator showing emulator and devModeEnabled findings](../docs/images/android-emulator-detection.jpg)

On the rooted POCO F1 (Android 12/API 32), **Scan now** reported `root` with `managerPackage: "com.topjohnwu.magisk"` and, while Frida 17.18.0 was attached, `instrumentation` with the artifact `/memfd:frida-agent-64.so`. The screenshot below predates the file-name-only artifacts, so it shows the full path form; current builds report `memfd:frida-agent-64.so`. It shows those findings alongside `accessibilityUnrecognized` and `devModeEnabled`.

![POCO F1 detecting root and Frida instrumentation](../docs/images/poco-frida-instrumentation.jpg)

LSPosed was active on the device, but its manager had no modules enabled or scoped for this app; this run did not produce an Xposed/LSPosed injection finding.

On Android 12, SELinux denied the sample's `/proc/net/tcp` read, so `tracerPort` remained `0`; the Frida mapping was detected independently.

Integrity monitor results on the same POCO F1 (Android 12, run from the app's own `untrusted_app` domain): with Frida attached at a 5 s interval, `instrumentation` was reported about 3 s after attach and cleared about 2 s after detach. A Frida spawn was caught on the start pass. The LSPosed module load appeared only as the low-confidence `artSegments` technique (`artTextSegments` 15), and it disappeared when the module was disabled. No interval passes ran while the app was backgrounded, and a `resume` pass ran on return. `trigger: manual` was observed only without a change, so it produced no duplicate events; a real change is not yet verified (see [Untested coverage](#untested-coverage)).

### Capabilities

| Signal | Trigger |
| --- | --- |
| `emulator` | Run on an Android emulator and tap **Scan now**. Emulator heuristics vary by system image. |
| `devModeEnabled` | Enable **Developer options** or **USB debugging** in Android Settings, return to the app, and scan. |
| `debuggerAttach` | Attach an Android Studio **native** debugger to the running app process, then scan. The Dart/Flutter debugger alone may not attach a Java debugger. |
| `accessibilityUnrecognized` | Enable an accessibility service such as TalkBack, then scan. The example supplies no trusted-package allowlist, so enabled external services are included in the signal metadata. Turn the service off afterward. |
| `screenshotTaken` | On Android 14/API 34 or later, take a device screenshot while the example is foregrounded. The signal is delivered by `screenEvents`, not by a later snapshot. |
| `externalDisplay` | Connect or cast to a secondary display that Android exposes as a presentation display. Emulator virtual presentation displays can also produce this finding. |
| `signatureMismatch` | For a local-only test, pass a deliberately incorrect 64-character SHA-256 value to `MobileHardeningKit(expectedSigningCertificateSha256: ...)` in `../example/flutter/lib/main.dart`, rebuild, and scan. Remove the test value afterward; do not commit it. |
| `root`, `instrumentation` | These require a test environment with a recognized root artifact/build tag or instrumentation library/listener. There is no reliable standard-emulator toggle; use only an isolated, authorized test device. |

To trigger `signatureMismatch`, temporarily replace the example's `_kit` initializer with this deliberately incorrect test fingerprint, then rebuild and scan:

```dart
final MobileHardeningKit _kit = MobileHardeningKit(
  expectedSigningCertificateSha256:
      '0000000000000000000000000000000000000000000000000000000000000000',
);
```

Make sure the test value differs from the app's actual signing-certificate fingerprint; a matching value will not trigger the finding.

Restore `MobileHardeningKit()` after the test; do not commit the test fingerprint.

Android 15+ reports screen-recording state as `screenCaptureActive` (`source: screenRecordingCallback`) while the example's `screenEvents` listener is subscribed; it can miss scrcpy, `adb shell screenrecord`, and recordings that started before observation. The Android screenshot callback only reports user screenshot events on API 34+ while the example's `screenEvents` listener is subscribed.

### iOS

Run the example in the iOS Simulator or on a test device. The simulator reports `emulator` (the signal type is shared across platforms).

### Capabilities

| Signal | Trigger |
| --- | --- |
| `debuggerAttach` | Run the app from Xcode using the Debug configuration, or attach Xcode's debugger to the running app, then tap **Scan now**. |
| `screenshotTaken` | On a physical iPhone/iPad, take a screenshot with the hardware buttons while the example is foregrounded. The notification arrives through `screenEvents`. |
| `screenCaptureActive` | Start screen recording or screen mirroring from Control Center; stop it to observe the state change. `metadata.source` is `sceneCaptureState` on iOS 17+ and `screenIsCaptured` on iOS 15–16. |
| `externalDisplay` | Connect an external display or start AirPlay mirroring, then observe `screenEvents` (or scan while it is connected). |
| `jailbreak`, `instrumentation` | These need a jailbroken or instrumented test environment exposing one of the implementation's recognized artifacts. They have no standard Simulator trigger. |

The iOS `signatureMismatch` check only reports a missing Mach-O code-signature command; it cannot compare signing certificates. A normally signed iOS app cannot safely be made unsigned just to trigger this finding. iOS does not expose Android's accessibility/developer-setting checks.

### Test the separate screen-protection helper

The **Protect sensitive display content** switch is independent of signal detection. The Flutter sample applies all three options (`blockCapture`, `obscureWhileCaptured`, `obscureAppSwitcher`) and lists any `unavailable` entries. On Android, `blockCapture` sets `FLAG_SECURE` for the app window, preventing screenshots while enabled. On iOS, the app-switcher blur and reactive capture cover apply; `blockCapture` is best-effort and not supported by Apple. Turn protection off before testing screenshot signals. The two screenshots below were captured with the 0.2.x single toggle (Android `FLAG_SECURE`, iOS app-switcher blur).

With protection enabled and the app switcher open, the POCO F1 (Android 12/API 32) showed a blank app preview, while the iPhone 17 Pro Simulator (iOS 26.4) showed an obscured snapshot:

| POCO F1 | iPhone 17 Pro Simulator |
| --- | --- |
| ![POCO F1 overview with the protected app preview blank](../docs/images/poco-android-secure-display.jpg) | ![iOS app switcher with the protected app snapshot obscured](../docs/images/ios-secure-display-simulator.png) |

## Development

```sh
cd kit
flutter pub get
flutter analyze
flutter test
cd ../example/flutter && flutter pub get && flutter build apk --debug --flavor standard
```

Run package development commands from `kit/`; the repository root `Package.swift` continues to build the same iOS core from `kit/ios`. Consult the workspace [migration notice](../README.md) for Git dependency changes. Update `kit/CHANGELOG.md` before each kit release.
