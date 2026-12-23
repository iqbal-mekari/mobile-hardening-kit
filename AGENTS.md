# Repository Guidelines

The reusable Flutter plugin and native Android/iOS cores live in `kit/`; the Flutter consumer app remains in `example/flutter/`. The Swift package manifest stays at the repository root and targets sources under `kit/ios/`.

## Project Overview

`mobile_hardening_kit` is a Flutter plugin that gathers client-side integrity, display, and capture signals on Android and iOS. It reports heuristic observations only; it must not block flows or be treated as a security boundary. Flutter 3.47.8 (Dart 3.13.7) is pinned in CI and in each Flutter project's `.fvmrc`; Android minimum SDK is 24 and iOS deployment target is 15.0.

## Architecture & Data Flow

- `kit/lib/mobile_hardening_kit.dart` is the public API. It sends point-in-time requests and protection toggles over the `mobile_hardening_kit` `MethodChannel`, and exposes two shared broadcast streams: `screenEvents` (screen events from `mobile_hardening_kit/events`) and `integrityEvents(config)` (monitor findings from `mobile_hardening_kit/integrity_events`).
- `kit/lib/src/hardening_signal.dart` defines shared signal types and observation records. Keep map fields (`type`, `observedAt`, `metadata`) aligned across Dart, Kotlin, and Swift; snapshots contain at most one record per signal type, while event streams can repeat types for state transitions.
- Detection and lifecycle logic lives in Flutter-free native cores: `kit/native/android/core` (Kotlin, standalone Gradle library; its sources are also compiled into the Flutter Android module via a `srcDirs` entry in `kit/android/build.gradle`) and `kit/ios/Classes/Core` (Swift; exposed by root `Package.swift` and compiled by the pod). `MobileHardeningKitPlugin` on each platform is only a channel adapter; add or change checks in the core, never in the adapter or Dart. Cores expose `snapshot`, `report`, `startObserving`/`stopObserving`, `startMonitoring`/`stopMonitoring`/`checkIntegrityNow` (the integrity monitor, in a separate `IntegrityMonitor` type), and opt-in screen and interaction protection, and emit the same `type`/`observedAt`/`metadata` schema. CocoaPods ignores `..` globs and symlinked dirs, so keep iOS core files inside `kit/ios/`.
- `example/flutter/lib/main.dart` shows the consumer flow: snapshot, subscribe/cancel, and opt-in protection. There is no state-management or dependency-injection framework.
- Checks are best-effort: unsupported checks are omitted, unknown signal types fail decoding with `FormatException`, and findings must not be interpreted as proof of device integrity. iOS cannot expose a signing certificate fingerprint, and iOS has no supported API to prevent screenshots (capture blanking via `blockCapture` is opt-in, best-effort, and unsupported by Apple); Android presentation-display findings can include virtual displays.

## Key Directories

- `kit/lib/`, `kit/lib/src/` — public Flutter API and shared signal model.
- `kit/android/src/main/kotlin/` — Flutter Android adapter; `kit/android/build.gradle` configures the plugin library. `kit/native/android/` — standalone native Android Gradle project (`:core`, Maven publishing, own wrapper).
- `kit/ios/Classes/` — Flutter iOS adapter; `kit/ios/Classes/Core/` — native Swift core (`MobileHardeningKit.swift`, `ScreenProtection.swift`, `SecureCaptureContainer.swift`, `IntegrityMonitor.swift`, `ImageLoadObserver.swift`, `SigningIdentity.swift`, `LocationCheck.swift`, `ReportPayload.swift`, `InteractionProtection.swift`, `JailbreakEvidence.swift`, `ActivationWait.swift`) and `PrivacyInfo.xcprivacy`; `kit/native/android/core/src/main/kotlin/.../IntegrityMonitor.kt` is the Android monitor; `kit/ios/mobile_hardening_kit.podspec` — CocoaPods integration; root `Package.swift` — SwiftPM product `MobileHardeningKit`.
- `example/flutter/` — Flutter sample app (with its own `android/`, `ios/`, `xposed_probe/`); `example/android/` — native Android sample consuming the released AAR from the GitHub Release assets (`mhkVersion` in `gradle.properties`; `-PmhkUseMavenLocal` for unreleased builds); `example/ios/` — native iOS SwiftUI sample consuming the tagged sources via a remote SPM reference (exact version in the Xcode project). Both track the latest release: after tagging, bump `mhkVersion` and the iOS requirement, and commit the refreshed `Package.resolved`. Keep sample UI dependency-free.
- `kit/test/`, `example/flutter/test/` — Dart package tests and example widget test. `kit/native/android/core/src/test/` — Robolectric tests for the Android core. `kit/android/src/test/` — Robolectric tests for the Flutter Android adapter. `kit/ios/Tests/MobileHardeningKitTests/` — hostless XCTest for the Swift core (SPM test target). `example/flutter/ios/RunnerTests/` — XCTest for the Flutter iOS adapter.
- `docs/security/attack-coverage.md` — every attack the kit handles, with explanation, limits, and sources.
- `tool/` — coverage gate scripts used by CI.
- `.github/workflows/` — pull-request CI and tagged Android release automation.

## Development Commands


Run kit package commands from `kit/`; Flutter example commands from `example/flutter/`:

```sh
(cd kit && flutter pub get && flutter analyze --fatal-infos && flutter test)
(cd example/flutter && flutter pub get && flutter analyze --fatal-infos && flutter test)
(cd example/flutter && flutter run)                 # requires a connected device/simulator; add --flavor standard on Android
(cd example/flutter && flutter build apk --debug --flavor standard)
(cd example/flutter && flutter build apk --release --flavor standard)
```

Lint, test, and coverage per platform (all run in CI on every pull request):

```sh
# Dart
dart format --output=none --set-exit-if-changed kit/lib kit/test example/flutter/lib example/flutter/test
(cd kit && flutter test --coverage) && python3 tool/check_lcov.py kit/coverage/lcov.info 95

(cd kit/native/android && ./gradlew :core:lintDebug :core:testDebugUnitTest :core:coverageVerification)
# Android Flutter adapter (run after `flutter build apk --debug --flavor standard` in example/flutter)
(cd example/flutter/android && ./gradlew :mobile_hardening_kit:lintDebug :mobile_hardening_kit:testDebugUnitTest :mobile_hardening_kit:coverageVerification)

xcrun swift-format lint --strict --recursive Package.swift kit/ios/Classes kit/ios/Tests example/ios/MobileHardeningKitSample example/flutter/ios/RunnerTests example/flutter/ios/Runner/AppDelegate.swift
xcodebuild test -scheme MobileHardeningKit -destination 'platform=iOS Simulator,name=iPhone 17' -enableCodeCoverage YES -resultBundlePath /tmp/spm.xcresult
for f in MobileHardeningKit.swift ScreenProtection.swift SecureCaptureContainer.swift IntegrityMonitor.swift ImageLoadObserver.swift IntegrityReport.swift BundledImageAssessment.swift SigningIdentity.swift LocationCheck.swift ReportPayload.swift InteractionProtection.swift JailbreakEvidence.swift ActivationWait.swift; do python3 tool/check_xccov.py /tmp/spm.xcresult $f 95; done
```
On macOS, build the iOS example with `cd example/flutter && flutter build ios --simulator --no-codesign`. Run the Flutter iOS adapter tests from `example/flutter/ios/` with `xcodebuild test -workspace Runner.xcworkspace -scheme Runner -destination 'platform=iOS Simulator,name=iPhone 17' -enableCodeCoverage YES -resultBundlePath /tmp/runner.xcresult`, then `python3 tool/check_xccov.py /tmp/runner.xcresult MobileHardeningKitPlugin.swift 90`. Format Dart with `dart format kit/lib kit/test example/flutter/lib example/flutter/test`; format Swift with `xcrun swift-format format --in-place` on the files listed above. Use Flutter's bundled Dart for formatting so CI and local output agree.

## Code Conventions & Common Patterns

- Follow `analysis_options.yaml` (`flutter_lints`) and `dart format`. Use `snake_case.dart` files, `PascalCase` types, and `lowerCamelCase` members.
- Keep the Dart/native boundary small and explicit. Native snapshots and events use the same map schema; timestamps are UTC and metadata should be bounded and contain no user identifiers.
- Use `Future` for method-channel operations and `Stream<HardeningSignal>` for event changes; cancel `StreamSubscription`s when their owner is disposed. Protection is opt-in and separate from event listening.
- Keep signal detection heuristic and platform-specific. Do not silently turn unsupported checks into clean findings or add enforcement decisions. iOS capture blanking (`blockCapture`) is opt-in, best-effort, and unsupported by Apple; never describe it as guaranteed.
- Avoid new package dependencies. Runtime dependencies should remain Flutter SDK-only; `flutter_lints` is a Flutter-maintained development dependency.
- Keep the two event streams separate. Screen events (`startObserving`, `mobile_hardening_kit/events`, `screenEvents`) and integrity findings (`startMonitoring`, `mobile_hardening_kit/integrity_events`, `integrityEvents`) use separate channels and native lifecycles. Subscribing to one must never start the other's native work.
- Never add a new `HardeningSignalType` without updating the Dart enum in `kit/lib/src/hardening_signal.dart` first. Older decoders throw `FormatException` on unknown types. Map new evidence to an existing type and describe it in `metadata.techniques`.
- `report()` sends a fixed, ordered list of check IDs that Dart decodes strictly. Adding one means changing `kit/lib/src/integrity_report.dart`, both native cores, `mhk-bulwark/internal/model/contracts.go`, and `catalog/catalog.json` together. `checkLocation()` stays separate: never read location from `report`, `snapshot`, or the monitor.
- The iOS dyld add-image callback is registered once per process (there is no unregister API). Its callback must stay copy-and-enqueue only: no allocation-heavy Swift work, UIKit, or logging inside it.
- `report()` replies carry `payload` (the exact JSON of the report) and `payloadSha256` (base64url, unpadded). Compute both from the final report, and never add fields to the reply that the payload lacks. The hash binds a report to a server challenge and an attestation token; never describe it as proof that the findings are true.
- Interaction protection (`setInteractionProtection`) is opt-in and separate from screen protection. Report what the platform applied, restore the host's original values, and list anything not applied in `unavailable`. iOS has no equivalent.
- Every attack the kit detects or prevents has an entry in `docs/security/attack-coverage.md` with a short explanation, its main limit, and a source link. Add or update the entry in the same change as the detector or protection, and keep the page linked from both READMEs.
- Never claim LSPosed detection. The only LSPosed-related signal is the low-confidence `artSegments` heuristic (libart text-segment split), verified on one device. Describe it that way in code comments, docs, and release notes.

## Important Files

- `kit/pubspec.yaml` — package identity, SDK constraints, dependencies, and plugin registration.
- `kit/lib/mobile_hardening_kit.dart`, `kit/lib/src/hardening_signal.dart` — public contract and shared model.
- `kit/android/src/main/kotlin/com/mekari/mobile_hardening_kit/MobileHardeningKitPlugin.kt`, `kit/ios/Classes/MobileHardeningKitPlugin.swift` — native collectors and protection helpers.
- `example/ios/RunnerTests/RunnerTests.swift` — native iOS behavior checks.
- `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `kit/CHANGELOG.md` — CI gates, tag release, and release notes source. Release tags are bare semver (`X.Y.Z`, e.g. `0.2.0`); the tag must match `kit/pubspec.yaml`, the podspec, and the Android core default version (`kit/native/android/core/build.gradle`), and needs a matching `## [X.Y.Z]` changelog heading. The tag workflow publishes the Android AAR to GitHub Packages and attaches it to the GitHub Release; iOS and Flutter consume tagged sources.

## Runtime/Tooling Preferences
Use Flutter/Dart and Pub; CI installs Flutter 3.47.8 directly from the official repository and fails if `kit/.fvmrc` or `example/flutter/.fvmrc` differ from `FLUTTER_VERSION` (keep both in sync; use `fvm flutter` locally). Package floors are `flutter: '>=3.47.8'` and `sdk: '>=3.13.7 <4.0.0'`; other dependencies are pinned exactly. No Node, Bun, or npm; the Python coverage gates remain in root `tool/`. iOS builds/XCTest require Xcode/CocoaPods on macOS; Android wrappers are in `kit/native/android`, `example/android`, and `example/flutter/android`. Android uses AGP 9.0.1, Gradle 9.1.0, Kotlin 2.3.20, JDK 17, and compileSdk 36. The example depends on the package through `path: ../../`.

## Testing & QA
- Every platform has lint, tests, and a coverage gate on every pull request: Dart (>=95% lines), Android core (>=95% lines / 80% branches), Android Flutter adapter (>=95% lines / 60% branches), iOS core (>=95% lines per listed core file), and iOS Flutter adapter (>=90% lines).
- Android gates fail if no coverage data exists. Do not lower thresholds; add tests. New detector logic belongs in the core behind injectable seams (`FileAccess` on Android, `HardeningProbe` and `SecureCaptureContainer` on iOS).
- iOS core tests are hostless; do not move them into a hosted target.
- Every new iOS core file must be added to the per-file `check_xccov.py` loop in `.github/workflows/ci.yml`. It currently covers MobileHardeningKit.swift, ScreenProtection.swift, SecureCaptureContainer.swift, IntegrityMonitor.swift, ImageLoadObserver.swift, IntegrityReport.swift, BundledImageAssessment.swift, SigningIdentity.swift, LocationCheck.swift, ReportPayload.swift, InteractionProtection.swift, JailbreakEvidence.swift, and ActivationWait.swift; add any later core files from the runtime implementation plan.
- Do not equate passing tests with 100% line coverage. Before changing a platform collector or channel contract, verify the corresponding native build or simulator/device path as well as Dart tests.

