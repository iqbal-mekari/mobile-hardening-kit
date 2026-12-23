# Runtime integrity report

`MobileHardeningKit.report` is an explicit, pull-only API for collecting a point-in-time snapshot and a fixed set of platform integrity assessments. It complements the existing event streams; it does not turn observations into a security boundary. Signals and checks are evidence for application policy, not proof that a device or process is trustworthy. For each attack, its limits, and sources, see [attack coverage](../security/attack-coverage.md). Do not use a clean report as the sole basis for granting access or an observed heuristic as the sole basis for denying a user.

## API

Dart callers use the exported baseline and report types:

```dart
Future<IntegrityReport> report({
  IntegrityBaseline baseline = const IntegrityBaseline(),
  String? challenge,
}) async
```

The native implementations expose the corresponding call shape:

```kotlin
fun report(
  config: HardeningConfig = HardeningConfig(),
  baseline: IntegrityBaseline = IntegrityBaseline(),
  challenge: String? = null,
  completion: (Result<IntegrityReport>) -> Unit,
)
```

```swift
public func report(
  baseline: IntegrityBaseline = IntegrityBaseline(),
  challenge: String? = nil,
  completion: @escaping (Result<IntegrityReport, Error>) -> Void
)
```

Dart's instance configuration (expected Android signing-certificate SHA-256 and trusted accessibility package IDs) is forwarded with the report request. The baseline is validated and copied before the platform call; invalid values fail rather than silently becoming an empty baseline. iOS native completion is delivered on the main queue. Native errors, including a busy or cancelled report, are surfaced as failures; Dart also rejects a missing or malformed native response.

## Report shape and outcomes

The wire schema is `mhk/integrity-report@1`:

```json
{
  "schema": "mhk/integrity-report@1",
  "observedAt": "UTC timestamp",
  "signals": [],
  "checks": [
    {"id":"…", "outcome":"…", "reason":"…", "evidence":{}}
  ],
  "challenge": "only when supplied"
}
```

`observedAt` is the report's UTC timestamp. `signals` contains the platform snapshot, in detector order, with at most one signal per type. `checks` contains ten fixed entries in this order: `android.signer.matches_expected`, `android.install_source.matches_expected`, `android.native_libraries.match_expected`, `ios.bundled_images.match_expected`, `android.debuggable`, `android.app.virtual_host`, `android.app.secondary_profile`, `ios.signing_identity.matches_expected`, `android.accessibility.control_risk`, `android.signer.apk_consistent`. Each check carries a stable ID, outcome, reason, and JSON evidence object. The Dart decoder enforces the schema, UTC timestamps, known outcomes and IDs, unique signals, and fixed check order.

Outcomes are `observed`, `not_detected`, `unsupported`, `not_configured`, `unavailable`, and `error`. They are deliberately distinct: `unsupported` means this platform/runtime does not implement that check; `not_configured` means the required expected value was not supplied; `unavailable` means the check could not obtain evidence (for example, no installer attribution); `error` means an attempted check failed; `observed` means evidence disagreed with the expectation; `not_detected` means the available evidence matched or did not find the condition. Neither `not_detected` nor `unsupported` means globally clean.

## Binding a report

`challenge` is optional: a server value that matches `^[A-Za-z0-9_-]{16,128}$`. An invalid value gives `invalid_challenge` (Dart `FormatException` before the platform call, Kotlin `IllegalArgumentException`, Swift `IntegrityReportError.invalidChallenge`).

The native report and the channel reply also carry two values. Both are always present:

- `payload`: the exact JSON string of the final report map (`schema`, `observedAt`, `signals`, `checks`, and `challenge` when supplied). It never contains `payload` or `payloadSha256`.
- `payloadSha256`: base64url, without padding, of SHA-256 over the UTF-8 bytes of `payload`. It can be the Play Integrity `requestHash`; its decoded 32 bytes can be the App Attest `clientDataHash`.

The Dart decoder checks the hash format, that `payload` is a string of at most 262144 characters, and that `challenge` equals the requested value.

The server must hash the received `payload`, compare it with the verified token or assertion, accept each challenge once, and read findings from `payload`. The binding stops replay and changes in transit. It does not prove that the findings are true: a hooked app can hash false findings.

## Platform baselines and limits

`IntegrityBaseline` accepts four expectation sets: `androidInstallerPackages`, `androidNativeLibraryDigests`, `iosBundledImages`, and `iosTeamIdentifiers` (at most 8 Apple team identifiers of 10 characters). Installer package names and native library digests are bounded to 16 entries each; iOS image paths are bounded to 256. Library IDs are the app or Flutter native library paths under `lib/<abi>/`; SHA-256 digests accept hex (colon separators are normalized). iOS image paths must be safe relative paths. Do not populate these values from untrusted runtime input.

| Check | Android | iOS |
| --- | --- | --- |
| `android.signer.matches_expected` | With an expected signing certificate SHA-256, compares the expected digest against **all current signers**; all must match. Without an expectation it is `not_configured`. | `unsupported` (`platform`). |
| `android.install_source.matches_expected` | With an installer baseline, compares the attributed installing package name against the expected package set. Requires API level 30 or later. No attribution is `unavailable`, not a mismatch. This is an **installer-attribution floor**, not store policy or proof that a store performed the installation. | `unsupported` (`platform`). |
| `android.native_libraries.match_expected` | Hashes expected app/Flutter native-library entries read from the installed APK set (base and split APK files) and compares SHA-256. Missing entries are unavailable; read/duplicate/budget failures are errors. This is not a general scan of loaded or external code. | `unsupported` (`platform`). |
| `ios.bundled_images.match_expected` | `unsupported` (`platform`). | With a baseline, assesses the currently loaded images within the app bundle against expected relative paths. The main executable is excluded. System images and images outside the bundle are excluded; this is not a complete inventory of code that can execute. An incomplete inventory or unreadable identity/path is unavailable. |
| `android.debuggable` | `observed` when the installed app has the debuggable flag. A tool can enter a debuggable app over JDWP and detach again, which a connected-debugger check misses. Development builds legitimately report `observed`. | `unsupported` (`platform`). |
| `android.app.virtual_host` | Compares the data directory, UID ownership, and process name with the package identity. It also looks for code mapped from another package (`foreign_code`), ignoring known shared code such as WebView and Google Play services. `observed` needs two or more indicators; a single one is listed in `indicators` without becoming a finding. An app-cloning host can forge these values. | `unsupported` (`platform`). |
| `android.app.secondary_profile` | `observed` in a managed profile (readable from API 30) or a non-primary user. This is **context, not risk**: company work profiles, vendor app clones, and secure folders are legitimate. Checks in one profile cannot see apps or accessibility services in another. | `unsupported` (`platform`). |
| `ios.signing_identity.matches_expected` | `unsupported` (`platform`). | With a team baseline, compares the team identifier in the main executable's embedded code signature, and in a bundled provisioning profile when present, with the expected set. The signature is parsed, not cryptographically verified. A signature without a team identifier, or a bundled profile that cannot be read, is `unavailable`; an executable whose signature cannot be parsed is `error`. |
| `android.accessibility.control_risk` | `observed` with `controlling_service` when an enabled service is not the host app, not trusted, not a declared accessibility tool, not a known system app, and can read window content, perform gestures, or take screenshots. If an enabled service has no details from the system and no risky service was found, the outcome is `unavailable` (`service_details_unreadable`), because a starting or crashed service looks the same as a hidden one. `not_detected` is `no_controlling_service`; `error` is `services_unreadable`. Evidence has counts and booleans only. Below API 31 the tool declaration is unknown. Malware can declare itself a tool. | `unsupported` (`platform`). |
| `android.signer.apk_consistent` | `observed` (`signer_differs_from_apk`) when a `PackageManager` signer is not among the certificates in the APK Signing Block (v2, v3, v3.1) of the installed base APK; `not_detected` is `signer_matches_apk`. v1-only is `unavailable` (`apk_signing_block_absent`); read failures are `error` (`signer_unreadable`, `apk_unreadable`). No baseline needed. The signature is not cryptographically verified. | `unsupported` (`platform`). |

The Android signer check uses the current signer set and fails closed if any signer differs; it does not claim signing lineage validation. Native-library assessment examines finalized APK entries, including split APKs available through the installed application metadata. It cannot establish that a delivered split is finalized, complete, or representative of the package as installed by a particular store. External or later-delivered code is outside this check.

On iOS, the loaded-image check is about dyld-listed images attributable to the app bundle, not every process image. A debug dylib or other extra loaded image is not, by itself, Frida attribution. Code-signature presence is not a report check and must not be inferred from a successful bundled-image comparison.

On iOS the `jailbreak` signal can also carry the techniques `rootlessPaths` and `mounts`, with optional `mountMarkers` (fixed names, at most 8) and `deniedPathCount`. These are signal metadata, not new signal types or check IDs.

Root-related Android signals include a bounded package-query heuristic for known manager packages (Magisk, KernelSU, and APatch), alongside other root evidence. Package visibility and device configuration constrain that query; absence of a listed package is not proof of no root. This is not an LSPosed detection claim.

### Selecting and maintaining baselines

For Android, set `expectedSigningCertificateSha256` from the certificate that signs the installed application. With Google Play App Signing, this is the **app-signing key certificate**, not the upload-key certificate; the upload key authenticates the upload and does not sign the delivered app. Include every currently valid signing certificate only when all current signers are intentionally expected: the report compares every current signer and a single expected digest cannot represent a multi-signer app. Plan signing-key rotation deliberately: update the configured expected fingerprint for the certificate(s) that will sign the installed version, coordinate client rollout and server policy, and retire old expectations only when supported installed versions no longer require them. This API does not verify signing lineage.

For `androidInstallerPackages`, choose the package IDs your own distribution policy permits. This comparison reports installer attribution when Android exposes it (API 30+); it does not determine whether Google Play or another store considers an installation legitimate, and missing attribution is `unavailable`.

For `androidNativeLibraryDigests`, derive expected hashes from the **final delivered APK artifacts** and use the exact `lib/<abi>/libapp.so` or `lib/<abi>/libflutter.so` entry path. Where delivery uses ABI or other APK splits, include the relevant final split entry digests in the expected map. Keep the baseline aligned with each build/release channel and update it as part of deliberate artifact release/rotation. Do not derive expectations from a runtime report or let clients learn their own baseline. The check hashes native-library entries available in installed APK files; it cannot prove that external delivery is final, complete, or governed by a store.

For `iosBundledImages`, create the expected relative image-path set from the app build and its intended embedded frameworks, and maintain it alongside each app artifact/configuration change. Do not include the app's main executable or system images: the runtime inventory excludes those. Investigate unexpected app-bundle images as a baseline difference, not as attribution to Frida or another specific tool. This is a loaded-image inventory comparison, not runtime certificate verification.

For `iosTeamIdentifiers`, list every Apple team that legitimately signs the app, including separate enterprise or white-label teams. An unlisted team is reported as `observed`. Evidence never contains team identifiers. This check has not been exercised on a physical device, an App Store or TestFlight build, or a re-signed app; confirm it on TestFlight before relying on it.

## Location check

`checkLocation()` is a separate opt-in call. `report()`, `snapshot()`, and the event streams never read location. It never requests permission, starts location updates, or returns coordinates or fix times.

| Platform | Behavior |
| --- | --- |
| Android (`android.location.mock`) | Reads the last known fix of each provider when the host app already holds a location permission. Only fixes from the past five minutes decide the outcome, because Android keeps the last fix after a mock provider is removed; older fixes, and fixes stamped in the future, are counted in `staleCount`. Call it right after the app obtains a location. Kotlin callers can pass a `Location` instead. |
| iOS (`ios.location.simulated`) | Swift callers pass the `CLLocation` that Core Location delivered. The Flutter call returns `unsupported` (`host_location_required`), so the kit does not reference location-requesting APIs; read the simulated flag from the app's location plugin. |

A tool with root access can hide the mock flag. `not_detected` does not prove that a location is genuine; check plausibility on the server.

## Foreground call and stream lifecycle

A report is a foreground point-in-time call, independent of the event-stream lifecycles. At most one report may be in flight per native kit instance: concurrent calls fail as busy rather than queueing or merging. The report samples signals and platform checks as part of that call. It does not start, stop, or alter either shared event stream. Cancellation of a report is separate from stopping observation or integrity monitoring.

The screen-observation stream and runtime-integrity monitor are separate subscriptions with separate lifecycles and purposes. Screen events report observable screenshot, capture, or external-display state changes; they are not periodic integrity scans. The integrity monitor emits new, changed, or cleared findings while it has listeners. A report does not require either stream to be subscribed, and subscribing to either stream does not request a report.

Screen protection is separate again and is opt-in: applications must explicitly enable it through the screen-protection API. Reporting or subscribing to an observation stream does not enable protection, block capture, or otherwise change app behavior.

## Trust composition and evidence

Treat each outcome and signal as one input into a policy that also considers server-side authorization, account and transaction context, platform attestation where available, and operational fallback. A report is a local observation at one moment; it can be stale, incomplete, spoofed, or evaded by instrumentation already present. Preserve the distinction between a detected mismatch, missing baseline, unavailable evidence, and unsupported platform capability instead of collapsing them into a boolean.

Evidence is intentionally bounded and purpose-specific. For example, signer and installer checks disclose check results rather than a claim about store legitimacy; native-library evidence covers only the expected installed APK entries; iOS evidence concerns the app-bundle images visible to the inventory. Do not interpret evidence fields as a complete forensic record.

### Check capability boundaries

For iOS release identity, verify code signing statically as part of the build/release pipeline using the expected signing identity and artifact; this kit does not read or validate the app's runtime signing certificate. For consumer trust composition, a backend may independently verify a Play Integrity token for Android or an App Attest assertion for iOS, including its binding/freshness and application-specific policy, then combine that verified result with authorization and transaction context and these local observations. Token issuance is not itself verification, and the kit neither performs local attestation verification nor automatically sends reports or attestation material to a backend.

| Capability | Evidence represented | Important boundary |
| --- | --- | --- |
| Android expected signer | SHA-256 comparison across all current signers; match/mismatch and checked count | Requires an expected digest; does not validate signer history or establish runtime integrity. |
| Android installer attribution | Installing package attribution compared with configured package set | Android API 30+ only; attribution may be absent; never equates to store policy. |
| Android native library baseline | Digest comparisons for expected app/Flutter libraries in installed APK files, including available splits | Not a live memory measurement; external/finalized delivery and split completeness are not established. |
| iOS bundled image baseline | Unexpected app-bundle image paths from the loaded-image inventory | Main executable excluded; system and outside-bundle images excluded; extra/debug images are not Frida attribution. |
| Root heuristics | Snapshot signals and bounded manager-package evidence for known package IDs | Heuristic and visibility-limited; no LSPosed claim. |
| Runtime signal snapshot | Findings from platform detectors at report time | Platform-dependent and evadable; absence is not proof of absence. |
### Capability and evidence matrix

The following evidence levels are the available verification record for this public guide:

| Verification level / target | Observed evidence | Claim boundary |
| --- | --- | --- |
| Android core | Current SDK/core behavior suites and thresholds passed. | Unit evidence only; does not establish behavior across Android versions or devices. |
| Android Flutter adapter | The Flutter report behavior tests linked under `android.signer.matches_expected` exercise report decoding and presentation. | Test evidence for covered adapter behavior, not every host integration or release flavor. Dashboard tests are companion-web evidence, not Flutter adapter evidence. |
| Physical Android | Historical API 32 device: Magisk-positive native and Flutter runs, including debugger-positive evidence; a stock-control scenario was exercised in that Magisk-positive environment. Device is currently disconnected. | The control scenario is not an unrooted/stock-device negative; no current device control or stock-negative result is claimed. |
| Physical Android, environment and location checks | On one Android 12 device: `android.debuggable` was `observed` in a debug build and `not_detected` in a release build; `android.app.virtual_host` and `android.app.secondary_profile` were `not_detected` on a normal install; `checkLocation()` was `observed` with a mock provider and `unavailable` when only stale fixes remained. | No real app-cloning host, work profile, secondary user, or other Android version was exercised. |
| iOS core | Current SDK/core behavior suites and thresholds passed. | Unit evidence, not physical-device verification. |
| iOS simulator | Native and Flutter simulator runs, including benign bundled-framework discrepancy; actual debugger-positive signal, explicit post-detach `not_detected` clearance, and independently verified app restoration. | Simulator evidence only; no physical iOS result. |
| Android/iOS artifact canaries | Real plain and obfuscated r2flutter canaries; Android compressed snapshot word 4, iOS word 8. | Synthetic canaries; snapshot hash maps to Dart 3.13.0 family, not SDK 3.13.7; not release-artifact acceptance. |
| Physical Android, tamper checks | On one Android 12 device: `android.accessibility.control_risk` was `observed` with a remote-control app and `not_detected` once trusted; `android.signer.apk_consistent` was `observed` with a simulated PackageManager answer; `android.app.virtual_host` was `observed` with a simulated guest. | No malicious service, real repackaging tool, or real app-cloning host was exercised. |
| Screenshot callback | API 32 callback unsupported; events arrived on API 34 and 36.1 emulators. | No prevention guarantee; unsupported callback is not a successful negative observation. |

The historical physical API 32 run is positive-only; no current device control, stock-negative, API 24, latest Android API, Play-delivery behavior, or physical KernelSU/APatch setup is claimed. The authorized physical iOS run was deliberately skipped. Screenshot callback behavior on API 32 is unsupported, with no positive capture-event evidence and no prevention guarantee. No evidence here establishes local attestation verification or automatic backend forwarding.


## Explicitly unexercised limitations

This report does not attest device boot state, OS integrity, app-store provenance, server-side authenticity, or the integrity of the reporting process. It does not enumerate every loaded module, every code delivery mechanism, or every split/dynamic feature in all deployment modes. The iOS bundled-image comparison does not inspect system images or establish code-signature validity, and debug dylibs or extra images do not identify Frida. The Android manager-package query cannot see every root-management installation and does not imply LSPosed coverage. No outcome turns these observations into a guarantee against tampering; unsupported, unavailable, and unconfigured checks must remain visible to consumers.
