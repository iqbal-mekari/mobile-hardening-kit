# Attack coverage

Classification: PUBLIC

This page lists the security issues and attacks that Mobile Hardening Kit handles. For each one it says what the kit detects, what it prevents, what your app or server should do, and where to read more.

The kit is heuristic and report-only. It does not block a user flow, and no entry below is a guarantee of detection or prevention. An attacker who controls the app process or the operating system can bypass client-side checks. Prevention options are off until your app turns them on.

Read more: [package documentation](../../kit/README.md), [runtime integrity report](../architecture/runtime-integrity-report.md), [catalog and evidence](../catalog/README.md).

## How to read this page

- **Check** names are `report()` check IDs, such as `android.debuggable`.
- **Signal** names are `HardeningSignalType` values from `snapshot()`, the monitor, or `screenEvents`, such as `root`.
- **None** under Prevent means the kit only reports.
- `not_detected` means that one comparison ran without a match. It does not mean that the device is safe.
- `unavailable`, `error`, `unsupported`, and `not_configured` mean **unknown**. Never treat them as clean.

## Index

| Attack or issue | Platform | Detect | Prevent | Signal or check ID | Details |
| --- | --- | --- | --- | --- | --- |
| Root | Android | Heuristic | None | `root` | [Root](#root) |
| Jailbreak, including rootless | iOS | Heuristic | None | `jailbreak` | [Jailbreak](#jailbreak) |
| Runtime instrumentation (Frida) | Android, iOS | Heuristic | None | `instrumentation` | [Instrumentation](#runtime-instrumentation) |
| Framework hooking | Android | Low confidence | None | `instrumentation` | [Hooking](#framework-hooking) |
| Debugger attach | Android, iOS | Yes, at check time | None | `debuggerAttach` | [Debugger](#debugger-attach) |
| Debuggable build | Android | Yes | None | `android.debuggable` | [Debuggable build](#debuggable-build) |
| Repackaging or signer mismatch | Android | With your baseline | None | `android.signer.matches_expected`, `signatureMismatch` | [Repackaging](#repackaging-and-signer-mismatch) |
| Faked signer answers | Android | Heuristic | None | `android.signer.apk_consistent` | [Faked signer](#faked-signer-answers) |
| Untrusted install source | Android | With your baseline | None | `android.install_source.matches_expected` | [Install source](#untrusted-install-source) |
| Modified native libraries or Flutter engine | Android | With your baseline | None | `android.native_libraries.match_expected` | [Native libraries](#modified-native-libraries-or-flutter-engine) |
| Injected images | iOS | With your baseline, or by name | None | `ios.bundled_images.match_expected`, `instrumentation` | [Injected images](#injected-ios-images) |
| Re-signed app | iOS | With your baseline | None | `ios.signing_identity.matches_expected`, `signatureMismatch` | [Re-signing](#ios-re-signing) |
| Emulator or simulator | Android, iOS | Heuristic | None | `emulator` | [Emulator](#emulator-or-simulator) |
| App-cloning host | Android | Heuristic | None | `android.app.virtual_host` | [App cloning](#app-cloning-host) |
| Work or secondary profile (context only) | Android | Yes, partly | None | `android.app.secondary_profile` | [Profiles](#work-or-secondary-profile) |
| Malicious accessibility service and remote control | Android | Heuristic | Opt-in, partial | `android.accessibility.control_risk`, `accessibilityUnrecognized` | [Accessibility](#malicious-accessibility-service-and-remote-control) |
| Overlay and tapjacking | Android | No | Opt-in, partial | `setInteractionProtection` | [Overlay](#overlay-and-tapjacking) |
| Mock location | Android, iOS | Platform flag | None | `checkLocation()` | [Mock location](#mock-location) |
| Developer mode and ADB | Android | Yes | None | `devModeEnabled` | [Developer mode](#developer-mode-and-adb) |
| Screenshots | Android 14+, iOS | Event | Opt-in | `screenshotTaken`, `blockCapture` | [Screenshots](#screenshots) |
| Screen recording and casting | Android 15+, iOS | State | Opt-in | `screenCaptureActive`, `obscureWhileCaptured` | [Recording](#screen-recording-and-casting) |
| External display | Android, iOS | Yes, partly | None | `externalDisplay` | [External display](#external-display) |
| App-switcher snapshot | Android, iOS | No | Opt-in | `obscureAppSwitcher` | [App switcher](#app-switcher-snapshot) |
| Forged or replayed reports | Android, iOS | By your server | Binding only | `challenge`, `payloadSha256` | [Reports](#forged-or-replayed-reports) |

## Root

**Attack.** A user or malware gets superuser access, with tools such as Magisk, KernelSU, or APatch. Root access can read app data and change how the app and the system behave.

**Detects.** Known `su` and root-manager paths, `test-keys` build tags, the Magisk, KernelSU, and APatch manager packages, and Magisk or Zygisk mount markers.

**Prevents.** Nothing.

**Your side.** Combine the signal with a Play Integrity device verdict. Require step-up authentication or limit high-risk actions on your server.

**Main limit.** Root tools can hide paths, packages, and mounts. Custom ROMs and developer devices can produce findings.

**Sources.** [OWASP MASWE-0051](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0051/), [Magisk](https://github.com/topjohnwu/Magisk), [KernelSU](https://github.com/tiann/KernelSU), [APatch](https://github.com/bmax121/APatch).

## Jailbreak

**Attack.** A jailbreak removes iOS restrictions. A rootless jailbreak installs its packages under a separate location, such as `/var/jb`.

**Detects.** Common jailbreak files (`paths`), `cydia` and `sileo` URL schemes (`urlSchemes`), rootless files (`rootlessPaths`), and mounts that known tools create (`mounts`). `mountMarkers` holds fixed marker names. `deniedPathCount` counts lookups that the system refused; it is not evidence by itself.

**Prevents.** Nothing.

**Your side.** Treat the signal as a risk input. Verify the app instance with App Attest.

**Main limit.** Tools that hide or move these locations are not found. `/var/jb` can remain after a jailbreak is removed, so a finding does not prove a current jailbreak. The rootless and mount checks come from the source code of the tools and have not been exercised on a physical or jailbroken iPhone. The URL scheme check needs `LSApplicationQueriesSchemes`. The rootless and mount checks do not run on the simulator or on a Mac. The simulator can report `paths` because it sees host files.

**Sources.** [OWASP MASWE-0051](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0051/), [Theos rootless guide](https://theos.dev/docs/rootless), [Dopamine](https://github.com/opa334/Dopamine), [palera1n](https://github.com/palera1n/palera1n), [Procursus](https://github.com/ProcursusTeam/Procursus).

## Runtime instrumentation

**Attack.** A tool such as Frida injects code into the running app to read data or change function results. It can attach to a process or ship inside a repackaged app as a library (Frida Gadget).

**Detects.** Android: known mapping file names, Frida thread names, executable `memfd` mappings, and, on API 28 and below, the default Frida listener ports. iOS: known names of loaded images. The [integrity monitor](../../kit/README.md#integrity-monitor) checks again while the app is in the foreground.

**Prevents.** Nothing.

**Your side.** Stop or step up sensitive actions on your server when the signal appears. Call `checkIntegrityNow()` before such actions while monitoring.

**Main limit.** Renamed agents and ports evade name matching, and an attached hook can falsify the checks. Frida detection on iOS has not been verified on a jailbroken device. See [untested coverage](../../kit/README.md#untested-coverage).

**Sources.** [OWASP MASWE-0065](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0065/), [OWASP MASWE-0058](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0058/), [Frida modes: attach, spawn, embed](https://frida.re/docs/modes/), [Frida on Android](https://frida.re/docs/android/), [Frida Gadget](https://frida.re/docs/gadget/).

## Framework hooking

**Attack.** A hooking framework, such as an Xposed-compatible framework, changes Java or Kotlin methods inside the app without changing the APK.

**Detects.** Known framework file names in the process mappings. The `artSegments` technique is a low-confidence heuristic: it reports a split of the `libart` text segment, verified on one device. Other hookers may produce it too.

**The kit makes no LSPosed detection claim.** The only LSPosed-related signal is the low-confidence `artSegments` heuristic.

**Prevents.** Nothing.

**Your side.** Use this as supporting evidence only. Rely on server-side checks and Play Integrity for decisions.

**Main limit.** A framework can hide its names and mappings. See [limits of the integrity monitor](../../kit/README.md#limits-of-the-integrity-monitor).

**Sources.** [OWASP MASWE-0058](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0058/), [LSPosed](https://github.com/LSPosed/LSPosed).

## Debugger attach

**Attack.** An attacker attaches a debugger to inspect memory or change the program flow.

**Detects.** Android: a connected JDWP debugger and a non-zero `TracerPid`. iOS: the `P_TRACED` process flag.

**Prevents.** Nothing.

**Your side.** Ignore it in development builds. In production, step up or limit sensitive actions.

**Main limit.** A debugger can attach and detach between checks, or hide its state. Xcode's debugger sets `P_TRACED`.

**Sources.** [OWASP MASWE-0064](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0064/), [Android `Debug`](https://developer.android.com/reference/android/os/Debug#isDebuggerConnected()), [Apple QA1361](https://developer.apple.com/library/archive/qa/qa1361/_index.html).

## Debuggable build

**Attack.** A release that has the debuggable flag, or a repackaged copy that adds it, lets a debugger attach over JDWP.

**Detects.** The `FLAG_DEBUGGABLE` flag of the installed app (`android.debuggable`).

**Prevents.** Nothing.

**Your side.** Fail your release pipeline if a production build is debuggable. On your server, review an `observed` result from a production app version, or limit high-risk actions.

**Main limit.** Development builds correctly report `observed`. iOS returns `unsupported`.

**Sources.** [OWASP MASWE-0063](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0063/), [Android `FLAG_DEBUGGABLE`](https://developer.android.com/reference/android/content/pm/ApplicationInfo#FLAG_DEBUGGABLE).

## Repackaging and signer mismatch

**Attack.** An attacker changes your app, signs it with another key, and distributes the copy.

**Detects.** The current signing certificates against your expected SHA-256 (`android.signer.matches_expected` and the `signatureMismatch` signal).

**Prevents.** Nothing.

**Your side.** Configure the certificate that signs the installed app. With Play App Signing, that is the app signing key, not the upload key. Verify `appRecognitionVerdict` on your server.

**Main limit.** A patched app can remove or falsify the check. Without an expected value the check returns `not_configured`.

**Sources.** [OWASP MASWE-0056](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0056/), [Android app signing](https://developer.android.com/studio/publish/app-signing), [Play Integrity verdicts](https://developer.android.com/google/play/integrity/verdicts).

## Faked signer answers

**Attack.** A repackaging tool hooks `PackageManager` so that the app receives the original signer, although another key signed the installed APK.

**Detects.** A difference between the signer that `PackageManager` reports and the certificates in the APK Signing Block (v2, v3, v3.1) of the installed base APK (`android.signer.apk_consistent`, reason `signer_differs_from_apk`). It needs no baseline.

**Prevents.** Nothing.

**Your side.** Treat `observed` as tampering. Still compare the signer with your expected value and use Play Integrity.

**Main limit.** The kit reads the certificates but does not verify the signature cryptographically. A tool that also redirects the file read can evade the check. An APK with only a v1 signature returns `unavailable`.

**Sources.** [APK Signature Scheme v2](https://source.android.com/docs/security/features/apksigning/v2), [v3](https://source.android.com/docs/security/features/apksigning/v3), [v3.1](https://source.android.com/docs/security/features/apksigning/v3-1).

## Untrusted install source

**Attack.** A user installs a copy of the app from a website, a message, or an unknown store, often after social engineering.

**Detects.** An installing package that is not in your list (`android.install_source.matches_expected`, API 30+).

**Prevents.** Nothing.

**Your side.** List the installers your distribution permits. Review the result together with `appRecognitionVerdict`.

**Main limit.** This is installer attribution, not proof that a store installed the app. No attribution returns `unavailable`.

**Sources.** [Android `getInstallSourceInfo`](https://developer.android.com/reference/android/content/pm/PackageManager#getInstallSourceInfo(java.lang.String)), [Play Integrity verdicts](https://developer.android.com/google/play/integrity/verdicts), [Group-IB: a sideloaded app installed during a scam call](https://www.group-ib.com/blog/windrelay-nfc-spynote-rat-combo-fraud/).

## Modified native libraries or Flutter engine

**Attack.** An attacker replaces or patches `libapp.so` (compiled Dart code) or `libflutter.so` (the Flutter engine) in the APK.

**Detects.** A SHA-256 difference between these libraries in the installed APK files and your expected digests (`android.native_libraries.match_expected`).

**Prevents.** Nothing.

**Your side.** Take the digests from the final delivered APKs, per ABI, for each release. Never learn them from a running client.

**Main limit.** It checks only the listed `libapp.so` and `libflutter.so` entries in installed files. It does not check other libraries or code patched in memory.

**Sources.** [OWASP MASWE-0056](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0056/), [Flutter FAQ: Dart code and engine](https://docs.flutter.dev/resources/faq), [Flutter: `libflutter.so` and `libapp.so` in APKs](https://docs.flutter.dev/platform-integration/android/c-interop).

## Injected iOS images

**Attack.** A modified app or a tweak loads an extra library into the app process.

**Detects.** Loaded images inside the app bundle that are not in your list (`ios.bundled_images.match_expected`), and known instrumentation or tweak image names (`instrumentation`).

**Prevents.** Nothing.

**Your side.** Keep the expected image list in step with every build.

**Main limit.** The bundle check excludes the main executable, system images, and images outside the bundle. An unexpected image is a difference from your list, not proof of a specific tool.

**Sources.** [OWASP MASWE-0058](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0058/), [Apple app code signing](https://support.apple.com/guide/security/app-code-signing-process-sec7c917bf14/web).

## iOS re-signing

**Attack.** An attacker modifies your app and signs it with another Apple developer team to install it.

**Detects.** A team identifier in the code signature or bundled provisioning profile that is not in your list (`ios.signing_identity.matches_expected`). The `signatureMismatch` signal reports only a missing code-signature load command.

**Prevents.** Nothing.

**Your side.** List every team that legitimately signs the app. Use App Attest on your server to check the app identity.

**Main limit.** The signature is parsed, not cryptographically verified. This check has not been exercised on a physical device, a TestFlight or App Store build, or a re-signed app.

**Sources.** [OWASP MASWE-0056](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0056/), [Apple TN3125: provisioning profiles](https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles), [Apple app code signing](https://support.apple.com/guide/security/app-code-signing-process-sec7c917bf14/web), [Establishing your app's integrity](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity).

## Emulator or simulator

**Attack.** An attacker runs the app on an emulator to automate abuse or to analyze the app.

**Detects.** Android: two or more emulator build properties. iOS: a simulator build.

**Prevents.** Nothing.

**Your side.** Expect it in tests. In production, combine it with a platform attestation verdict.

**Main limit.** A customized emulator can change its build properties.

**Sources.** [OWASP MASWE-0053](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0053/), [Play Integrity verdicts](https://developer.android.com/google/play/integrity/verdicts).

## App-cloning host

**Attack.** A host app runs your app inside its own process (app virtualization). The host can then watch input, hook calls, and read data, without root. Banking malware has used this method.

**Detects.** Mismatches in the data directory, UID ownership, and process name, and executable or code mappings that belong to another package (`foreign_code`). `observed` needs two or more indicators (`android.app.virtual_host`).

**Prevents.** Nothing.

**Your side.** Deny or step up sensitive actions on an `observed` result.

**Main limit.** A host can fake these values. Dex code loaded from a memory buffer is missed, because its mapping does not name a source. If the host app is debuggable, compressed dex that it runs straight from its APK is missed on systems that do not name that memory. One indicator alone does not give `observed`. No cloning host has been exercised.

**Sources.** [OWASP MASWE-0052](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0052/), [Zimperium: on-device virtualization](https://zimperium.com/blog/your-mobile-app-their-playground-the-dark-side-of-the-virtualization).

## Work or secondary profile

**Issue.** The app runs in a work profile or for a secondary Android user. This is **context, not an attack**: company profiles, secure folders, and app clones from the device vendor are legitimate.

**Detects.** A managed profile (readable from API 30) or a non-primary user (`android.app.secondary_profile`).

**Prevents.** Nothing.

**Your side.** Do not deny on this alone.

**Main limit.** Checks in one profile cannot see apps or accessibility services in another.

**Sources.** [Android work profiles](https://developer.android.com/work/managed-profiles), [Android `UserManager.isManagedProfile`](https://developer.android.com/reference/android/os/UserManager#isManagedProfile()).

## Malicious accessibility service and remote control

**Attack.** Malware asks the user to enable an accessibility service, then reads the screen and performs taps. Scammers use this, and remote access tools, to operate a victim's banking app during a phone call.

**Detects.**

- `android.accessibility.control_risk`: an enabled service that can read window content, perform gestures, or take screenshots, and is not your app, not in `trustedAccessibilityPackages`, not declared as an accessibility tool, and not a known system app. When the system gives no details for an enabled service and nothing else is risky, the result is `unavailable` (`service_details_unreadable`), which means unknown. Evidence holds counts and booleans, never package names.
- `accessibilityUnrecognized`: an enabled external service that you did not list as trusted.

**Prevents.** Opt-in `restrictAccessibility` marks the app window as accessibility data sensitive (API 34+), which limits it to declared accessibility tools. The platform also blocks injected gestures from API 36; on API 34 and 35 they still reach the app. Flutter widgets are covered too.

**Your side.** Step up or delay high-risk actions on your server. Tell the user which permission is risky. Offer a support path, because assistive and password apps can be legitimate.

**Main limit.** Malware can declare itself an accessibility tool. Below API 31 the tool declaration cannot be read. The kit does not detect every remote access method. `restrictAccessibility` does not block screenshots that a service takes; combine it with `blockCapture`. It can also affect UI test tools and assistive or password apps that are not declared accessibility tools.

**Sources.** [OWASP MASWE-0040](https://mas.owasp.org/MASWE/MASVS-PLATFORM/MASWE-0040/), [Android: protect app data with `accessibilityDataSensitive`](https://developer.android.com/blog/posts/enhancing-android-security-stop-malware-from-snooping-on-your-app-data), [`isAccessibilityTool`](https://developer.android.com/reference/android/accessibilityservice/AccessibilityServiceInfo#isAccessibilityTool()), [AOSP Android 16 `View.java`: injected touches on sensitive views](https://android.googlesource.com/platform/frameworks/base/+/refs/heads/android16-release/core/java/android/view/View.java), [Group-IB: WindRelay and SpyNote](https://www.group-ib.com/blog/windrelay-nfc-spynote-rat-combo-fraud/), [Help Net Security on WindRelay](https://www.helpnetsecurity.com/2026/08/14/windrelay-android-nfc-relay-malware/).

## Overlay and tapjacking

**Attack.** Another app draws over your app to hide what the user taps, or to collect input.

**Detects.** Nothing.

**Prevents.** Opt-in, with `setInteractionProtection`: `hideOverlays` hides non-system overlay windows (API 31+), and `filterObscuredTouches` drops touches while another window covers the app window.

**Your side.** Turn the options on for confirmation, payment, and credential screens. Confirm important transactions on the server or with a second factor.

**Main limit.** Touch filtering applies to the attached activity window; dialogs and other native windows need their own handling. It does not cover every partial overlay. An app cannot see whether the system really hid the overlays. On an API 34 emulator the platform left one visible after a rotation; the kit repeats the request there, but the overlay can stay for a few seconds and, rarely, longer. Use both options together. iOS reports each option as `<option>:platform`.

**Sources.** [OWASP MASWE-0039](https://mas.owasp.org/MASWE/MASVS-PLATFORM/MASWE-0039/), [Android tapjacking](https://developer.android.com/privacy-and-security/risks/tapjacking), [`View.setFilterTouchesWhenObscured`](https://developer.android.com/reference/android/view/View#setFilterTouchesWhenObscured(boolean)), [`Window.setHideOverlayWindows`](https://developer.android.com/reference/android/view/Window#setHideOverlayWindows(boolean)).

## Mock location

**Attack.** A user or tool feeds a false position to the app.

**Detects.** The platform mock or simulated flag through the opt-in `checkLocation()`. It never requests permission or returns coordinates.

**Prevents.** Nothing.

**Your side.** Check on the server that the position is plausible. On iOS with Flutter, read the flag from your location plugin.

**Main limit.** A rooted device or a jailbreak tool can hide the flag. `not_detected` does not prove that the position is genuine.

**Sources.** [Android `Location.isMock`](https://developer.android.com/reference/android/location/Location#isMock()), [Apple `isSimulatedBySoftware`](https://developer.apple.com/documentation/corelocation/cllocationsourceinformation/issimulatedbysoftware).

## Developer mode and ADB

**Issue.** Developer options and USB debugging make inspection and control of a device easier. Developers also use them.

**Detects.** Enabled developer options or ADB (`devModeEnabled`, Android).

**Prevents.** Nothing.

**Your side.** Use it as context. Do not deny on this alone.

**Main limit.** It does not show that anyone is using the access. The kit does not report iOS Developer Mode.

**Sources.** [Android developer options](https://developer.android.com/studio/debug/dev-options), [Android Debug Bridge](https://developer.android.com/tools/adb).

## Screenshots

**Attack.** Sensitive screen content is saved as an image that other people or apps can read.

**Detects.** A screenshot event while you listen to `screenEvents` (Android 14+ and iOS). The event arrives after the screenshot.

**Prevents.** Opt-in `blockCapture`: `FLAG_SECURE` on Android. On iOS it is best-effort, uses undocumented behaviour, and is **not supported by Apple**.

**Your side.** Enable protection only on sensitive screens, then check `unavailable`. Mask data that the screen does not need.

**Main limit.** An external camera, root tools, and jailbreak tweaks can defeat protection. See [screen protection](../../kit/README.md#screen-protection).

**Sources.** [OWASP MASWE-0038](https://mas.owasp.org/MASWE/MASVS-PLATFORM/MASWE-0038/), [`FLAG_SECURE`](https://developer.android.com/reference/android/view/WindowManager.LayoutParams#FLAG_SECURE), [Android screenshot detection](https://developer.android.com/about/versions/14/features/screenshot-detection), [iOS screenshot notification](https://developer.apple.com/documentation/uikit/uiapplication/userdidtakescreenshotnotification).

## Screen recording and casting

**Attack.** A recording, mirroring session, or screen share captures sensitive content.

**Detects.** Capture state as `screenCaptureActive` (Android 15+ and iOS).

**Prevents.** Opt-in `obscureWhileCaptured` and `blockCapture`.

**Your side.** Hide or pause sensitive content while capture is active.

**Main limit.** The Android 15 callback can miss some capture methods. The iOS cover appears after the system reports capture, so first frames can leak.

**Sources.** [Android 15 screen recording detection](https://developer.android.com/about/versions/15/features), [Apple `sceneCaptureState`](https://developer.apple.com/documentation/uikit/uitraitcollection/scenecapturestate), [Apple `UIScreen.isCaptured`](https://developer.apple.com/documentation/uikit/uiscreen/iscaptured).

## External display

**Issue.** Content appears on a second screen that other people can see or record.

**Detects.** A presentation display on Android, or an additional screen on iOS (`externalDisplay`).

**Prevents.** Nothing by itself. `FLAG_SECURE` also keeps window content off non-secure displays on Android.

**Your side.** Hide sensitive content, or ask the user to disconnect.

**Main limit.** Android virtual displays can produce findings, and not every mirroring method appears as a second display. Events cover changes only; call `snapshot()` to find a display that is already connected.

**Sources.** [Android `DisplayManager`](https://developer.android.com/reference/android/hardware/display/DisplayManager#DISPLAY_CATEGORY_PRESENTATION), [Apple `UIScreen`](https://developer.apple.com/documentation/uikit/uiscreen).

## App-switcher snapshot

**Issue.** The system keeps an image of the app for the app switcher. It can show sensitive data.

**Detects.** Nothing.

**Prevents.** Opt-in `obscureAppSwitcher`: disables the Recents screenshot on Android 13+ and blurs the window on iOS while the app is inactive.

**Your side.** Enable it on sensitive screens and check `unavailable`.

**Main limit.** Below Android 13 it needs `blockCapture`. Separate native windows need their own protection.

**Sources.** [OWASP MASWE-0038](https://mas.owasp.org/MASWE/MASVS-PLATFORM/MASWE-0038/), [`setRecentsScreenshotEnabled`](https://developer.android.com/reference/android/app/Activity#setRecentsScreenshotEnabled(boolean)), [Apple: preparing your UI for the background](https://developer.apple.com/documentation/uikit/preparing-your-ui-to-run-in-the-background).

## Forged or replayed reports

**Attack.** An attacker changes a report on its way to your server, sends an old clean report again, or writes a false one.

**Detects and prevents.** The kit does not detect this on the device. It gives your server the means to bind a report:

- `challenge`: a one-time value from your server, 16 to 128 characters of `[A-Za-z0-9_-]`.
- `payload`: the exact JSON string of the report, including the challenge.
- `payloadSha256`: base64url SHA-256 of `payload`. Use it as the Play Integrity `requestHash`. Its decoded 32 bytes are the App Attest `clientDataHash`.

**Your side.** Issue a new challenge for each request and accept it once, with an expiry. Hash the received `payload` yourself, compare it with the verified token or assertion, and only then read the findings from `payload`.

**Main limit.** Binding stops replay and changes in transit. It **does not prove that the findings are true**: a hooked app can hash false findings.

**Sources.** [Play Integrity standard requests](https://developer.android.com/google/play/integrity/standard), [App Attest: establishing your app's integrity](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity), [OWASP MASWE-0054](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0054/).

## Layers and responses

| Layer | Role |
| --- | --- |
| Kit, on the device | Reports evidence. Applies the protection options that your app turns on. |
| Play Integrity or App Attest | Gives your server a platform-backed statement about the app and device. |
| Your server | Verifies the statement and the binding, then decides. |

The kit does not verify attestation, send reports, or make the decision. The responses below are suggestions; adjust them to your risk model. See [Play Integrity verdicts](https://developer.android.com/google/play/integrity/verdicts) and [validating apps with App Attest](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server).

| Evidence | Suggested response |
| --- | --- |
| Binding fails: unknown or reused challenge, hash mismatch, invalid token or assertion | Reject the request. |
| `signatureMismatch`, or `observed` on the signer, `apk_consistent`, native library, iOS image, or iOS signing checks | Deny the sensitive action and investigate. |
| `observed` on `android.app.virtual_host` | Deny the sensitive action. |
| `instrumentation`, `debuggerAttach`, or `observed` on `android.accessibility.control_risk` | Require step-up authentication, or delay the action. |
| `root`, `jailbreak`, `emulator`, or `observed` on install source or debuggable | Review, or limit high-risk actions. |
| `devModeEnabled`, `accessibilityUnrecognized`, secondary profile, capture, screenshot, or external display | Record as context. Do not deny on this alone. |
| `unavailable`, `error`, `unsupported`, `not_configured`, or no report at all | Treat as **unknown, never clean**. Retry or apply your fallback policy. |

A signal can be absent because a check could not run. A clean report is not a reason to grant access by itself.
