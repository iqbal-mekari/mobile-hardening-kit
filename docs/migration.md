# Workspace migration guide

## Flutter Git dependencies

The Flutter package is now in `kit/`. Change Git dependencies to select that directory and use a revision that contains the migration:

```yaml
mobile_hardening_kit:
  git:
    url: https://github.com/iqbal-mekari/mobile-hardening-kit.git
    path: kit
    ref: <revision-containing-kit-layout>
```

The Dart package name, published package identity, and imports remain unchanged. Do not assume an older release tag, including `0.4.0`, contains the new path. Published-package consumers do not need the Git `path` setting.

## Native consumers and examples

The native Android AAR coordinates are unchanged. Existing native Android/iOS examples intentionally consume released dependencies; they are not demonstrations of linking the current working-tree source. To integrate local changes, point your own development setup at the relevant source explicitly rather than treating those example dependencies as local builds. Native sources are under `kit/native/android/core` and `kit/ios`; root SwiftPM product remains `MobileHardeningKit`.

## Build prerequisites

The kit baseline is Flutter 3.47.8 / Dart 3.13.7, Android min SDK 24 and compile SDK 36+, AGP 9.0.1, Gradle 9.1.0, Kotlin Gradle plugin 2.3.20 and JDK 17; iOS minimum deployment is 15.0. See `kit/CHANGELOG.md` for the release-specific toolchain contract. Workspace Bulwark tooling has its own pins; see [its guide](../mhk-bulwark/README.md#build-and-run).

## Analysis and signing caveats

Catalog capabilities are not interchangeable with runtime guarantees. Static iOS signer comparison uses artifact metadata and is not a runtime signer check; adhoc/unavailable signing evidence fails closed. For Android App Bundles, an upload key is not the app-signing key used by Play to sign delivered APKs. Local reconstruction is partial: it cannot generally recover original Dart or Swift source. Consult the [catalog evidence guide](catalog/README.md) for current tested and unexercised boundaries.
