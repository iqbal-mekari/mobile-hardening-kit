# Mobile Hardening Kit

**[Attack coverage](docs/security/attack-coverage.md): every attack the kit handles, what it detects or prevents, its limits, and sources.**

This repository contains the Flutter package (`kit/`), Flutter-free native cores, examples, and the local Bulwark analysis workspace. See [package documentation](kit/README.md), [Bulwark tool guide](mhk-bulwark/README.md), [catalog and evidence guide](docs/catalog/README.md), and [migration guide](docs/migration.md). Examples: [Flutter](example/flutter), [Android](example/android), [iOS](example/ios).

## Git dependency layout

The Flutter package moved into `kit/`; the package name and Dart imports did not change. Git-based Flutter consumers must select `path: kit` and pin a revision or release tag that actually contains this layout. Do not assume the existing `0.4.0` release tag contains it.

```yaml
mobile_hardening_kit:
  git:
    url: https://github.com/iqbal-mekari/mobile-hardening-kit.git
    path: kit
    ref: <revision-containing-kit-layout>
```

Published package consumers continue to use the existing package name and imports. Migration details and native integration notes are in the [migration guide](docs/migration.md).
