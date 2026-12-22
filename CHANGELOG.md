# Workspace changelog

Unreleased workspace-level changes. Package-specific release history remains in [`kit/CHANGELOG.md`](kit/CHANGELOG.md).

## [Unreleased]

- Workspace overview and Git dependency migration instructions in the root README.
- Bulwark `detect` reports a protection inventory for Android artifacts (`present`, `configured`, or `unknown`, never "missing" or "verified"), and lab configuration accepts `iosTeamIdentifiers`.
- Bulwark operator guide covering build/run, explicit host-tool paths, consent and provenance limits, privacy, retention, recovery, and trust boundaries.
- Catalog evidence guide mapping each catalog capability to its current evidence status and documenting unexercised and unsupported boundaries.
- Workspace migration guide for Flutter Git dependencies, native integrations, SDK prerequisites, signing distinctions, and partial reconstruction limits.

### Evidence status
- Pinned-tool evidence includes bounded artifact processing and partial decompilation limits; useful partial output from failed tool runs is not reported as success.
- Android base/split installation and foreground native-library digest matching are recorded without extending the claim to Google Play signing or Play Integrity. The initial cold unavailable report remains unavailable.
- Real static-backend release-artifact acceptance is not green; no production profile/readiness is claimed without an evaluated release artifact. Runtime/device claims remain bounded to the specific devices and techniques in the catalog guide.
- Workspace locking is advisory; macOS kernel-release recovery passed a SIGKILL smoke exercise without manual deletion, and the stable private `.lock` file remains after close. Linux amd64 and Windows amd64 lock-store test binaries cross-compiled; no whole-application or OS runtime verification is claimed for those platforms.
- Documentation does not claim external release benchmarking, physical iOS validation, comprehensive source recovery, or SDK policy enforcement.
- Documented the verified owned-lab iOS simulator bridge and its bounded transport/restoration evidence; no physical-device claim is made.
