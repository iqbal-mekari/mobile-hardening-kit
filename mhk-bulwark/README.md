# Bulwark local analysis tool

Bulwark is an operator-run local workspace for analyzing supplied mobile artifacts and, where configured, exercising explicitly owned lab targets. It is not a hosted service and this repository does not identify a current production backend/default profile. Analysis is evidence with stated limits, not a security verdict. See the [catalog and evidence guide](../docs/catalog/README.md) before interpreting a finding.

## Build and run

Build from this directory with the pinned Go toolchain and Flutter SDK declared by the repository (`toolchains/pins.json`, `dashboard/.fvmrc`):

```sh
cd mhk-bulwark
make build
./../bin/mhk-bulwark --help
```

The build embeds offline dashboard assets. `make test`, `make race`, and `make vet` are development checks, not prerequisites for using an already-built binary. The default command is `serve`; with no arguments it uses the per-user config workspace `mhk-bulwark`, starts a local service bound to IPv4 loopback on an ephemeral port, and opens the browser. Use an explicit absolute workspace path to keep state in a chosen location:

```sh
./../bin/mhk-bulwark serve --workspace /absolute/path/to/workspace
```

The dashboard is local; external browser requests are not required for its bundled UI. Bootstrap login is one-use and expires in about two minutes. `--print-bootstrap-url` prints a sensitive login URL; treat it as a credential. Avoid `--no-open` unless using `--print-bootstrap-url`.

## Headless workflows

These commands use the existing shared service for the selected workspace; they do not grant the agent direct host-file or shell access. Artifact path arguments are imported only through the operator-approved import roots. Use an artifact ID for an artifact already in the workspace.

```sh
./../bin/mhk-bulwark doctor
./../bin/mhk-bulwark catalog android.root.manager_presence
./../bin/mhk-bulwark detect /approved/import/root/app.apk
./../bin/mhk-bulwark decompile ARTIFACT_ID
./../bin/mhk-bulwark simulate ARTIFACT_ID --device DEVICE_HANDLE --scenario SCENARIO_ID
./../bin/mhk-bulwark diff ARTIFACT_ID COMPARE_ARTIFACT_ID
./../bin/mhk-bulwark job list
./../bin/mhk-bulwark job status JOB_ID --wait
./../bin/mhk-bulwark job report JOB_ID
./../bin/mhk-bulwark export JOB_ID --format sarif --out /absolute/path/report.sarif
./../bin/mhk-bulwark baseline JOB_ID --out /absolute/path/consumer-baseline.json
./../bin/mhk-bulwark cleanup preview
```

`doctor --strict` returns failure for missing capabilities. `simulate` requires an explicitly configured lab target and scenario. Use `job submit --op detect --artifact ARTIFACT_ID` for asynchronous submission; `job status`, `job cancel`, `job findings`, and `job artifacts` take a job ID. A request needing operator consent remains `waiting_for_consent`; it is not executed and CLI exits with code 5. Review/approve in the dashboard or run `approve JOB_ID` in the terminal that owns the service. Headless jobs wait for terminal state when appropriate. MCP is `mhk-bulwark mcp`; `mcp --source` exposes source tools only when trusted owner policy also enabled `--allow-agent-source`. Neither switch alone overrides the other.

Tool handling is explicitly reviewed: `tools plan NAME` and `tools list` inspect capabilities; `tools install NAME` requires an interactive owner terminal and exact typed approval of the displayed version, source, hash, license, destination, prerequisites, and dependencies. It does not silently install. Cleanup is `cleanup preview` then, only after review, `cleanup apply`; restoration is the operator-only `POST /api/v1/operator/restorations/recover` endpoint (not a CLI or dashboard recovery workflow).

## Protection inventory

For Android artifacts, the `detect` report has a `protections` list: which protections the APK or app bundle appears to ship. It covers certificate pinning (network security config, OkHttp, Dart), root and instrumentation checks, the hardening kit, Play Integrity, screen-capture protection, Keystore, encrypted storage, code shrinking, Dart obfuscation, and a few RASP SDKs or packers. iOS artifacts have no inventory.

| State | Meaning |
|---|---|
| `configured` | The artifact holds app code or configuration that sets the protection up, such as an unexpired pin-set or a Play Integrity token request. |
| `present` | A library, string, or class is in the artifact, but its use was not shown. OkHttp, for example, always ships its pinning class. |
| `unknown` | Nothing recognizable was found, or it could not be read. This does **not** mean the protection is absent. |

No state means the protection works. Entries do not affect the report outcome, policy, or baselines, and SARIF exports them as notes.

Analyze release builds. Flutter debug builds keep Dart code in a form that is not inspected. Release builds that strip or obfuscate Dart symbols drop package names, and R8 renames library classes, so more entries stay `unknown`. `owner: app` means the class is under the first segments of the application ID, which includes shared libraries of the same organization. An app that runs `su` itself can also match the root-check strings.

Release builds with shortened resource paths can hold names that differ only in case, such as `res/9N.png` next to `res/9n.png`. Import accepts these under `res/` and extracts the later one to a separate path, so neither overwrites the other on a case-insensitive disk. Reports show the original names. Such names anywhere else, and exact duplicates, are rejected.

## Private lab configuration

`--lab-config` accepts strict JSON schema `bulwark/lab-config@1`; the file must be an absolute path and safely private (mode `0600` in a `0700` owner-only parent directory). Example shape; replace placeholders only with your own authorized, independently established values:

```json
{
  "schema": "bulwark/lab-config@1",
  "expected_signers": {
    "com.example.ownedapp": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  },
  "baselines": {
    "com.example.ownedapp": {
      "androidInstallerPackages": ["com.android.vending"],
      "androidNativeLibraryDigests": {
        "lib/arm64-v8a/libexample.so": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
      },
      "iosBundledImages": ["Frameworks/Example.framework/Example"],
      "iosTeamIdentifiers": ["AAAAAAAAAA"]
    }
  }
}
```

Expected signer digests are 64 lowercase hexadecimal characters. Baseline keys are app IDs; fields are camelCase and the four baseline fields are optional. Do not use real customer identifiers, personal data, or private signing keys in examples or shared config. A consumer baseline is derived from a finished analysis job, but it must be reviewed against a separately trusted, known-good final artifact. Do not learn a baseline from the potentially modified artifact being assessed.

## Environment and tools

Configure every required host tool explicitly: the zero-argument local doctor currently reports host-tool statuses as `not_configured`. Paths must be absolute. `--goroot` takes the Go root directory, not the `go` executable; Apktool and bundletool paths point to their `.jar` files. Repeat `--tool` per tool:

```sh
./../bin/mhk-bulwark serve \
  --workspace /absolute/path/to/workspace \
  --java /absolute/path/to/java \
  --android-sdk /absolute/path/to/Android/sdk \
  --developer-dir /Applications/Xcode.app/Contents/Developer \
  --goroot /absolute/path/to/go \
  --tool jadx=/absolute/path/to/jadx \
  --tool apktool=/absolute/path/to/apktool.jar \
  --tool bundletool=/absolute/path/to/bundletool-all.jar \
  --tool radare2=/absolute/path/to/radare2 \
  --tool r2flutter=/absolute/path/to/r2flutter \
  --tool aotopsy=/absolute/path/to/aotopsy
```

Only configure tools needed for the intended analysis. Current pinned versions and upstream source/archive hashes and declared licenses are listed in [`toolchains/pins.json`](toolchains/pins.json): JADX 1.5.6, Apktool 3.0.3, bundletool 1.18.3, radare2 6.2.6, r2flutter 0.5.1, and aotopsy revision `01011df108eaf5a0c1757cf5842115f9fb8b6303`. Source-built tools have transitive requirements; for example radare2 requires SDB 2.6.2 and Capstone 5. The pin metadata is not proof of provenance for a manually supplied binary or JAR; version checks do not establish its checksum or license provenance. Review upstream licenses and dependencies before installation/use. Do not bypass consent or install tools you have not reviewed.

Relevant operator flags include repeatable `--import-root /absolute/path` to authorize artifact import locations, `--lab-config /absolute/private/file.json` for private owner-only signer/baseline configuration, and `--allow-agent-source` to permit the restricted agent credential to read generated source. `MHK_BULWARK_IMPORT_ROOTS` also supplies import roots where supported. Lab configuration and source access are operator policy; the restricted agent credential/stdio MCP and same-OS-account separation are not a security boundary. Never put secrets or private host paths in public reports or tickets.


## Platform and device evidence

Physical iOS validation was skipped. Existing simulator observations do not establish physical-device behavior or signing acceptance. Runtime observations are report-only; the SDK does not enforce policy, and screenshot-based prevention is best-effort, not guaranteed. Do not infer unsupported technique coverage from these results.

Workspace locking is advisory. macOS kernel-release recovery has passed a SIGKILL smoke exercise without manual lock deletion; closing the workspace leaves the stable private `.lock` file in place. The lock store package has cross-compiled test binaries for Linux amd64 and Windows amd64; those results do not establish whole-application builds or runtime behavior. Host runtime documentation covers macOS arm64 only.

## Exercised artifact workflows and limits

Pinned tools are built from the repository's pinned Flutter/Go toolchain inputs where applicable; external tool installation is a separate, explicit owner action. Source-built dependencies are installed only after interactive approval, into the configured private tool prefix; there is no global plugin installation. Review pinned source/archive hashes, declared licenses, and upstream/transitive licenses before use. Pin metadata is not provenance proof for manually supplied binaries.

Artifact handling uses bounded traversal and sampled one-second resource observations; the reported 8 GiB logical-output bound covers OUTPUT, HOME, and TMP and is not a filesystem quota. Archive processing is bounded to 2 GiB, 8 GiB expanded data, 100,000 entries, and nesting depth 3; tool logs are capped at 16 MiB. These bounds do not eliminate all resource risks.

The pinned r2flutter exercises are distinct: referenced-string analysis is not the fuzzy pass. Native Mach-O analysis explicitly targets the main ABI and literal strings in `__TEXT,__cstring`; it does not enumerate all strings. Encrypted artifacts retain readable metadata, but unsupported source content is not decrypted. Decompilation output is reconstructed/partial and is not original Java, Dart, or Swift source. A backend refusal with metadata available is incomplete coverage, not a clean result. Stable finding diffs and variant-APK baselines preserve exact uncompressed-entry provenance.

These tool observations are not an external real-release benchmark or a guarantee of release readiness. Android device coverage is bounded to the specifically reported device exercise; physical iOS validation was skipped. The SDK reports findings only: it does not enforce policy. Screenshot-based prevention is best-effort, not guaranteed. See the [catalog and evidence guide](../docs/catalog/README.md) for boundaries.
## Data handling and recovery

The operator controls workspace artifacts, import locations, and retention. Retention is 14 days; review the cleanup preview before applying cleanup. Pending leases are protected. CLI cleanup supports preview and apply; operator restoration is available through `POST /api/v1/operator/restorations/recover`. This does not make every deletion reversible. Do not import data without authorization, and remove sensitive artifacts when no longer needed.

No raw host-file access, arbitrary host commands, MCP approval, or software installation is granted to an agent. Lab collectors are scoped to the configured lab. There is no arbitrary third-party re-signing or root/hiding workflow.

## Evidence boundaries

Runtime reports, including lab evidence rows, may carry `challenge`, `payload` and `payloadSha256`. When present, Bulwark checks the hash, parses the payload strictly, and requires its content to match the signals and checks beside it. This shows that the row is intact; it does not prove that the findings are true. The lab does not issue challenges or verify attestation tokens.

Catalog entries identify capabilities, implementation locations, prerequisites, limitations, and verification state. The [catalog guide](../docs/catalog/README.md) maps them to actual unit, build, simulator, or physical-device evidence and marks unexercised/unsupported cases. A result on one device or technique does not establish coverage of other devices or techniques. Static iOS signing compares artifact signing evidence; it is not an iOS runtime signer check. Android App Bundle upload-key evidence is distinct from the app-signing key used by Google Play. Artifact reconstruction is partial and cannot recover original Dart or Swift source in general.
