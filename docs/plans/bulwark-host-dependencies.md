# Bulwark host dependency decision

## Decision

Bulwark is a host-side analysis workbench. Keep its dependencies out of the shipped Mobile Hardening Kit runtime: no new kit runtime dependencies, Android NDK/C++ integration, or `INTERNET` permission. The host Go application uses the official MCP Go SDK `github.com/modelcontextprotocol/go-sdk` v1.8.0 and `howett.net/plist` v1.0.1, as pinned in `mhk-bulwark/go.mod`. Their upstream licenses are Apache-2.0 and MIT respectively; retain and review the upstream license notices when distributing the host tool.

Host analysis tools are private-workspace, explicitly pinned external tools recorded in [`mhk-bulwark/toolchains/pins.json`](../../mhk-bulwark/toolchains/pins.json). They are not dependencies of the kit package or app runtime. Tool hashes below are the repository's pin metadata for exact upstream downloads/source archives, not proof that a manually supplied executable has that provenance.

| Tool / pin | Source and checksum | Declared license / prerequisite |
|---|---|---|
| JADX 1.5.6 | [Release archive](https://github.com/skylot/jadx/releases/download/v1.5.6/jadx-1.5.6.zip); SHA-256 `545ea2be9c242511bc145755cf4bda2485ade42966e096f8b4d3da2a230e8974` | Apache-2.0; JDK 11+ |
| Apktool 3.0.3 | [Release JAR](https://github.com/iBotPeaches/Apktool/releases/download/v3.0.3/apktool_3.0.3.jar); SHA-256 `dbf930b076c6b9be08d57c449cacefc3bdd6b71ebd59b3066fc0e1f5b14f9423` | Apache-2.0; JDK 8+ |
| bundletool 1.18.3 | [Release JAR](https://github.com/google/bundletool/releases/download/1.18.3/bundletool-all-1.18.3.jar); SHA-256 `a099cfa1543f55593bc2ed16a70a7c67fe54b1747bb7301f37fdfd6d91028e29` | Apache-2.0; JDK 11+ |
| radare2 6.2.6 | [Pinned source archive](https://codeload.github.com/radareorg/radare2/tar.gz/06a7c9d35468676cc3fe6ea299885cf53aa8ad9b); SHA-256 `63a68b33c2785de7d679af20ce3c73e9c46645fc53cbd61a1e5d8c3a83c8d5ec` | LGPL-3.0-or-later; see upstream notices; C/C++ compiler, make, patch, SDB 2.6.2, Capstone 5 |
| r2flutter 0.5.1 | [Pinned source archive](https://codeload.github.com/radareorg/r2flutter/tar.gz/8a9e54be29ab8ceb2e1dedb9578a3f62d831fc4d); SHA-256 `8555a3beb7d246ea98d664621cf0bfbbfc77850dc07b3b906d8e558233b92e5f` | MIT; radare2 6.2.6, C compiler, make |
| aotopsy `01011df108eaf5a0c1757cf5842115f9fb8b6303` | [Pinned source archive](https://codeload.github.com/BroNils/aotopsy/tar.gz/01011df108eaf5a0c1757cf5842115f9fb8b6303); SHA-256 `ebf9bf6500352f480d64e2cf1e16978fbb3291e22a4fbd6d9aa2a5172446eb9d` | BSD-3-Clause; Go 1.25.4 |

Source-build subdependencies are pinned in the same manifest: SDB revision `493d5ced7e81409c908a61a27dd58410b3c68d67`, SHA-256 `3e1e130eae709e81b461b6de386cb43ed13fd4c079c8755ed3d2323c31fd3431`, BSD-3-Clause (`COPYING`); Capstone revision `6239535e10983d883eab76e2f85ff0c0a35e28c9`, SHA-256 `84cdf9ddcc93becbef36939b8f08cf4cbe4ec95a49518cfb00384493fe5baac1`, BSD-3-Clause AND NCSA (`LICENSE.TXT`, `LICENSE_LLVM.TXT`). These are build dependencies of the host analysis tooling, never mobile runtime dependencies.

APKiD is optional and is not part of the current pinned tool set. Do not bundle, install, or enable it until its exact source/version, transitive dependencies, and applicable license texts have been reviewed and approved. An unpinned optional tool is not an accepted dependency.

## Installation and trust boundary

Tool installation requires operator consent to a displayed plan containing version/revision, source URL, hash, license, destination, prerequisites, and dependency information. Installation is scoped to the private Bulwark workspace; do not install global plugins or modify a user's global tool environment. Operators can instead configure explicit absolute tool paths, but a version check does not prove checksum or license provenance for a manually supplied tool.

Treat external-tool output as untrusted input: constrain resource use and parsing to bounded artifact handling; do not interpret tool output as commands or trusted policy. Generated source is not exposed to an agent unless trusted owner policy enables `--allow-agent-source`; the MCP `--source` option alone cannot override that policy. The restricted credential and same-OS-account separation are not a security boundary. No arbitrary host command, raw host-file access, third-party re-signing, or root/hiding operation is granted.

## Scope

This is a host-tooling dependency decision only. It does not add dependencies to the Flutter package, Android/iOS runtime libraries, or native cores, and it does not assert acceptance of a production backend/profile or completeness of reconstructed app source.
