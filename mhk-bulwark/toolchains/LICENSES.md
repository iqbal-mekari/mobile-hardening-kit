# Tool source and license notices

This workspace does not redistribute or install tools by default. `pins.json` records upstream sources and versions; installers place explicitly consented tools under an operator-selected private prefix.

| Tool | Upstream | License / notice |
|---|---|---|
| r2flutter | https://github.com/radareorg/r2flutter | MIT; source commit pinned in `pins.json`. Preserve upstream LICENSE when building/installing. The upstream `make r2` target is forbidden because it installs a user-global radare2 plugin. |
| radare2 | https://github.com/radareorg/radare2 | LGPL-3.0-or-later; source commit pinned in `pins.json`. A distribution must include the applicable LGPL text and corresponding-source/relinking information required by the license. |
| aotopsy | https://github.com/BroNils/aotopsy | BSD-3-Clause; preserve copyright, conditions, and disclaimer from upstream. |
| jadx | https://github.com/skylot/jadx | Apache-2.0; preserve Apache License 2.0 and upstream NOTICE where applicable. |
| apktool | https://github.com/iBotPeaches/Apktool | Apache-2.0; preserve Apache License 2.0 and upstream NOTICE where applicable. |
| bundletool | https://github.com/google/bundletool | Apache-2.0; preserve Apache License 2.0 and upstream NOTICE where applicable. |

Source archives are pinned by full commit and measured SHA-256 in `pins.json`; source builds are enabled only for the reviewed recipes and supported Unix platforms. Installations require explicit tool-specific operator consent, remain under a private prefix, and record provenance. Build outputs are staged privately before promotion. APKid is deliberately not pinned or bundled: its upstream terms are GPL/commercial and require separate license review. No ipsw dependency is configured.
