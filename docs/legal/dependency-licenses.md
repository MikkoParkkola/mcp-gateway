# Dependency Licenses (SBOM summary)

**Work:** mcp-gateway
**Generated:** 2026-07-12 via `cargo license` (machine-readable manifest:
[`dependency-licenses.tsv`](dependency-licenses.tsv), 426 crates).
**Purpose:** Confirm that third-party dependencies are compatible with a
PolyForm-Noncommercial-1.0.0 default plus a paid commercial-license offer, and
that none are relicensed under this project's Noncommercial terms.

## Bottom line

No dependency imposes a copyleft or source-disclosure obligation on this
project's first-party code, and no dependency is GPL / AGPL / SSPL / BUSL. The
tree is overwhelmingly permissive (MIT / Apache-2.0). A commercial,
source-available distribution is compatible with the dependency set, subject to
carrying each dependency's own notice.

## License family breakdown

| Family | Approx. count | Obligation | Compatible with NC + commercial? |
|---|---|---|---|
| Apache-2.0 OR MIT (and permissive multi-license) | ~264 | Notice / attribution | Yes |
| MIT | ~69 | Notice / attribution | Yes |
| Apache-2.0 (incl. WITH LLVM-exception, ISC combos) | ~25 | Notice; patent grant | Yes |
| Unicode-3.0 (ICU crates) | ~18 | Notice | Yes |
| ISC / BSD-2 / BSD-3 | ~15 | Notice | Yes |
| MIT OR Unlicense, permissive-OR-Zlib, 0BSD, CC0-1.0 | ~14 | Notice or none | Yes |
| CDLA-Permissive-2.0 (webpki-roots — data) | 3 | Notice (data) | Yes |
| **MPL-2.0** (`option-ext`) | 1 | **File-level** weak copyleft | Yes — obligation is limited to modifications of MPL files themselves; using the crate as a dependency does not affect first-party code |

The browser tests under `ui-tests/` add five npm dev dependencies that are never shipped: Playwright (`@playwright/test`, `playwright`, `playwright-core`, Apache-2.0) and axe-core (`axe-core`, `@axe-core/playwright`, MPL-2.0). They run only in CI against fixtures; the MPL-2.0 file-level obligation would apply only to modified copies of those files, and none are modified or distributed.

The repository's gate scripts use three Python packages that are never shipped: `tree-sitter` and `tree-sitter-rust` (MIT), installed only into the gates' own hash-locked environment `scripts/gate-env`, and PyYAML (MIT), which CI installs pinned for the workflow checks. They run in CI and on developer machines against this repository's own sources.

`r-efi` appears with an LGPL option but is offered as `Apache-2.0 OR
LGPL-2.1-or-later OR MIT`; the permissive option is selected, so no LGPL
obligation attaches.

## Obligations to honor

1. **Notices** — permissive licenses (MIT / Apache-2.0 / BSD / ISC) require
   preserving copyright and license text. These are carried per Cargo's standard
   packaging; the release pipeline ships license files as assets.
2. **MPL-2.0** — if `option-ext`'s own source files are ever modified, those
   modifications must be made available under MPL-2.0. Using it unmodified as a
   dependency carries no such obligation on first-party code.
3. **No relicensing** — third-party crates retain their own licenses and are
   **not** covered by this project's PolyForm-Noncommercial default. The
   Noncommercial default scopes to first-party original material only.

## Bundled fonts (web UI shell)

The web UI shell embeds four font files in the binary (`src/gateway/ui/shell/fonts/`, served from `/ui/assets/`). They are third-party and ship in every release channel, so they are recorded here beside the crates. All are the latin subset served by Google Fonts (`fonts.gstatic.com`), under the SIL Open Font License 1.1; the licence texts sit beside the files.

| Family | Weights | Copyright | Licence file |
|---|---|---|---|
| Big Shoulders | 700, 800 | 2019 The Big Shoulders Project Authors | `OFL-bigshoulders.txt` |
| Overpass | 400 | 2021 The Overpass Project Authors | `OFL-overpass.txt` |
| Overpass Mono | 400 | 2021 The Overpass Project Authors | `OFL-overpass.txt` |

OFL 1.1 lets the fonts be bundled and sold with software, provided the copyright notice and licence travel with them and the fonts are not sold on their own. Both licence texts travel inside the binary: the shell's stylesheet, served beside the fonts, carries them verbatim in its header comment. The font files are unmodified. The shell's stylesheet otherwise comes from the project's own design language (first-party).

## Regeneration

```sh
bash -o pipefail <<'LICENCES' && echo "crates.tsv written"
cargo metadata --format-version 1 --locked | jq -r '
  ["name","version","authors","repository","license","license_file","description"] as $c | ($c|@tsv),
  (.workspace_members as $own | [.packages[] | select(.id as $i | $own | index($i) | not)]
   | sort_by(.name,.version)[] | [.name, .version, (.authors|join("|")), .repository,
     (.license // "NONE"), .license_file, ((.description // "")|gsub("\\s+";" "))] | @tsv)
' > crates.tsv
LICENCES
```

It needs no extra tool. Without the last line, `crates.tsv written`, it failed: do not use the file. Put the crates into `dependency-licenses.tsv` and keep that file's npm and
Python rows, which cargo does not know. A crate marked `NONE` declares no licence: look it up by hand.

From 4.0.0 on, the inventory is regenerated at each release, and before any
commercial-license grant, and checked by hand against the allowed license
families in the table above. No CI job enforces that list.

## Standing

Not legal advice. A reasonable-diligence supply-chain review for counsel sign-off.
