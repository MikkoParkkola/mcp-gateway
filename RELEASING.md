# Releasing mcp-gateway

This is the operator's runbook for cutting a final release (written for `v4.0.0`) and
for recovering a release that published some artifacts and not others. Every job and
step named here exists in `.github/workflows/release.yml`, `.github/workflows/ci.yml`
or `.github/workflows/docker.yml`, or under `scripts/release/`; if a name here stops
matching, the workflow changed and this file is stale.

For a beta or release candidate (`v4.0.0-beta.N`, `v4.0.0-rc.N`) see
[`docs/release/v4.0.0-prerelease-channel.md`](docs/release/v4.0.0-prerelease-channel.md),
which lists what each channel does on a prerelease tag.

## What a tag push starts

Pushing a `v*` tag starts three workflows at once. None of them can wait for, or read
outputs from, another:

| Workflow | Publishes | Jobs, in order |
|---|---|---|
| `release.yml` | GitHub release + binaries, crates.io, npm, Homebrew tap, MCP Registry listing | `security-gate`, `secret-leak-lint`, `release-criteria`, `task-sdk-recovery` → `verify` → `build` → `release` → `publish`, `npm-publish`, `homebrew-update` (in parallel); `publish` and `npm-publish` → `publish-mcp-registry`, which waits up to 180 minutes for `ci.yml` `docker-manifest` to succeed on the tag, then checks the signature on what `:VERSION` serves |
| `ci.yml` | ghcr.io images (`:VERSION`, `:latest`, `:MAJOR.MINOR`, each also `-full`) | the CI suite plus `release-criteria` and `release-script-tests` → `docker-build` (amd64, arm64) → `docker-manifest` |
| `docker.yml` | nothing on a tag | builds, scans and smoke-tests the image; its push steps are off on tags |

The VS Code and Cursor install buttons in `README.md` are deeplinks that run
`mcp-gateway serve --stdio` from the user's `PATH`. No workflow publishes them, so there
is nothing to publish or recover there. They pick up whichever binary the user installed
through one of the channels above.

**crates.io can publish while the image fails.** `release.yml`'s `publish` job does not
depend on `ci.yml`. If `docker-build` fails Trivy or its smoke test, crates.io, npm,
Homebrew and the GitHub release can all be live with no image. That state is expected
and recoverable; see [Recovery](#recovery-from-a-partial-publish).

**Nothing after the tag asks a human.** No publishing job declares an `environment:`,
so there is no approval step. Once the gates below pass on the tag, `cargo publish` runs.
The tag push is the point of no return.

## Gates on the tag, and what they do not check

`release.yml` `verify` runs `Check tag against manifest and classify the channel`
(`scripts/release/check_tag_manifest.py`). `ci.yml` `docker-build`/`docker-manifest` run
the same script in their `Extract tag` steps. **Exit 0 from `check_tag_manifest.py` is
necessary, not sufficient.** It checks that the tag, `Cargo.toml` and `Cargo.lock` agree
on the version and classifies stable versus prerelease. It says nothing about whether the
release is ready.

The release tooling's unit tests run in `ci.yml`'s `release-script-tests` job and fail
every pull request that breaks them. Only the live ledger checks are report-only off a tag.

Readiness is gated by the `release-criteria` job (in both `release.yml` and `ci.yml`), in
particular `Require completed acceptance in publishing context`, which runs
`scripts/release/check_scope_acceptance.py --publish-check`. On a tag whose version is
`4.0.0` (with or without a suffix) it exits 1 while any scope criterion is pending. That
makes it the gate that keeps an accidental `v4.0.0` tag push from reaching crates.io.
A `4.0.0-beta.N` or `4.0.0-rc.N` prerelease (manifest and tag both) gets the consistency
checks only, by owner decision of 2026-09-25, so a beta can reach the opt-in channels before
the scope is done. Any other suffix still needs full acceptance.
It checks only what the ledgers record, so it is only as good as their grading. **It
applies only when the manifest or tag version is `4.0.0`.** On any other version
(`4.0.1`, say) nothing between the tag and `cargo publish` checks readiness beyond
`check_tag_manifest.py`, the security gates and the `verify` test suite. See
[Fixing forward](#fixing-forward-with-a-new-patch-version).

## Final-release sequence

Run from a clean checkout of the release commit (the tip of the release line).

### 1. Preconditions (before any tag exists)

First merge the version bump, in its own pull request with the `no-changelog` label. The
bump changes files that ship, such as `server.json`, and has no entry of its own, so in
one pull request with the fold below it turns the *Changelog fragment* check red. It comes
before the fold because the Security check reads the new release heading only once
`Cargo.toml` names that version.

Then land the changelog. Pull requests add `changelog.d/<number>.<type>.md` rather
than editing the shared section, so the release folds them in: on a branch cut from
the release line, run the commands below, rename `## [Unreleased]` to the release
heading, add a new empty `## [Unreleased]` above it, and merge that as a pull request. The *Changelog fragment* check accepts a
`CHANGELOG.md` edit only in a pull request that deletes fragments and leaves none, and
a fragment may be deleted only in such a pull request. A release with no pending
fragments needs no fold; if its heading rename still edits `CHANGELOG.md`, apply the
`no-changelog` label.

```sh
python3 scripts/release/check_security_fragments.py   # every Security bullet: Affects + Operator action
python3 scripts/release/changelog_fragments.py assemble --dry-run | less   # review
python3 scripts/release/changelog_fragments.py assemble   # writes CHANGELOG.md, deletes the fragments
```

The same pull request numbers the pending UPGRADING entries. Pull requests add
`upgrading.d/<pr>.md` rather than a numbered item in `docs/UPGRADING-4.0.md`; the
assembler numbers them from `upgrading.d/.frozen-max` + 1 in file-name order, adds
each row and section, raises `.frozen-max` and deletes the fragments:

```sh
python3 scripts/release/upgrading_fragments.py assemble --dry-run | less   # review
python3 scripts/release/upgrading_fragments.py assemble   # writes the guide and .frozen-max, deletes the fragments
python3 scripts/release/notes_refusals.py write           # the release notes gain a row for each new item that can refuse the start
```

Read the rows it added and reword them where a plain condition is clearer. The assembler also
gives each changelog entry that cites `upgrading.d/<pr>.md` its item number. Stage the deleted
fragments before running `scripts/release/check_version_sites.py`: it reads every tracked file.

For 4.0.0 only, the same pull request also folds the older `## [4.0.0] - Unreleased`
section, so that the release leaves exactly one `[4.0.0]` heading. The
section of every beta that was tagged stays as history, published or not. Before the fold,
every pull request that `docs/release/v4.0.0-release-notes-DRAFT.md` cites must be merged,
or its mention removed from the draft. Under Thanks, a closed one may stay if its work shipped in
another pull request, as it did for #1759 and #3419.

0. `[4.0.0-beta.3]` already has its section, added after the tag as history above
   `[4.0.0-beta.2]`; nothing to do here. beta.3 was tagged without a fold, so that section holds
   the `[Unreleased]` bullets and fragments of the `v4.0.0-beta.3` tree, and no fragment was
   deleted for it: `[4.0.0]` collects them again.
1. Rename `## [Unreleased]` to `## [4.0.0] - <date>`.
2. Move every bullet of `## [4.0.0] - Unreleased`, and its upgrading and performance-numbers
   notes, into the matching subsection of the new heading. Copy (don't move) into the new heading every
   bullet that appears only in `[4.0.0-beta.1]` or `[4.0.0-beta.2]` (the entries of every
   later beta are already in `[Unreleased]` and the fragments, so nothing is copied from
   those). The beta sections keep their bullets as
   history. Create a missing subsection in the order Added, Changed, Removed, Fixed, Security.
3. Delete the old heading and its "Not tagged yet" note. Its other two notes go right under the new
   heading, above Highlights. In the copied bullets, leave out what is only about this repository's
   CI: the beta.1 bullet on the `-full` smoke gate, and the sentences on the new CI step and the
   kind check in the two Helm chart bullets.
4. Reword the preface of every beta section that stays, so each one says what that beta was, in the past tense, and points to
   the `[4.0.0]` section above as the complete list. Remove any text under `[4.0.0]` that calls
   criteria open or lists known gaps, the last sentence of Highlights included.
5. Give every Security entry in the new heading the versions it affects and what an operator
   has to do, or "no action" when there is nothing to do. Fragment bullets already carry this
   (checked above by `check_security_fragments.py`); the older section's ten bullets do not.
   Their lines are ready in `docs/release/v4.0.0-gate-day-procedure.md`, freeze day step 2. Run that
   check again when the bullets are in place: with the version bumped, it reads the new heading too.
   Some bullets copied from beta.1 and beta.2 no longer describe 4.0. Correct them in the copy, and
   drop tracker ids there, which the hygiene check refuses in new lines:
   - "WebSocket is not a configurable backend transport": leave out; `url` takes `ws://` and `wss://`.
   - The required audit log: it rotates, and is on by default with auth on, so no
     `enabled: true` is needed.
   - "A config or env file other users can read": Windows checks files too, by their access list.
   - Undeclared argument keys: "an unlisted tool is forwarded and counted" holds only under
     `standard`. The gateway lists the backend's tools first, and `closed`, the default, refuses a
     tool the list lacks.
   - Attestation: `enforce` is accepted, and covers the direct route.
   - Cost budgets: a blocked budget opens again at the host's local midnight, not at UTC midnight.
6. Add a new empty `## [Unreleased]` above, and move the "New entries go in" comment to it. In the
   links at the end of the file, compare `[Unreleased]` from `v4.0.0` to `HEAD` and end `[4.0.0]`
   at `v4.0.0`.
7. Check the Known limitations section of `docs/release/v4.0.0-release-notes-DRAFT.md`.
   Every MIK id named there must be open and in a milestone later than 4.0.0 (4.0.1 or after).
   If a named ticket is in the 4.0.0 milestone, or already Done, the line is stale. One example
   is a "planned for 4.0.1" line pointing at a ticket that moved into 4.0.0 and landed. Rewrite
   or remove the line before the tag. Each id's milestone and state is read from Linear; no
   script checks this today.

Then, once that pull request has merged:

```sh
git fetch origin && git switch --detach origin/docs/ranking-1-release-line   # or the release branch
git status --short                                  # must print nothing

python3 scripts/release/check_tag_manifest.py --tag v4.0.0   # exit 0 (necessary, not sufficient)
python3 scripts/release/count-release-criteria.py --check    # exit 0: ledger header matches rows
bash scripts/release/check-cited-commits.sh HEAD             # exit 0: every cited commit is on this line
python3 scripts/release/check_scope_acceptance.py --release  # exit 0: no pending scope criterion
```

`check_scope_acceptance.py --release` is the local equivalent of the tag-time
`--publish-check`. If it lists pending criteria, stop: the tag run will fail at
`release-criteria` and publish nothing. Better to find that out here than from a red run. NFR.PKG.1 and
NFR.SEC.7 are among the criteria it reads, so it cannot pass until steps 2 and 3 have run
and their evidence is graded in the ledger. Run steps 2 and 3, then run this block again.

The ledger records a circularity in NFR.PKG.1: as worded it asks for the image a tag
publishes, and the tag is gated on the criterion. Step 2 is the pre-tag evidence the
workflow provides. Whether that evidence is enough to grade the row is the ledger
owner's decision, not this runbook's.

Also check the manual item `release.yml` names in its `secret-leak-lint` comment: no open
P0/P1 security tickets in the tracker. No gate automates that.

`ci.yml` runs on pushes to the release line too, but such a push skips the heavy jobs.
That makes the step 2 dispatch the run that exercises the full suite (including
`public-claims` and the helm/usability smoke jobs that `docker-build` needs) on the exact
commit. Tag that commit and no other.

### 2. Rehearse the container publish (NFR.PKG.1, before the tag)

`docker-build` and `docker-manifest` otherwise run for the first time on the real tag.
`ci.yml`'s `workflow_dispatch` input `rehearse_manifest` runs them on a branch. Each leg
builds natively, pushes by digest, runs `Smoke test the image (it must start and report
healthy)` and `Smoke test the full variant (it must spawn npx and uvx)`, and
`docker-manifest` stops after `Assert the list carries both platforms`. No release tag,
signature or registry listing is created.

```sh
gh workflow run ci.yml --ref docs/ranking-1-release-line -f rehearse_manifest=true
# -L1 alone can return an earlier dispatch; confirm headSha equals `git rev-parse HEAD`
gh run list --workflow ci.yml --event workflow_dispatch --branch docs/ranking-1-release-line \
  -L1 --json databaseId,headSha,createdAt
gh run watch <databaseId>
```

Pass: the run's `headSha` is the commit you will tag, every job is green, both
`Docker (amd64)` and `Docker (arm64)` included, and `Docker manifest list` is green
through `Assert the list carries both platforms`. `release-criteria` may be red here:
off a tag it is `continue-on-error`, and a dispatch counts as a publishing context for
`--publish-check`.

### 3. Deploy the release build to the listening gateway (NFR.SEC.7)

NFR.SEC.7 closes when the gateway actually listening on `127.0.0.1:39401` carries the
merged security controls. A lane prepares the build and installs it beside the old one, which
stays for rollback. The gateway restarts onto it only after the release owner's word. The lane
then re-runs the probe that sends a foreign `Origin` and `Host`.
The cutover runbook is kept with the maintainer's private release records. Before the tag,
use the runbook's self-build option (1b) on the release commit. After the tag (step 6
below), repeat with option 1a against the `v4.0.0` `mcp-gateway-darwin-arm64` asset: set
`NEW` to the release version and check the digest against that release's
`SHA256SUMS.txt` line, not the digest the runbook hard-codes for an older release.

Pass: the runbook's step 7 command exits 0.

```sh
python3 scripts/dev/check-control-drift.py http://127.0.0.1:39401/mcp
```

### 4. Tag and push, once

```sh
git tag -a v4.0.0 -m "mcp-gateway 4.0.0"
git push origin v4.0.0          # this tag only; never `git push --tags`
```

Record the run IDs of the three workflows:

```sh
gh run list --commit "$(git rev-parse HEAD)" --event push --json workflowName,databaseId,status
```

### 5. Watch each stage and verify before trusting the next

Each row has one owner. The release lead reads the tag run's job logs; a release lane runs the
commands against the published names on a Linux aarch64 host unless the row says otherwise.

| Stage (job) | Verify | Owner |
|---|---|---|
| `release.yml` `verify` | `Check tag against manifest and classify the channel` classified the tag as `stable`; `Verify publish package` (`cargo publish --dry-run`) green | release lead |
| `release.yml` `release` | The job signs each binary, writes its SBOM, uploads everything to a **draft**, verifies what the draft serves (`Verify the draft release's assets`), and only then publishes. `gh release view v4.0.0` shows 5 binaries, each with `.spdx.json` and `.sigstore.json`, the license files, and `SHA256SUMS.txt` with its bundle; not marked prerelease. Download one binary and run `cosign verify-blob --bundle <binary>.sigstore.json --certificate-identity https://github.com/MikkoParkkola/mcp-gateway/.github/workflows/release.yml@refs/tags/v4.0.0 --certificate-oidc-issuer https://token.actions.githubusercontent.com <binary>` and `sha256sum -c SHA256SUMS.txt`. Rehearse before tagging: `gh workflow run ci.yml --ref <branch> -f rehearse_binary_signing=true` signs one binary into a draft release, verifies it, and deletes it | lane, on a Linux arm64 host |
| `release.yml` `publish` | `xh https://crates.io/api/v1/crates/mcp-gateway/4.0.0` returns the version (200, not 404); `cargo search` reads a search index that can lag, so do not rely on it; `cargo install mcp-gateway --version 4.0.0` succeeds | lane, on a Linux arm64 host, in a scratch `CARGO_HOME` |
| `release.yml` `npm-publish` | `npm view @mikkoparkkola/mcp-gateway dist-tags` shows `latest: 4.0.0`; `npm view @mikkoparkkola/mcp-gateway@4.0.0 dist.attestations` is present | lane, on a Linux arm64 host |
| `release.yml` `homebrew-update` | `MikkoParkkola/homebrew-tap` has commit `mcp-gateway 4.0.0`; `brew update && brew upgrade mcp-gateway && mcp-gateway --version` prints 4.0.0 | lane: the tap commit anywhere; the `brew` line on the release owner's Mac, after the step 6 NFR.SEC.7 redeploy (an upgrade can replace the binary the listening gateway runs) |
| `ci.yml` `docker-build` | both legs green, including the Trivy and both smoke-test steps, against the pushed digest | release lead |
| `ci.yml` `docker-manifest` | `Verify the release signature + SBOM attestation` and `Assert the release tag resolves to the signed digest` green | release lead |
| `release.yml` `publish-mcp-registry` | `Wait for CI to verify the release image`, `Publish to MCP Registry` and `Check the registry lists this release as latest` green | release lead |

### 6. Post-publish checks against the published names

CI evidence is by digest, from inside the run. These checks exercise the names users pull.

**NFR.PKG.1, the published image starts and serves.** `scripts/ci/smoke-image.sh` is the
same gate `docker-build` runs. It starts the container, waits for its `HEALTHCHECK`, makes
an MCP request over a published port from outside the container, and checks the
no-config first run. Run it on a Linux host against the released tag:

```sh
scripts/ci/smoke-image.sh ghcr.io/mikkoparkkola/mcp-gateway:4.0.0
scripts/ci/smoke-full-image.sh ghcr.io/mikkoparkkola/mcp-gateway:4.0.0-full
```

A host only pulls its own architecture. Run it on both an amd64 and an arm64 host, or
cite the per-architecture CI legs (`Docker (amd64)`, `Docker (arm64)`) for the
architecture you did not run. Also confirm the stable pointers moved and are signed, with
cosign 2.6.5 or later on 2.x, or 3.1.3 or later on 3.x (earlier versions accept signatures they should refuse:
GHSA-fx35-mq7g-6g98, GHSA-whqx-f9j3-ch6m):

```sh
for t in 4.0.0 4.0 latest; do crane digest ghcr.io/mikkoparkkola/mcp-gateway:$t; done   # all three equal
cosign verify ghcr.io/mikkoparkkola/mcp-gateway@"$(crane digest ghcr.io/mikkoparkkola/mcp-gateway:4.0.0)" \
  --certificate-identity https://github.com/MikkoParkkola/mcp-gateway/.github/workflows/ci.yml@refs/tags/v4.0.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com   # the identity ci.yml signs with
```

**NFR.PKG.1, the two-platform manifest list (post-tag, required).** The row was graded
MET before the tag on pre-tag evidence (operator ruling
`nfr_pkg_1_closes_on_pre_tag_evidence`, 2026-09-24), so the tag-time manifest list is
verified here, after publishing. For the `v4.0.0` tag's `ci.yml` run, confirm that
`Docker manifest list` → `Assert the list carries both platforms` is green, and that both
`Docker (amd64)` and `Docker (arm64)` passed `Smoke test the image (it must start and
report healthy)` and `Smoke test the full variant (it must spawn npx and uvx)`. Then:

```sh
crane manifest ghcr.io/mikkoparkkola/mcp-gateway:4.0.0 | jq -r '.manifests[].platform | "\(.os)/\(.architecture)"'
# must list linux/amd64 and linux/arm64
```

If either check fails, follow [If the image fails but everything else
shipped](#if-the-image-fails-but-everything-else-shipped).

**NFR.SEC.7, deploy the release build to the listening gateway.** Repeat step 3 with the
published `v4.0.0` `mcp-gateway-darwin-arm64` asset (runbook option 1a), then run
`check-control-drift.py http://127.0.0.1:39401/mcp`. Now that the tag exists, its
provenance note can corroborate `v4.0.0`. Pass is exit 0.

Owners for this step:

| Check | Owner |
|---|---|
| `smoke-image.sh` and `smoke-full-image.sh` on the published tags | lane, on a Linux arm64 host; amd64 by citing the `Docker (amd64)` leg |
| `crane digest` for `4.0.0`, `4.0` and `latest`; `cosign verify` on that digest | lane, on a Linux arm64 host |
| The two-platform manifest list | lane, on a Linux arm64 host, reading the CI step too |
| NFR.SEC.7 redeploy and `check-control-drift.py` | lane, on the release owner's Mac: install beside the previous binary, which stays for rollback. Restart only after the release owner's word, tell every lane first, and check `/health` afterwards |
| Grading the results in the criteria ledger | release lead (ledger owner) |

Record both results as evidence for the criteria ledger. The ledger owner grades them;
this runbook does not edit the ledger.

### 7. Public surfaces: read back what people and search engines see

Every surface below should state the released version where it shows one, the same
one-sentence summary as the top of `README.md`, and only numbers found in
`benchmarks/public_claims.json` or the docs it cites. `README.md` and `llms.txt` must be
final in the tagged commit: crates.io, npm and docs.rs keep the README they were published
with. Surfaces fed from repository files (crates.io, npm, docs.rs, MCP Registry, Homebrew)
change only through those files and the publish jobs above. The GitHub About description and
homepage, the wiki, the profile README and the personal site are edited by hand after the
tag, then read back here. Read each surface in full, not only the line that names the
project.

| Surface | Source of its text | Read back | Pass |
|---|---|---|---|
| README | `README.md` | open the repository page | summary sentence and install steps describe 4.0.0 |
| `llms.txt` | `llms.txt` | `gh api repos/MikkoParkkola/mcp-gateway/contents/llms.txt --jq .content \| base64 -d` | summary matches the README; no savings percentage anywhere in the file |
| GitHub About and topics | `gh repo edit`, after the tag | `gh repo view MikkoParkkola/mcp-gateway --json description,homepageUrl,repositoryTopics` | description states the released behaviour and matches the README summary; homepage is `https://github.com/MikkoParkkola/mcp-gateway/wiki`; topics unchanged from the set last approved for release |
| crates.io | `Cargo.toml` `description`, `keywords` | `xh -b GET https://crates.io/api/v1/crates/mcp-gateway user-agent:mcp-gateway-release-check \| jq '.crate \| {max_stable_version, description, keywords}'` | `max_stable_version` is 4.0.0; description matches `Cargo.toml` |
| crates.io and npm README | `README.md` at the tag | open `https://crates.io/crates/mcp-gateway/4.0.0` and `https://www.npmjs.com/package/@mikkoparkkola/mcp-gateway/v/4.0.0` | the rendered README is the 4.0.0 one |
| docs.rs | the published crate | open `https://docs.rs/mcp-gateway/4.0.0` | the build succeeded and shows 4.0.0 |
| npm | `npm/package.json` (version stamped at publish) | `npm view @mikkoparkkola/mcp-gateway@4.0.0 version description keywords` | 4.0.0; description matches `npm/package.json` |
| MCP Registry | `server.json` | `xh -b GET 'https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.MikkoParkkola/mcp-gateway' \| jq '.servers[] \| select(._meta["io.modelcontextprotocol.registry/official"].isLatest) \| .server \| {version, description}'` | latest entry is 4.0.0; description matches `server.json` |
| Homebrew | the formula written by `homebrew-update` | `gh api repos/MikkoParkkola/homebrew-tap/contents/Formula/mcp-gateway.rb --jq .content \| base64 -d \| head -6` | `version "4.0.0"`; `desc` matches `release.yml` |
| Container image | `ci.yml` `docker-manifest` | step 6 | already covered there |
| GitHub licence | `LICENSE` on `main`, the default branch GitHub reads (not the release line), so read it back after 4.0.0 reaches `main` | `gh api repos/MikkoParkkola/mcp-gateway/license --jq '{path, spdx: .license.spdx_id}'` | path `LICENSE`; spdx `NOASSERTION` or `PolyForm-Noncommercial-1.0.0`, never `MIT` (`LICENSE-MIT` stays in the root as the text of earlier releases' grant) |
| Glama listing | the repository | open `https://glama.ai/mcp/servers/MikkoParkkola/mcp-gateway` | shows the current description; no stale version text |
| GitHub wiki | the `mcp-gateway.wiki` repository, edited after the tag | `git clone https://github.com/MikkoParkkola/mcp-gateway.wiki.git` and read `Home.md` | summary, facts and links match the README; every link resolves on `main` |
| Profile README | `MikkoParkkola/MikkoParkkola` `README.md`, edited after the tag | `gh api repos/MikkoParkkola/MikkoParkkola/readme --jq .content \| base64 -d` | license `PolyForm-NC`; description matches the README; no savings percentage |
| Personal site | `MikkoParkkola.github.io` `index.html`, edited after the tag | `xh -b GET https://mikkoparkkola.github.io/` | card text matches the README summary |

A row that fails is fixed at its source and read back again. Record each read-back with
its date as release evidence.

## Recovery from a partial publish

### Rules that apply to every target

1. **Re-run failed jobs in the same run. Do not re-push the tag or dispatch a new run.**
   `gh run rerun <run-id> --failed` re-runs only the failed jobs and the jobs that depend
   on them. A fresh run (a re-pushed tag, or `release.yml`'s `workflow_dispatch` with
   `tag: v4.0.0`) repeats every publish that already succeeded. A dispatch must run at
   the tag itself (`gh workflow run release.yml --ref v4.0.0 -f tag=v4.0.0`): `resolve`
   refuses one started from any other ref, which would build that ref and sign the
   binaries as it. On crates.io and npm that
   is a hard failure, because the version already exists.
   **A re-run builds the tagged commit again.** It cannot pick up a fix pushed to a
   branch afterwards. Re-run only for a transient failure: a runner, network or registry
   error, or a timeout. A defect in the code, the Dockerfile or a workflow needs a new
   version (see [Fixing forward](#fixing-forward-with-a-new-patch-version)).
2. **A red publish job does not prove nothing was published.** `cargo publish` can upload
   the crate and then fail while it waits for the index. `npm publish` can fail after the
   registry has accepted the tarball. Query the registry (step 5's commands) before any
   re-run.
3. **Do not move or delete the `v4.0.0` git tag once anything is published.** crates.io
   and npm hold the tag's contents for good, and Homebrew and the MCP Registry point at
   that tag's assets and images. A fix ships forward as `4.0.1`.
4. **A failed job can be re-run for 30 days.** GitHub refuses to re-run a workflow
   run more than 30 days after it started
   ([re-running workflows](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/re-run-workflows-and-jobs)).
   The build artifacts outlast that: `release.yml` `build` uploads with
   `retention-days: 90`, which is the repository's artifact retention setting and the
   most that takes effect (a larger value is clamped to it). So within 30 days a failed
   `release` job re-runs against the same binaries. `ci.yml` keeps the same window:
   `docker-build` uploads the `image-digests-*` artifacts with `retention-days: 90`, and
   a `docker-manifest` re-run within 30 days finds the leg digests. Re-running
   `docker-build` instead pushes new digests, so the
   index that gets signed and promoted is a new one, not whatever an earlier attempt
   pushed. If the repository retention setting changes, change these three
   `retention-days` values and `HANDOFF_RETENTION_DAYS` in
   `scripts/release/test_check_tag_manifest.py` with it.

### Per target

| Target (job) | Mutable once published? | Half-finished state | Recovery | Verify |
|---|---|---|---|---|
| Gate jobs, `verify`, `build` (`release.yml`) | Nothing published | Run red before `release` | Fix on the branch, then delete and re-create the tag **only if** `gh release view v4.0.0`, the crates.io API and `npm view` all show no 4.0.0 and `ci.yml` published no image (check `crane digest ...:4.0.0` fails). Query crates.io through `xh https://crates.io/api/v1/crates/mcp-gateway/4.0.0`, not `cargo search`, which can lag. A crates.io version, once uploaded, can never be uploaded again, only yanked, so re-tagging after crates.io has the version is forbidden. Otherwise treat it as published and fix forward | Registry queries in step 5 |
| GitHub release (`release`) | Yes: assets can be edited or deleted | Release exists with some or no assets, or the job failed after `Create Release` | `gh run rerun <run-id> --failed` (within the artifact window). Check whether the repository has GitHub immutable releases enabled, and whether `softprops/action-gh-release` replaces existing assets, before relying on a re-run to overwrite them. **Never replace an asset after `homebrew-update` ran**: the formula pins the SHA-256 values from `SHA256SUMS.txt` | `gh release view v4.0.0 --json assets`; `sha256sum -c SHA256SUMS.txt` |
| crates.io (`publish`) | **No.** A version can never be re-published or deleted, only yanked | Published or not; the job's colour does not tell you which (rule 2) | Not published: `gh run rerun <run-id> --failed`. Published but broken: `cargo yank mcp-gateway@4.0.0`, fix, release `4.0.1` through this runbook | `xh https://crates.io/api/v1/crates/mcp-gateway/4.0.0` (404 means not published); `cargo info mcp-gateway@4.0.0` |
| npm (`npm-publish`) | **No.** npm refuses to reuse a version number, even after an unpublish ([npm unpublish policy](https://docs.npmjs.com/policies/unpublish)) | Published with or without provenance, or not at all | Not published: re-run failed jobs. Published but broken: `npm deprecate @mikkoparkkola/mcp-gateway@4.0.0 "<reason>"` and ship `4.0.1`. If `latest` points wrong: `npm dist-tag add @mikkoparkkola/mcp-gateway@<good> latest` | `npm view @mikkoparkkola/mcp-gateway dist-tags versions` |
| Homebrew tap (`homebrew-update`) | Yes, it is a git commit | Formula not bumped, or bumped against assets that later changed | Re-run failed jobs. `Commit and push formula bump` exits 0 if the formula is already current, so a re-run is idempotent. A bad bump: `git revert` in `MikkoParkkola/homebrew-tap` | `brew fetch --force mcp-gateway` (checks the SHA-256 values); `brew test mcp-gateway` |
| ghcr.io images (`ci.yml` `docker-build`, `docker-manifest`) | Tags yes, digests no. Signatures and SBOMs attach to digests | `docker-build` red: no release tag exists (legs push by digest only). `docker-manifest` red: the index exists under its provenance `sha-` tag, and `:4.0.0` exists only if `Publish the release tags (copy the verified index by digest)` ran | Transient failure only (rule 1): re-run the **whole** `ci.yml` run with `gh run rerun <run-id>`. `docker-build` sets `fail-fast: true`, so one failed leg cancels the other, and GitHub's documentation does not say whether `--failed` also re-runs cancelled jobs. `publish-mcp-registry` lives in `release.yml` and waits for this tag's `docker-manifest` to succeed: if that job ends red, the listing fails at once, and re-running `ci.yml` does not restart it (see the MCP Registry row); never full-re-run once it is green, because a published registry version must be assumed unchangeable. A full re-run of `ci.yml` publishes nothing outside ghcr.io, and it rebuilds both legs, so the digest expiry in rule 4 does not apply. A code defect ships as `4.0.1`. `docker buildx imagetools create` onto the same verified digest is idempotent. If a tag points at the wrong digest, re-point it with `docker buildx imagetools create --tag ghcr.io/mikkoparkkola/mcp-gateway:<tag> ghcr.io/mikkoparkkola/mcp-gateway@<signed digest>`. Delete stray package versions in the GitHub Packages UI | `Assert the release tag resolves to the signed digest` green; step 6 checks |
| MCP Registry (`release.yml` `publish-mcp-registry`) | Assume not. Check the registry's current documentation before trying to change a published version | Not listed, or listed pointing at `:4.0.0` | Before any recovery, read `https://registry.modelcontextprotocol.io/v0.1/servers/io.github.MikkoParkkola%2Fmcp-gateway/versions/4.0.0`. Not listed: once `ci.yml` `docker-manifest` is green, re-run only the failed `publish-mcp-registry` job in `release.yml` (`gh run rerun <run-id> --failed`); a full `release.yml` re-run repeats the crates.io and npm publishes, which refuse a version they already hold. Already listed: a re-run skips the publish and only runs the check | The registry entry names `ghcr.io/mikkoparkkola/mcp-gateway:4.0.0` |
| VS Code / Cursor | No publisher | None | Nothing to recover; the deeplinks run the installed binary | `mcp-gateway --version` on the installing host |

### If the image fails but everything else shipped

This is the most likely partial state, because the two workflows gate independently. The
binary channels are fine to leave live. If the failure was transient, re-run the whole
`ci.yml` run for the tag (ghcr.io row). Otherwise the image cannot be produced from the
`v4.0.0` commit: a re-run rebuilds that commit, and a fix pushed to a branch never
reaches it. Fix the defect and ship the image with `4.0.1` along with everything else.
Do not push a second tag at the same version.

### Fixing forward with a new patch version

When crates.io or npm already hold a broken `4.0.0`, the fix ships as `4.0.1`:

1. Bump `version` in `Cargo.toml` and refresh `Cargo.lock`. `check_tag_manifest.py`
   refuses a tag the manifest does not match. npm and `server.json` take their version
   from the tag inside the workflows, so they need no edit.
   Any bump that also moves the committed version sites (`scripts/release/check_version_sites.py`
   lists them) changes recorded YAML files: both charts' `appVersion`, the values image tag
   and the two `tests/fixtures/helm-golden/` image lines. Each edited file needs a row with
   its new sha256 in `tests/fixtures/mik_8425_yaml/reviewed_skips.tsv`, or the YAML golden
   tests (`*_as_recorded`) fail on every shard.
2. Run the step 1 commands by hand, with `--tag v4.0.1`. No tag-time gate requires
   `check_scope_acceptance.py` for a version other than `4.0.0`, so this is a manual
   control, not an automated one.
3. Continue from step 2 of the sequence.
