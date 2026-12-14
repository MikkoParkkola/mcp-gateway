# Clippy lints the lib test target one part at a time

Status: implemented on this branch; reviewed in two seat rounds before code and again on the code.

## Problem

Three CI jobs lint the library's test target whole, in one rustc:

| Job | Line today | Peak (whole target) |
|---|---|---|
| `ci.yml` `check` (then Clippy (pedantic); now "Clippy (pedantic): lint parts"), Linux | ci.yml:632 `cargo clippy --all-targets --all-features -- -D warnings` | 14.04 GiB (Spark, d0015399eb) |
| `ci.yml` `windows-clippy`, windows-2025 | ci.yml:796, same command | not measured natively |
| `feature-combos.yml` `feature-combos`, 5 shards | feature-combos.yml:192 `cargo clippy --all-targets $combo -- -D warnings` | 13.52 GiB (windows-gnu cross) |

The runners have 16 GB. The lib test build and test runs already go one part at a time through
`scripts/ci/lib-parts.sh`. Clippy is the last whole compile of that target in CI. The census checker
(`scripts/ci/check_swap_jobs.py`) leaves clippy out on purpose, because it assumed check-only builds stay small.
The measured 14.04 GiB peak shows that assumption is wrong.

## Design

### 1. The helper gets a `clippy` mode

`scripts/ci/lib-parts.sh clippy [CARGO_FLAGS...] -- [CLIPPY_ARGS...]` lints what
`cargo clippy CARGO_FLAGS --all-targets -- CLIPPY_ARGS` lints, as three phases, like `run`:

1. For each part K in 1..N (N read from the crate's build script, `./scripts/dev/test-parts-build.rs`):
   `MCP_GATEWAY_TEST_PART=K cargo clippy FLAGS --lib --profile test -- ARGS`. This lints the lib test target
   only, with part K's test modules.
2. `MCP_GATEWAY_TEST_PART=0 cargo clippy FLAGS --all-targets -- ARGS`. This lints every other target (binaries
   and their unit tests, integration tests, examples, benches) plus the lib test target at the shared floor (no
   test module). `--all-targets` keeps cargo's own rule for targets with unmet `required-features`: skip them.
   (Named globs such as `--test '*'` would make them an error; `tests/cli_surface_inventory.rs` and
   `tests/task_upstream_recovery_sdk.rs` carry `required-features`, so the no-default-features shards would
   fail.)
3. `env -u MCP_GATEWAY_TEST_PART cargo clippy FLAGS --lib --bins -- ARGS`. The production code with the part
   unset, so `tp_partial`'s allowances never reach it.

The command is `${CARGO:-cargo}`, as in `check_clock_lint.sh` (see 3). Every phase runs even after an earlier
one fails. The exit status is 1 if any phase failed. The mode needs no python, so it runs under Git Bash on
Windows. Variable names stay out of the workflow files, as before (`scripts/release/test_grep_no_test_hook.py`).

The helper refuses target and profile selectors in FLAGS: `--all-targets`, `--lib`, `--bins`, `--bin`,
`--tests`, `--test`, `--benches`, `--bench`, `--examples`, `--example`, `--profile`, `--release`, `-r`, and
their `=` forms. It exits 2 before cargo runs. Otherwise a caller could pass `--all-targets` into phase 3 and bring
back the whole compile behind a helper call the census accepts.

Cargo 1.99 semantics this relies on, so a later edit does not fold phases together:
- `--lib --profile test` is the lib `--test` harness. `[profile.test]` inherits `[profile.dev]`, so lints match.
- `--all-targets` = `--lib --bins --tests --benches --examples`. It includes the lib test and bench harnesses,
  which is why phase 2 runs at part 0 and phase 3 never takes `--all-targets`.
- `--benches` also builds the lib's own bench harness (cfg(test)), so it counts as selecting the lib test
  target.

Known coverage cost, stated rather than hidden: under `tp_partial` the crate root allows `unused` and
`unfulfilled_lint_expectations` (src/lib.rs:12). That is what lets a part build compile on its own. So in
**test code**, an unused helper or a stale `#[expect]` no longer fails clippy. More precisely: the allowances
hold for the whole crate in every build with the variable set, which here means phases 1 and 2 (and the
integration tests' view of the lib in phase 2). Only phase 3, the plain lib and bin builds with the variable
unset, applies both lint groups, so production code keeps them. Getting them back for test code would
need a whole-target compile, which is the thing being removed.

### 2. The three jobs call it

- ci.yml:632 becomes `scripts/ci/lib-parts.sh clippy --all-features -- -D warnings`.
- ci.yml:796 becomes the same command with `shell: bash`. It is pwsh today, but no runtime ACL behaviour is
  involved, so the Git Bash caveat at ci.yml:749 does not apply.
- feature-combos.yml:192 becomes `scripts/ci/lib-parts.sh clippy $combo -- -D warnings`. The windows-gnu
  shard's `--target` arrives inside `$combo` and goes through unchanged. The group title at :189 becomes
  `::group::clippy $combo`, so the echo spells no clippy command for the census to read.
- feature-combos runs at most two combinations per shard: 14 shards. The first split (5 shards to 7) ran 21-45
  min on this PR's CI (run 47658588233; two shards hit the 45-min cap), at 11-18 min per combination (7 phases
  each). The two defaults-on combinations at 17-18 min run alone. At 11 shards (run 47664604333), the metrics +
  semantic-search pair and the windows-gnu pair ran 30.9 and 30.6 min, so they run one per shard too. At 13
  shards (run 47675472772) the default + spec-preview pair ran 39.0 min, after 26.6 and 27.2 on earlier runs
  (`default` alone: 752, 843, 1179 s): runner variance. The rule since then: every defaults-on combination and
  each windows-gnu end runs alone; no-defaults combinations run at most two to a shard. The union check
  (scripts/ci/test_feature_shards.py) keeps every combination in exactly one shard and refuses a shard of more
  than two (`MAX_PER_SHARD`). The step prints each combo's time, and the PR's own CI must show the longest shard
  at 30 min or less (cap 45).
  The firewall smoke step (`if: matrix.shard == 'no defaults 1/8'`) needs a plain `--no-default-features`
  build. Its condition follows the row that holds that combination, and the PR's CI must show it ran exactly
  once.

The other clippy lines (registry ban, release clippy, `--lib --bins`) do not compile the lib test target, so
they stay as they are.

**Parts run in sequence inside each job, not one job per part.** Reasons:
- Memory: one part's lint at a time is the whole point. Running parts in parallel in one job would add their
  peaks together.
- Slots: a matrix over parts would add 4 jobs for each of Clippy and Windows clippy, and 20 for feature-combos.
  feature-combos.yml:50 already shards to save concurrent-job slots.
- Warm state: Clippy (pedantic)'s later steps (registry ban, clock lint, recursion margin) reuse the same
  target dir, so a per-part matrix would recompile dependencies on every leg. (Later: the registry ban and clock lint
  moved to two parallel "Clippy (pedantic): ..." jobs with caches of their own, since each recompiled the crate
  anyway; the recursion margin stays in `check`. The clock self-test, in `check-probes`, now lints only part 0 and
  the unset phase, `lib-parts.sh clippy-floor`; `check`'s per-part lint is the clean control for parts 1..N.
  The name `Clippy (pedantic)`, which merge tooling and branch protection read, is now the `clippy-pedantic`
  verdict job: it `needs:` `check`, `check-registry` and `check-probes` (and `scope`), skips only on a throwaway
  run, and fails unless each succeeded, through `scripts/ci/check_needs.py`. The three parts decide docs-only in
  their own `docs` step instead of waiting on `scope`, so on a docs-only PR they run with every work step skipped
  and the verdict still judges them.)
- Wall time (CI run 47621499305 on a train PR): the lint step takes 4m46 on Linux, 11m03 on Windows, and up to
  23m in the feature-combos shards (cap 45 min). Each part re-lints the shared lib code, so sequential costs
  roughly 2-3x the step time. The pedantic lint jobs and Windows clippy have no job cap. The feature-combos shards
  are split to two combinations at most (above).
  **Fail-fast:** if a shard's measured time on this PR's own CI goes over 30 min, split it further. The 45-minute
  cap is not raised.

### 3. The clock-lint self-test (now in `check-probes`)

`scripts/dev/check_clock_lint.sh` ran `${CARGO:-cargo} clippy --lib --tests --all-features
--message-format=json` on a scratch tree. That was another whole lib test target compile in the pedantic
clippy job.

**What it lints for, and whether test code is in scope:** yes, test code is in scope.
- The plants are non-test functions in a new module outside every part.
- The test-scope boundary is a `#[cfg(test)]` module in the plant file, also outside every part.
- The clean control fails on any `clippy::disallowed_methods` hit outside the plant file.

The self-test lints the scratch tree through the helper's `clippy-floor` mode: `lib-parts.sh clippy-floor
--all-features --message-format=json -- -D warnings -W clippy::disallowed_methods --cap-lints warn`, with
`CARGO` passed through. `clippy-floor` runs the `clippy` mode's last two phases only: part 0 `--all-targets`
(whose lib test target compiles the plant file's test module, since no `#[cfg(tpK)]` gates it), then the
production code with the part unset. Parts 1..N are not linted again here. Their test code gets its clean
control from `check`, which lints every part with `-D warnings`: `disallowed_methods` is a warn-level lint no
crate-level allow lowers, so a raw clock read in any part fails `check`.

Its JSON checker counts the `build-finished` records. It must see exactly two, one per `clippy-floor` phase,
every one with `success: true`; the old checker kept only the last one, so an early failed build could be hidden
by a later success. Proof rows, at the production count of two builds: `first_of_two_builds_failed` (two
builds, the first failed) fails; `one_build_fewer` (one completion) fails; `every_build_succeeded` (two
completions, both succeeded) passes; `one_build_too_many` (three completions) fails, so a build counted twice
cannot pass. Plant hits are pooled across both phases, which is fine because every plant is outside the
parts and compiled in both. The count shows that two builds finished with success. It does not prove which
phase each build was; the helper rows (C1, C3) prove the phase sequence.

The helper now sets the variable in this route too, so the census's one-setter rule holds. No `clippy-shared`
mode is needed.

### 4. Guard: the census learns clippy

In `scripts/ci/check_swap_jobs.py`:
- `LINTS_LIB_TESTS`: a `cargo clippy` command (also `${CARGO:-cargo} clippy`) whose cargo arguments (before
  `--`) select the lib test target: `--all-targets`, `--tests` or `--benches`, or `--profile test` /
  `--profile=test` together with `--lib` or with no target selector at all. `--bins --profile test` does not
  select it. The checker splits on shell commands with the existing `run_commands`, and repo aliases expand as
  they do for builds.
- `LINT_EXPECTED = {ci.yml:check, ci.yml:windows-clippy, feature-combos.yml:feature-combos}`: the jobs that lint
  the lib test target, on any runner OS. A job lints the target if it calls `lib-parts.sh clippy` or runs a
  direct lint as above. Drift from that set is an error both ways, like `EXPECTED`.
- A direct lint in any job is an error: `<file>:<job> lints the whole lib test target with
  MCP_GATEWAY_TEST_PART unset; use scripts/ci/lib-parts.sh clippy`. Nothing is allowlisted.
- `LINT_SCRIPTS = (scripts/dev/check_clock_lint.sh,)`: scripts a lint job runs, read with the same predicate.
  A direct lib-test lint in one is the same error. The census cannot see inside a script any other way.
- The swap rules are untouched: `lib-parts.sh clippy` is not added to `WRAPPERS`. See the knob table.
- The summary line gains the clippy count: `9 jobs build the library tests, 3 lint them; 0 problems`.

Self-test rows (red first):
- One row per job, from its real shape: today's line fails, the helper line passes. That covers check,
  windows-clippy (pwsh and bash) and feature-combos (`$combo`).
- Selector rows: `--tests`, `--benches`, `--profile=test` and `--lib --profile test` fail. `--lib --bins`,
  `--release --lib --bins`, `--lib --bins --no-default-features` and `--bins --profile test` pass.
- The feature-combos step as a whole: today's step (echo plus command) fails, and the new step, with the
  reworded echo, passes.
- The clock script: today's text (line 202) fails, the helper call passes.
- A trailing comment naming the helper does not vouch for a direct lint. A direct lint chained after a helper
  call on the same line fails.
- `main` against the live workflows and scripts: red on today's tree (4 problems: 3 jobs plus the clock
  script), green after the change.

The helper's own behaviour is tested by a new `Clippy` class in `scripts/ci/test_lib_parts_run.py`, using its
fake cargo:
- The exact argv and part of every call, in order: parts 1..N, then part 0 `--all-targets`, then unset
  `--lib --bins`.
- An exported part reaches no phase except as the helper sets it.
- A failed phase still runs every later one and fails the run.
- Each refused selector exits 2 before any cargo call.
- `CARGO` is honoured.
- A missing `--` is a usage error. A build script with no N or N=0 is refused.

That class is the guard row for "lints with MCP_GATEWAY_TEST_PART unset" inside the helper. It must run in CI
in the same step as the census self-test. Where it runs today gets checked, and it is wired in if absent; then
removing the part assignment in the helper is shown to fail that step.

### 5. The pre-push coverage checker

`scripts/dev/test_prepush_ci_checks.py` `_ci_clippy` (line 504) reads the pedantic job's `cargo clippy` lines
and requires `pre-push.sh` to cover each one. Once the job calls the helper, the checker would see no clippy
there and fall silent. Change: read a `lib-parts.sh clippy FLAGS -- ARGS` call as
`cargo clippy FLAGS --all-targets -- ARGS`, the union it lints. pre-push's existing `--all-targets --all-features`
step still covers it. Add one row: the helper call is read and covered. The same file's script inventory
(the table of workflow script calls pre-push does not replay, `test_prepush_ci_checks.py:~143-171`) gets one
entry per new helper call shape (`lib-parts.sh clippy --all-features -- -D warnings` and the feature-combos
`$combo` form), each `cargo: lints the lib test target one part at a time`. The full scanner suite is then run
against the revised workflows. pre-push itself is not changed: it runs
on developer machines, outside this criterion.

### 6. Measuring the peak per phase

Spark has no supported route that reports a run's memory, and its baseline script was not kept, so the peak is
measured on CI. Where GNU time exists (`/usr/bin/time -V` succeeds: the Linux runners), the helper's clippy mode runs
each phase under `/usr/bin/time -v` and prints `lib-parts: clippy phase <K> max_rss_kb=<N> rc=<rc>` to stderr. It
never gates and never changes a phase's status. If GNU time is missing (macOS, Windows), or no report file can be made,
the phase runs as before. The clock self-test forwards these lines from its scratch tree.

The figure is the maximum resident set of the largest process in the phase. GNU time does not name that process;
in a lint phase it is expected to be a clippy-driver. That is the
same quantity as the baseline's PEAK_PROCESS_KB (2026-11-28, d0015399eb, Linux `--all-targets --all-features`:
14,580,072 kB = 14,238 MiB). The runner-wide figure (the baseline's cgroup tree peak, 14.04 GiB) is **not**
re-measured; it stays a residual. The Linux per-phase numbers from this PR's own CI run are recorded in the PR body.
Native Windows memory is not measured (windows-gnu cross baseline: 13,803 MiB): the evidence there is the PR's own
Windows clippy passing. **Fail-fast:** a phase whose peak is not clearly below 14,238 MiB stops the work.

## Knobs

| Knob | Class | Why |
|---|---|---|
| `lib-parts.sh clippy` mode | KEEP | The one route that may set the part; workflows may not name the variable |
| Part count N | AUTOMATE | Read from the build script, as the other modes do |
| Parts per job vs per-part jobs | AUTOMATE (fixed: sequential) | Memory and slots decide it; no flag |
| Swap/tripwire on clippy jobs | CUT | Not needed once the per-part peak is measured under the runner's RAM; can be added if it is not |
| feature-combos shard split | AUTOMATE | At most two combos per shard, enforced by the union check; any shard over 30 min splits further |
| Clock self-test through the helper | KEEP | Otherwise the job keeps a whole-target compile; `clippy-floor` (part 0, unset), since `check` lints every part and is the clean control for their test code |
| Refused selectors in FLAGS | KEEP | The helper decides targets; a caller-passed `--all-targets` would undo the split |
| `CARGO` in the helper | KEEP | The clock self-test's documented Spark route (`CARGO=spark-cargo`) |
| `LINT_EXPECTED`, `LINT_SCRIPTS` | KEEP | A job or script that starts or stops linting the target is named on purpose |
| Per-phase peak line | AUTOMATE | On when GNU time exists, log-only; no flag |
| GNU time lookup | AUTOMATE | The first `time` on PATH that answers `-V`; the rows stub PATH, so no seam variable exists |
| Fixed build count in the clock self-test | KEEP | `builds=2`, one per `clippy-floor` phase (part 0, unset); the part count N does not enter it |

## Follow-ups

- Share the clippy command recognition between this census and `scripts/dev/test_prepush_ci_checks.py`
  (`_clippy_words`, `_helper_clippy_words`). Declined here: they are two modules with their own shell splitters.
  Known disagreement: a helper run through bash with an env assignment (`CARGO=cargo bash ./scripts/ci/lib-parts.sh
  clippy ...`) counts as a helper run for the census, but the pre-push helper detection does not recognise it.
- A real-cargo fixture on the pinned toolchain (a test-only lint canary in each part, an integration target
  with unmet required features). Not here: the PR's own CI runs the real phases on every shard. The clock
  self-test is no per-part proof: it is one shared canary (plants outside every part) plus a count of successful
  builds, one per phase.
