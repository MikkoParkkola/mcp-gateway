# Clippy lints the lib test target one part at a time

Status: design, for review before code.

## Problem

Three CI jobs lint the library's test target whole, in one rustc:

| Job | Line today | Peak (whole target) |
|---|---|---|
| `ci.yml` `check` (Clippy (pedantic)), Linux | ci.yml:632 `cargo clippy --all-targets --all-features -- -D warnings` | 14.04 GiB (Spark, d0015399eb) |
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

1. For each part K in 1..N (N read from the build script): `MCP_GATEWAY_TEST_PART=K cargo clippy FLAGS --lib --profile test -- ARGS`.
   This lints the lib test target only.
2. `env -u MCP_GATEWAY_TEST_PART cargo clippy FLAGS --lib --bins --examples --test '*' --bench '*' -- ARGS`.
   This lints every non-test target and the integration tests. `--bench '*'` and `--test '*'` pick only
   the `[[bench]]` and `[[test]]` targets, never the lib's own bench or test build.
3. `env -u MCP_GATEWAY_TEST_PART cargo clippy FLAGS --bins --profile test -- ARGS`. This lints the binary's
   unit tests (`src/main.rs` has a `#[cfg(test)]` module).

Every phase runs even after an earlier one fails. The exit status is 1 if any phase failed. The mode needs no
python, so it runs under Git Bash on Windows. Variable names are kept out of the workflow files, as before
(`scripts/release/test_grep_no_test_hook.py`).

Known coverage cost, stated rather than hidden: under `tp_partial` the crate root allows `unused` and
`unfulfilled_lint_expectations` (src/lib.rs:12). That is what lets a part build compile on its own. So in
**test code**, an unused helper or a stale `#[expect]` no longer fails clippy. Production code keeps both
lints, because phase 2 lints the non-test lib with the variable unset. Getting them back for test code would
need a whole-target compile, which is the thing being removed.

### 2. The three jobs call it

- ci.yml:632 becomes `scripts/ci/lib-parts.sh clippy --all-features -- -D warnings`.
- ci.yml:796 becomes the same command with `shell: bash`. It is pwsh today, but no runtime ACL behaviour is
  involved, so the Git Bash caveat at ci.yml:749 does not apply.
- feature-combos.yml:192 becomes `scripts/ci/lib-parts.sh clippy $combo -- -D warnings`. The windows-gnu
  shard's `--target` arrives inside `$combo` and goes through unchanged.

The other clippy lines (registry ban, release clippy, `--lib --bins`) do not compile the lib test target, so
they stay as they are.

**Parts run in sequence inside each job, not one job per part.** Reasons:
- Memory: one part's lint at a time is the whole point. Running parts in parallel in one job would add their
  peaks together.
- Slots: a matrix over parts would add 4 jobs for each of Clippy and Windows clippy, and 20 for feature-combos.
  feature-combos.yml:50 already shards to save concurrent-job slots.
- Warm state: Clippy (pedantic)'s later steps (registry ban, clock lint, recursion margin) reuse the same
  target dir, so a per-part matrix would recompile dependencies on every leg.
- Wall time (CI run 47621499305 on a train PR): the lint step takes 4m46 on Linux, 11m03 on Windows, and up to
  23m in the feature-combos shards (cap 45 min). Each part re-lints the shared lib code, so sequential costs
  roughly 2-3x the step time. Clippy (pedantic) and Windows clippy have no job cap. The feature-combos
  `defaults on` and `no defaults 1/3` shards may pass 45 min.
  **Fail-fast:** if a shard's measured time on this PR's own CI goes over 35 min, split it into two matrix rows.
  The 45-minute cap is not raised. The union check (scripts/ci/test_feature_shards.py) already keeps the split
  honest.

### 3. The clock-lint self-test (in the same job)

`scripts/dev/check_clock_lint.sh` (ci.yml:637) runs `cargo clippy --lib --tests --all-features` on a scratch
tree (line 202). That is another whole lib test target compile in the Clippy (pedantic) job. Its plants sit in
a module outside every part. Proposal: run it with `MCP_GATEWAY_TEST_PART=0`, set in the script on that one
command (0 = shared code only, as the build script defines it). The plants and their clean control still
compile, and the disallowed_methods lint is not touched by `tp_partial`. **Ruling asked:** in scope or not. If
it stays out, the job's peak stays at the whole-target figure, and the "peak re-measured" number would mislead.

### 4. Guard: the census learns clippy

In `scripts/ci/check_swap_jobs.py`:
- `LINTS_LIB_TESTS`: a `cargo clippy` command whose cargo arguments (before `--`) select the lib test target:
  `--all-targets`, `--tests`, `--benches`, `--profile test` or `--profile=test`. The checker splits on shell
  commands with the existing `run_commands`, and repo aliases expand as they do for builds.
- `LINT_EXPECTED = {ci.yml:check, ci.yml:windows-clippy, feature-combos.yml:feature-combos}`: the jobs that lint
  the lib test target, on any runner OS. A job lints the target if it calls `lib-parts.sh clippy` or runs a
  direct lint as above. Drift from that set is an error both ways, like `EXPECTED`.
- A direct lint in any job is an error: `<file>:<job> lints the whole lib test target with
  MCP_GATEWAY_TEST_PART unset; use scripts/ci/lib-parts.sh clippy`. Nothing is allowlisted.
- The swap rules are untouched: `lib-parts.sh clippy` is not added to `WRAPPERS`. See the knob table.
- The summary line gains the clippy count: `9 jobs build the library tests, 3 lint them; 0 problems`.

Self-test rows (red first):
- One row per job, from its real shape: today's line fails, the helper line passes. That covers check,
  windows-clippy (pwsh and bash) and feature-combos (`$combo`).
- Selector rows: `--tests` and `--profile=test` fail. `--lib --bins`, `--release --lib --bins` and
  `--lib --bins --no-default-features` pass, because they do not select the lib test target.
- A trailing comment naming the helper does not vouch for a direct lint. A direct lint chained after a helper
  call on the same line fails.
- `main` against the live workflows: red on today's ci.yml (3 problems), green after the change.

The helper's own behaviour is tested by a new `Clippy` class in `scripts/ci/test_lib_parts_run.py`, using its
fake cargo:
- The exact argv sequence of the three phases.
- Every lib-test call carries part K, and the other phases carry none, even when the caller exported a part.
- A failed phase still runs every later one and fails the run.
- A missing `--` is a usage error.
- A build script with no N or N=0 is refused.

That class is the guard row for "lints with MCP_GATEWAY_TEST_PART unset" inside the helper.

### 5. The pre-push coverage checker

`scripts/dev/test_prepush_ci_checks.py` `_ci_clippy` (line 504) reads the pedantic job's `cargo clippy` lines
and requires `pre-push.sh` to cover each one. Once the job calls the helper, the checker would see no clippy
there and fall silent. Change: read a `lib-parts.sh clippy FLAGS -- ARGS` call as
`cargo clippy FLAGS --all-targets -- ARGS`, the union it lints. pre-push's existing `--all-targets --all-features`
step still covers it. Add one row: the helper call is read and covered. pre-push itself is not changed: it runs
on developer machines, outside this criterion.

### 6. Measuring the peak on Spark

For each part K=1..5:
`spark-slot run short lane-9522s8 clippy-pK -- spark-cargo clippy --lib --profile test --all-features -- -D warnings`
with the part set. Also run phase 2 and phase 3 unset, and the same set with
`--target x86_64-pc-windows-gnu`. The way the variable reaches Spark is checked against `spark-cargo --help`
when the measurement runs. The result is recorded per part in the PR body and the report, next to the
whole-target baselines (14.04 / 13.52 GiB). **Fail-fast:** a part whose peak is not clearly below the whole
target stops the work.

## Knobs

| Knob | Class | Why |
|---|---|---|
| `lib-parts.sh clippy` mode | KEEP | The one route that may set the part; workflows may not name the variable |
| Part count N | AUTOMATE | Read from the build script, as the other modes do |
| Parts per job vs per-part jobs | AUTOMATE (fixed: sequential) | Memory and slots decide it; no flag |
| Swap/tripwire on clippy jobs | CUT | Not needed once the per-part peak is measured under the runner's RAM; can be added if it is not |
| feature-combos shard split | AUTOMATE | Only if the measured time is over 35 min |
| Clock self-test part 0 | KEEP (pending ruling) | Otherwise the job keeps a whole-target compile |
| `LINT_EXPECTED` | KEEP | A job that starts or stops linting the target is named on purpose |
