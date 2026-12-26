# Lane pull requests run the Windows shards when the diff can matter there

## Problem

Every lane pull request into the release line starts all six Windows test shards, even
one that changes only docs, and its merge train starts them again. On 25 December they
took 2,240 hosted-runner minutes in 12 hours of pull requests, about 81 per complete run.

Ten days of finished pull-request runs hold 2 faults that only a Windows shard showed.
The other Windows reds either failed on Linux or at compile time too, or came from the
machine: 4 timeouts on slow runners, which trains meet as well, and 6 `lib-a` failures
from one Defender call that #6075 removed.

## Change

`Windows clippy` and `Windows lib test exe` stay on every lane pull request. Clippy goes
over all targets (`scripts/ci/lib-parts.sh clippy`), integration tests and examples
included, so a change that does not compile on Windows still fails where it was made. The
six shards run there when at least one of these holds.

1. **macOS rule.** Any of the three scans in `scripts/ci/os_sensitive_diff.py` has a hit:
   secret store, keychain and file lock words; signal and process words; the macOS
   preview's files.
2. **Platform code.** A changed Rust or TOML line has a `cfg` naming `windows` or `unix`,
   any `target_os`, `target_family` or `target_env`, or `std::os::`, `windows_sys`,
   `win_acl` or `private_fs`. An attribute line counts here, though the signal scan of
   rule 1 skips it.
3. **Locks and reload.** The path of a changed `.rs` file contains one of the words
   `lock`, `locks`, `reload`, `windows`, `win_acl`, `private_fs`, bounded by `/`, `_`, `-`,
   `.` or an end.
4. **What builds or runs the shards.** Any change to a `Cargo.toml`, `Cargo.lock`,
   `build.rs`, `rust-toolchain.toml` or `.cargo/` file, to the CI workflow (ci.yml), or in
   `scripts/ci/` to `shard_tests.py`, `check_needs.py`, `os_sensitive_diff.py` or
   `windows-*`.
5. **By hand.** The pull request has the label `windows-shards`, `os-sensitive` or
   `os-int`. Labels are read from the event, so one counts from the next push or reopen.

Rules 3 and 4 read `git diff --name-only --no-renames -z`, so a renamed, emptied or
mode-only change counts, under its old and its new path.

Merge trains, pushes to `main`, tags, dispatches, forks and pull requests into another
base run all six, as they do today. A `throwaway/` head and a push to the release line
skip them, as they do today.

#6199 (macOS launch and download for previews) is an example that keeps its shards: it
matches rules 1, 3 and 4.

## Where the decision is made

- `scope`, the job that already decides docs-only, gets one more step and an output
  `windows_shards`. There is no new job and no new runner, and `scope` keeps its name: the
  merge-train tooling refuses a train that renames a job it judges.
- The decision is a mode of `scripts/ci/os_sensitive_diff.py`, not a new script. It uses the
  scan functions, not the exit code of the label check: that is 0 both when nothing matched
  and when the label is already on. The docs-only step stays apart, because its output is
  written on trains too.
- The step runs on a same-repository lane pull request into the release line and nowhere
  else. It writes `false` only after the script has finished and found nothing. Otherwise
  the output is `true` or empty. `scope` checks out two commits deep, so the test-merge
  commit's parents are there; the script already refuses any other shape.
- `windows-shards` and `windows-lib-shards` need `scope`, run under `!cancelled()` and skip
  only when all three hold: this is a same-repository lane pull request into the release
  line, `scope` succeeded, and `needs.scope.outputs.windows_shards` is `false`. Outside a
  lane the output is not looked at, so a wrong one cannot skip a train, a push, a tag or a
  fork. A decision that failed, was skipped or never came runs the shards. The two jobs
  share one anchored expression, which also keeps today's guard, so throwaway heads and
  release-line pushes keep skipping.
- `windows-lib-build` and `linux-lib-union`, which shared an anchor with the two jobs, spell
  their conditions out. Neither job's condition changes.
- `Windows check` needs `scope`, lists it in `ROLLUP_EXPECTS`, and accepts skipped shards
  through the existing `--allow-skipped` under the same three conditions. Clippy and the
  exe build have no such allowance.
- The shards now start after `scope`, one short Ubuntu job. They do not end a lane run: the
  Linux library shards do (48 minutes in the last complete one).

## How trains stay full

The step does not run on a train, and the shards' condition ignores its output there. The
merge-train tooling judges `Windows check` and `Heavy checks (merge train)` itself, from
the base copy of the workflow, and wants every static matrix name of every need: all six
shards present and passed. It reads which needs to require from `ROLLUP_EXPECTS` and has
one allowance for skipped jobs, `DOCS_ONLY_SKIPPABLE`, which names no Windows job. The new
allowance exists only inside the lane's own `Windows check` step.

## Controls

- `scripts/ci/test_os_sensitive_diff.py`: for each of rules 1 to 5 one case that matches
  and one near miss; a removed line, both sides of a pure rename, a mode-only change and an
  emptied file count; an unreadable base or a failed git call exits non-zero without
  printing `false`; both faults of the ten days (d561fbe2c, 05e2c78a7), rebuilt as small
  diffs, keep the shards.
- `scripts/ci/test_heavy_train_gating.py` and `test_gating_routes.py`: lane, labelled lane,
  docs-only lane, train, throwaway, fork, other base, pushes to `main` and to the release
  line, tag and dispatch, each with the output `true`, `false` and empty, and with `scope`
  failed and skipped. With a planted `false`, the three lane contexts skip the shards and
  every other one routes them exactly as today. Rule 5 lives in the script alone: a
  labelled lane gets `true` from it.
- `scripts/ci/test_rollup_train_skip.py`: on a lane `Windows check` is green when `scope`
  succeeded with `false`, both shard jobs were skipped, and clippy and the exe build passed;
  it is red when either of those two was skipped. It is also red when a shard is skipped
  without a `false`, when one failed despite it, when `scope` did not succeed, and, outside
  a lane, on any skipped shard whatever the output says.
- The routing tests evaluate the conditions read from the workflow itself and check that
  `scope` publishes `windows_shards` from the new step. They do not pin that step's command,
  so the switch-back below needs no test edit.
- Planted mutants, each of which a test must catch: `== 'false'` written as `!= 'true'`;
  `!cancelled()` dropped; the lane condition dropped from the step, from the shard jobs or
  from the allowance; `scope`'s success dropped from the shard jobs or from the allowance;
  an allowance that covers `windows-lib-build` or `windows-clippy`; `windows-lib-build` or
  `windows-clippy` put under the new condition; a Windows shard job added to
  `DOCS_ONLY_SKIPPABLE`; the output missing from `scope`.
- The `os-int-label` job also checks that the `windows-shards` label exists.

## Known losses and limits

- Only rule 3 catches the 2 faults, and it was written after seeing them. That says nothing
  about the next one. A fault the rules miss fails a merge train, not its own pull request.
- Docs-only lanes stop running the Windows shards. Tests that read the docs still run on
  Linux there, and on Windows in the train.
- 17 cancelled runs had no finished Linux job to compare with, so their Windows failures
  were sorted by test name alone.
- An edited line inside an existing `#[cfg(windows)]` block or module does not name the
  platform itself, so only a path under rule 3 or a hand request brings the shards.
- A lane that skips the shards runs no test on Windows and does not start the Windows binary
  there. It still compiles everything and builds the library's test exe. Its train runs all
  of it.
- Of 22 lane branches from 25 and 26 December, 10 keep the shards: 7 under rules 1 to 3, 3
  more because they edit the workflow. The other 12 skip them, a little over half.
- A wider word list (sleeps, timeouts, renames, permissions) kept 20 of 27 branches and was
  rejected.
- WINSENS.5 and WINSENS.7 are outside this change and stay open on the ticket.

## Switching back

After 25 and after 50 merge trains the ticket's owner counts the trains that failed only
in a Windows shard some member had skipped, and writes the number on the ticket. More than 1
in 50 switches this off: the step in `scope` then writes `true` for every pull request, a
one-line change that keeps the wiring and its tests. That line does nothing on a train. If a
Windows shard is ever missing on a merge train, docs-only ones included, the whole change is
reverted at once.
