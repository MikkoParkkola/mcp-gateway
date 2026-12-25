<!-- SPDX-FileCopyrightText: 2026 Mikko Parkkola -->
<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->
# ADR-037: A packed lane before the merge, the full run after it, and a library that becomes crates in place

- Status: Accepted for points 1 and 2 at the end (the owner, 2026-12-25). Points 3 and 4 are open.
- Date: 2026-12-25

## What was measured

Public Actions records of ci.yml's pull request runs, 16 to 24 December 2026 (`scripts/ci/ci_replay.py times`):

| | lane pull request | merge train |
| --- | --- | --- |
| passing runs, first attempt | 141 | 37 |
| machine-jobs per run | 75 | 75 |
| machine-minutes per run | 673 | 819 |
| start to green, median (p90) | 203 min (289) | 162 min (228) |
| of it waiting for a machine | 158 min (246) | 130 min (191) |

So about four fifths of the time is waiting. A job that `needs` another joins the line again, and a run's last answer
sits behind two or three such waits. While jobs queue, about 21 of them run at once on `ubuntu-24.04`.

## Decision

**1. Pack, do not select.** `packed-lane.yml` runs ci.yml's Linux tests, lints and script checks on 11 machines with no `needs`. The steps are
read from ci.yml when the lane runs, so no check has a second copy, and `packed_lane.py check` fails when ci.yml gains
a job the lane neither runs nor leaves out by name. The lane chooses no tests.

**Before the merge**, a pull request into `main` or the release line runs the packed lane and not the full run. The
check `Merge gate` reports it, and is red when the lane was skipped, cancelled or never started. GitHub reads a skipped
required check as passed, so the names that `main` requires today (`Tests`, `Clippy (pedantic)`, `Windows check`) run
as jobs and give the lane's answer. They must not be skipped.

**After the merge**, every push to both branches gets the full run: everything ci.yml and feature-combos.yml hold. One
run goes on at a time per branch. Pushes that land meanwhile are covered by the newest one's run.

**When that run is red**, `after-merge.yml` runs its failed jobs once more. If they are red again, it takes back every
change since the last green full run, in one pull request that goes through the packed lane. It takes the whole batch
and does not search it: half of the batches hold one change, nine in ten at most four, and each step of a search would
cost another full run of close to three hours with the branch red. The price is that a good change can be taken back
with a bad one, and its author has to bring it in again.

It never pushes to the branch, never forces, and never takes back a revert. It opens an issue and leaves the branch
alone when a machine or the network failed, when no green full run is known, when a merge commit or more than eight
changes are in the batch, or when a revert does not apply cleanly. After an undo that did not help it stops for that
branch until a full run there is green again.

**A release** needs a green full run on exactly the tagged commit. `release.yml` checks that before it
publishes anything. The container image is published by ci.yml's own run on the tag, after that run's other jobs.

**One switch** turns all of it off: the repository variable `PACKED_LANE` set to `off`. CONTRIBUTING.md lists the
settings the undo needs.

What the queue model says (first come, first served, 21 machines; an estimate, not a result). Its "today" row should be
read against the observed 203 and 162:

| case | lane, start to green | of it waiting | train |
| --- | --- | --- | --- |
| today, modelled | 214 min (p90 346) | 170 min | 146 min |
| packed lane in place of the full lane run | 31 min (p90 54) | 11 min | 118 min |
| packed lane beside the full run, every pull request | 373 min (p90 658) | 349 min | 814 min |
| packed lane in its place, 28 machines | 24 min (p90 42) | 0 min | 118 min |

The third row is why the two never run on the same pull request: with 21 machines, that would stop the queue.
The model reads the train's Windows and macOS waits as they were, so the train's gain may be larger than shown.

Of 390 red lane runs from 8 to 24 December, the packed lane holds a red check in 311. In the other 79 the only red
checks were ones it leaves out: Windows most often, then the feature combinations, macOS, and the check for the
`os-int` label, which now only counts with the switch off.

What that means after the merge (`ci_replay.py aftermath`, an estimate from recorded runs, not a trial):

| 190 merged pull requests, 8 to 24 December | sure | at most |
| --- | --- | --- |
| would have reached the branch red | 6 (3%) | 35 (18%) |
| a day | 0.4 | 2.1 |
| share of the time the branch is red | about 8% | about 47% |

The number undone is at most this: a flaky failure clears on the rerun, and the records do not show which were flaky.
"Sure" means that every packed check had passed. "At most" adds the runs that were cancelled before they could show
it. From the merge to its undo takes about 5.4 hours (p90 6.8): the wait for the batch, 162 minutes of full run, the
rerun, and the undo's own lane. Fixes made in the same pull request later are not credited. Two changes that fail only
together are not seen. The time for a person to act on an issue is not in it.

**2. Split the library in place.** `scripts/dev/crate_graph.py` reads the real module graph: 55 of 131 top modules form
one loop that holds 96% of the product lines. `scripts/dev/extract_crate.py` turns a module outside the loop into a
workspace crate by giving `src/<module>/` a manifest. The files stay, so source scans, tables keyed by path and open
branches still find them; the library re-exports the crate under the old name, so `docs/design/public-api.txt` does
not change. The script can be run again on newer code.

The first three are `yaml`, `kubernetes` and `semantic_search`. They were chosen because they need no reference turned
round, not because they are heavy: together 2% of the product lines (6,829 of 350,108).

They do not make the build faster in a way a run would show. Measured on a shared machine in processor seconds
(`cargo check --all-features`, one sample each): the library took 118.7 before and 117.3 after, plus 0.9 for two of the
new crates, which is within the noise. The clear change is in the integration targets: 88 of 302 each compiled the YAML
files again through a `#[path]` and now link the crate. Ten of them took 8.2 before and 2.9 after, about half a second
each. What these three prove is the method: the script, the shards, the package and the public names hold.

The cheapest cut that matters turns round 194 references, most of them into `gateway` from `security`, `capability` and
`config_reload`. It would put 118 modules and 43% of the lines in a crate below `gateway`.

## What the split does not do

It does not make test selection worthwhile. Of 297 past pull requests, 88 touch a file that always means everything,
38 touch no source file, and the other 171 could leave out the three crates' 68 unit tests, of 24,271. With the 194-reference
cut, 53 of the 297 could leave out 46% of the library's tests.

## Consequences

- crates.io: a published crate cannot depend on an unpublished one, so `mcp-gateway` can be published only together
  with its three member crates. `cargo package` and `cargo publish` need all four named in one call.
  `packaged-tests.sh` does this. `release.yml` does not: its `cargo publish --dry-run` fails with the three crates in,
  so the extraction must not reach a release before that step and the publish step name all four.
- The coverage parts run the root package's tests only. The 68 tests that moved add nothing to coverage until a part
  runs `--workspace`.
- A member's test code is formatted by `cargo fmt --all` but linted only when a lint step names the member.
- A crate-visible item of a member is public in the member. The members say they have no stable API.

- Windows, macOS, the feature combinations, the packaged crate, the charts, Kani and the scan of the history for
  secrets answer after the merge, not before. A revert does not take a leaked secret back: it must be replaced.
- A branch can be red for hours. Work that starts from it then starts from a red state, and later pushes are red too.
- The merge train has no job of its own any more. A train pull request runs the same packed lane as any other, so a tool
  that waits for its other checks must wait for `Merge gate`.

## Decided by the owner on 2026-12-25

1. The packed lane replaces the full run on pull requests.
2. The full run moves to after the merge, and a failing change is undone automatically.

## Still open

3. Whether three more crates may be published under the project's name.
4. More machines. With 28 instead of 21 the model puts the packed lane at 24 minutes, all of it running. A ten-minute
   lane is not reached: `release-script-tests`, the pedantic lint jobs and `int-b` run about 20 minutes each on their
   own, and would first have to be split, which costs machines again.
