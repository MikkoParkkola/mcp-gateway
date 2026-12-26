# Lane pull requests run two feature-combination shards

## Problem

Every pull request that reached the job ran all 14 feature-combination shards
(`.github/workflows/feature-combos.yml`, called from ci.yml's `feature-combos-pr`);
docs-only ones and `throwaway/` heads of this repository already skipped it.
On lane pull requests that job was the largest single user of the shared hosted
runners: about a quarter of the runner minutes in a measured day, while an
ubuntu-24.04 job waited 43 minutes at the median. Over six weeks of failed or
cancelled pull-request runs, a combination failed with nothing else failing 9
times, never on a merge train. Two shards account for them:
`no defaults 8/8` (`--no-default-features --features webui`) and
`windows target 2/2` (`--no-default-features --target x86_64-pc-windows-gnu`).
3 of the 9 failed in one of these two shards directly. The other 6 ran before
the current sharding: the older, wider shard that held the same combination
failed, so their attribution to these two shards is inferred, not observed.

## Change

- feature-combos.yml takes a `workflow_call` string input `shards` with two named
  values: `lane` and `all` (the default).
- The full job `feature-combos` keeps its id, name, matrix and steps, and runs
  unless the input is `lane`. A new job `feature-combos-lane` runs only when it
  is `lane`. GitHub compares strings case-insensitively, so `LANE` counts as
  `lane`. The two `if`s are complements, so exactly one runs.
- The lane job's two matrix rows are YAML aliases of the full matrix's rows, and
  its steps are an alias of the full job's steps: same name template, same shard
  strings, same commands. Its checks render the same names as the full job's.
- ci.yml's `feature-combos-pr` passes `all` on a merge train (a `train/` head in
  this repository) and `lane` on every other pull request.
- A push to `main` or the release line, a `v*` tag or a dispatch has no input:
  the full job runs. An absent or unknown
  value runs all 14. No job starts and exits early: a skipped job takes no runner.

## How trains stay full

- The merge-train tooling takes a train's required checks from each member's own
  passed checks plus `Heavy checks (merge train)`. A lane's two passed names are
  rendered identically by the full job on the train, so they pass there; the
  lane job's skipped twin on the train reports under its unexpanded name, which
  no member passed and so no train needs.
- The train tooling's roll-up judge is the active judge on a train. It expands
  every job of the base callee's static matrix and requires each expanded name
  on the train head. On a train only the full job runs, so all 14 names must be
  present and pass. The lane rows being members of the full matrix keeps that
  set the same 14.
- ci.yml's `heavy-gate` job (`Heavy checks (merge train)`) skips same-repository
  trains; its verdict script is rollback coverage, pinned for the day that skip
  is reverted. Even then it sees only `needs.feature-combos-pr.result`, the
  folded result of the called workflow, which would read success on 2 shards
  too. The requirement for all 14 on a train rests on the routing rows below and
  on the roll-up judge.

## Controls

- `scripts/ci/test_feature_shards.py`: the caller passes `all` exactly on a
  same-repository `train/` head and `lane` elsewhere; the callee runs the two lane
  shards for `lane` and `LANE`, all 14 for `all`, `ALL`, an absent value and an
  unknown one; the input's default is `all`; each lane row equals a row of the
  full matrix; the lane job equals the full job except for its `if` and rows;
  the literal check names a train must show are pinned, and a train renders
  exactly those. The shared expression evaluator compares strings
  case-insensitively, as GitHub does. Planted mutants: a train passing `lane`, a
  lane row missing from the full matrix, an unknown value that skips the full
  job, a guard excluding `ALL`, both name templates renamed together, a `lane`
  default, a lane job key differing from the full job, a second matrix axis, a
  display name on the caller, a guard that skips pushes, a dropped tag trigger.
- `scripts/ci/test_heavy_train_gating.py` keeps refusing, in the heavy gate's
  rollback script, a train whose feature combinations were skipped or failed.

## Known losses and risks

- The `A firewall key names the missing feature` step runs only in the
  `no defaults 1/8` shard, so lanes stop running it. That is acceptable: it
  checks one refusal path in a build without `firewall`, which a lane change
  rarely touches, and it has never been a combination-only failure in the
  measured runs. The full job `feature-combos` still runs it on every merge
  train that is not docs-only, every push to the release line or `main`, every
  `v*` tag and every dispatch, so a break there fails the train before it lands. The unit test in
  `strict_keys.rs` keeps covering the refusal table on every pull request.
- GitHub reports the skipped twin inside the called workflow under its
  unexpanded name: on this change's own lane run (51683119290) the full job was
  `feature-combos-pr / Feature combinations (${{ matrix.shard }})`, skipped. On
  a train the lane job is the skipped one. The first train after landing that
  was not docs-only (CI run 51863249178) showed the same name for it, and all 14
  shard names were present and passed.
- Revert triggers: a required check missing or doubled on that first train, at
  once; later, more than 1 train in 50 failing only on a shard that lanes skip.
