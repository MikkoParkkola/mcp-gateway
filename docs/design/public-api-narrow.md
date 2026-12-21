# Narrowing the 4.0 library surface

## Purpose

The crate ships a binary. Its library target exists so the binary, the
integration tests and the benches share one build, and it promises no stable
API. `docs/design/public-api.txt` snapshots every public item, so each removal
here is a visible, reviewed edit of that file. This change shrinks the snapshot
to what has a reason to be public.

## What was cut

| Cut | Change |
|---|---|
| C1 | `autotag`, `kill_switch`, `protocol_imports`, `secrets`, `upgrade_notice` become `pub(crate)`. Their surface rows go, the generated UPGRADING appendix is regenerated, and their doctests become unit tests (or are dropped when an existing test already covers them). |
| C2 | `config_persistence::write_text_atomic` becomes `pub(crate)`. |
| C3 | `write_config_and_reload` and `write_config_and_reload_outcome` are deleted, with their tests and pin rows. The symlink race test moves to the mutation writer. |
| C3b | `ReloadContext::write_and_reload_outcome` and `write_and_reload_outcome_within` are deleted. `mutate_locked` already takes the reload lock, the config lock, the symlink check, the audit refusal, the firewall refusal and the restart gate, so a whole-config closure reproduces every write the old tests made. Tests that had a mutation twin are deleted; the rest are ported. |
| C4 | `FileMode`, `Symlink`, `copy_keeping_access` and `write_atomic` become `pub(crate)`. |
| C5 | `edit_config_text` becomes `pub(crate)`. |

Each cut regenerates `public-api.txt` in its own commit.

## Sweep result

No cut item has a caller outside `src/`: the tests, benches, examples and
`crates/` were searched for each path. Items that still had in-crate callers
were narrowed. The first attempt also narrowed seven more modules (`chains`,
`context_compression`, `context_integrity`, `projection`, `provider`,
`scheduler`, `tracing_context`). Clippy then reported their items as dead,
because their only users were doctests and the old public path. The operator
then decided each one, and every decision is its own commit:

| Module | Decision |
|---|---|
| `context_compression` | deleted: nothing used it |
| `chains` | deleted whole: nothing called the runner, checkpoint store or retry policy |
| `tracing_context` | deleted whole: nothing used it; trace forwarding is a separate ticket |
| `scheduler` | the job layer is deleted (`SchedulerConfig`, `JobConfig`, `ActionConfig`, `ScheduleAction`, `JobStatus`, `ScheduleEntry`, `EntrySnapshot`, `CronScheduler`); `CronExpression` stays, crate-private, for the event schedule source |
| `provider` | crate-private; adapters, registry and the namespace, filter and rename transforms deleted; `Transform` is reduced to `transform_result`, and `ResponseTransform` stays for dispatch |
| `context_integrity` | crate-private; the unused feedback types deleted |
| `projection` | crate-private; the unused canonical view types deleted; the `*Spec` types stay |

No `allow(dead_code)` was added anywhere; clippy's dead-code list decided what
went. Each deletion commit is a clean revert point for restoring the code.

Doctests: `no_run` blocks that only showed a signature or duplicated an
existing round-trip test were dropped; blocks with a real check became unit
tests.

## Notes policy

Fragments state forward promises only. History is not rewritten: the shipped
beta.4 entry in `CHANGELOG.md` is untouched, and the removals are recorded
under Unreleased through a new changelog fragment and a new UPGRADING
fragment. Older fragments that promised "deprecated, removal in 5.0" or named a
public route for library users now say the item is removed in 4.0.0 or is
crate-private, with no supported library API.
