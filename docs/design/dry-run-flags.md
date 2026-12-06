# `--dry-run` for the config writers

Status: design, revised after the lead's rulings; awaiting seat review.

## Problem

`add`, `remove`, `setup wizard` and `cap discover --write-config` change the
gateway config, and some of them move values into the secret store. None of
them can show the change first. `upgrade`, `setup export`, `cap import-url` and
`skills generate` already can, so after this change eight leaves take
`--dry-run`. (The ticket counts seven because it misses `skills generate`.)

The plan/apply split in `config_persistence_plan.rs` makes a preview cheap:
`plan_config` works out the whole write and writes nothing, and
`ConfigPlan::apply` writes it. A dry run is a plan, a print, and a drop.

## What a dry run promises

1. It works out the same change the real run would make, from the same inputs,
   through the same edit closure.
2. It prints what would change in the config file, by name. It never prints a
   value.
3. The config file and the secret store are byte-identical afterwards.
4. It exits 0 when the real run would succeed.
5. Any refusal the real run would hit (a bad secret reference, a missing
   backend, a write that cannot be made in place without `--force`, a pending
   journal, a busy lock) is printed the same way and exits with the same code.
6. One exception. A dry run never opens the secret store, so the store's own
   refusals (store unavailable, value too large) are not predicted. One line
   says so.

## One route

All four commands go through a single function, `config_write::preview`. It is
the sibling of `config_write::write`, takes the same arguments and the same
edit closure, and does `plan_config(..)?.view()`, prints that view, and drops
the plan. Each command picks `write` or `preview` with the `RewriteMode` enum
(`Apply`, `DryRun`) that already lives in `config_write.rs` for `upgrade`. It
is reused, not duplicated, and it replaces the clap boolean at each call site.

Both routes run the same closure, and their errors reach the same `fail` call
with the same exit code. Refusal parity is a consequence of the structure, not
a second copy of the checks.

There is no per-command printing. `PlanView` already holds `creates`,
`changes`, `dropped_comments` and `stored_fields`. It gains three name-only
fields, filled in `core` where the plan is made:

- `added` and `removed`: backend names, from the keys of the config before and
  after the edit.
- `skipped`: servers the adoption rule skips at plan time, each with its
  reason, from `SecretPlan::outcomes`, using the wording `describe_skipped`
  already produces.

These are names and reasons only, never values, so `PlanView` stays
value-free as its doc already promises.

### Lock (ruled: take it)

`plan_config` takes the CLI config lock. The lock is a sidecar file,
`.<config name>.lock`, next to the config. It is created when absent and never
deleted. So a dry run may create that empty sidecar, and it waits up to 30 s
while another writer holds the lock, exactly as a real run would. In exchange,
busy-lock and pending-journal refusals are predicted, and the store stays the
only unpredicted class.

The sidecar is neither the config file nor the store, so promise 3 holds. The
`--dry-run` help text on all four commands says so in one sentence: "Writes
nothing; may create the empty lock file next to the config and wait for
another writer."

## Output

The output reuses `cap import-url`'s existing dry-run lines ("Dry run: would
..." and "Rerun without --dry-run to ..."), printed by `preview` alone:

```
Dry run: would create|change <config path>:
  add backend '<name>'
  remove backend '<name>'
  skip '<name>': <reason>
  <field> would go to the secret store
  comments dropped: line N; line M
<store line>
Rerun without --dry-run to write <config path>.
```

Each indented line appears only when its `PlanView` field is non-empty. When
`changes` is false, the whole output is
`Dry run: <config path> would not change.` and the exit is 0.

With `cap discover --format json|yaml`, the lines go to stderr like that
command's other status lines, so stdout stays one document. This is the one
place the stream is chosen. `preview` takes the writer the command already
uses for status.

Rendered text and diffs are never printed. While the plan is being made, a
value bound for the store is still a literal in the edited config, and only
`apply` swaps it for a reference.

`upgrade` and `setup export` keep their current lines. Moving them to this
shape would churn output that scripts may parse, for no gain in what the user
learns. That call is the lead's to make; the default is leave as is.

### The store line

```
Not checked: the secret store is not opened in a dry run, so its own refusals (store unavailable, value too large) can still stop the real run.
```

It is printed once, exactly when something would go to the store
(`stored_fields` is non-empty) or the plan's layout waits on the store
(`decided_at_apply`). Both are cases where only the store can decide, so one
line covers both. There is no separate caveat for `decided_at_apply`. With
nothing bound for the store, the line is left out, because nothing remains
that the store could refuse.

## Per command: what changes at the call site

### `add NAME`

The call site swaps `write` for `preview` by mode. The same input reading and
the same closure run. A first write of a new config gets `create` as its verb.
The real run's "authentication off" note is printed only after an actual
write, and the `create` line already says the file would be new.

### `remove NAME`

In a dry run no question is asked: nothing changes, so there is nothing to
consent to. The plan runs `remove_edit` with `Consent::Given`. A missing
backend still fails first, inside `remove_backend`, with the real run's message
and code. `--yes` is accepted and has no effect in a dry run.

### `setup wizard`

- Discovery and selection run as today. Selection is input, not consent, so
  the picker still asks. Off a terminal without `--yes`, the command is still
  refused before it starts.
- Cause removed: the merge closure today prints `Added` and `Skipping` from
  inside the edit, so a plan would print them as if they had happened. The
  closure stops printing. The real run prints the same lines afterwards, from
  the `added` field of the applied plan's view, and the dry run gets them from
  `preview`. That leaves one source for both.
- First run (no config): today the real run calls `init`'s writer and then
  merges into the new file. The dry run creates nothing. It builds the same
  template (`build_init_config`), runs the same read-only target check
  (`preflight_init_targets`), and plans the merge with `plan_text` (still
  `pub(crate)`; no visibility change) against that template. `init`'s own
  writes join the same view before it is printed: the sample capability files
  under `also_creates`, and `auth.bearer_token` under `stored_fields`, because
  `init` stores the admin credential. The store line then follows by the
  ordinary rule. `PlanView` gains `also_creates` (paths), printed as
  `  create <path>`.
- Empty discovery: the same view-building, with no merge. An existing config
  prints the "would not change" line.
- `--configure-client`: `run_config_export` is split into `load` followed by
  `export(config, ...)`. Both the real run and `setup export` call the pair, so
  one load and one export function remain, not two. The wizard's dry run hands
  `export` the planned config together with `dry_run = true`. The export's
  output is unchanged, and a row pins it.

### `cap discover --write-config`

`--dry-run` requires `--write-config` (clap `requires`): a flag that would do
nothing is refused as a usage error rather than accepted silently. Both write
paths take the mode, the plain one and `--shadow`. The "no adoptable local
shadow servers" refusal comes before any write, so the dry run gives it
unchanged. Plan-time skips print through the shared `skipped` lines. A store
size skip is decided at apply, and the store line covers it.

## Exit codes

| Case | Exit |
|---|---|
| The real run would succeed, including "would not change" | 0 |
| Usage error (bad `-e`, `--dry-run` without `--write-config`) | 2, as today |
| A refusal the real run would hit | the real run's code (`CliExit::LocalFailure`) |
| A store refusal | not predicted: 0, plus the store line |

## Safety lists (`src/cli/command_classes.rs`)

- `add` and `cap discover` move from `NEITHER` to `PREVIEWS`.
- `remove` and `setup wizard` move from `CONFIRMS` to `CONFIRMS_AND_PREVIEWS`.
- `CONFIRMS` keeps `skills remove`.
- `PREVIEWS`: `add`, `cap discover`, `cap import-url`, `setup export`,
  `skills generate`, `upgrade`. Together with `CONFIRMS_AND_PREVIEWS`, that is
  eight leaves.
- The "none until ..." comment on `CONFIRMS_AND_PREVIEWS` is replaced by a plain
  description of the list.

The existing `check` already fails a leaf whose list and `dry_run` argument
disagree, so no checker code is added.

## Classes: every flag, step and knob touched

| Item | Class | Reason |
|---|---|---|
| `--dry-run` on the four commands | KEEP | the only way to see a config or store change before it is made |
| A preview subcommand per command | CUT | duplicates `--dry-run` |
| A new output format, `--format`, env var or setting for the preview | CUT | one fixed shape, the existing one, serves every case |
| Per-command preview printing | CUT | one `preview` prints every command's view |
| Printing the rendered config or a diff | CUT | it would print values bound for the store |
| Which stream the preview goes to | AUTOMATE | signal: the command's existing status writer (stderr under `cap discover --format json/yaml`) |
| The store line | AUTOMATE | signal: `stored_fields` non-empty or `decided_at_apply` |
| A separate `decided_at_apply` caveat | CUT | folded into the store line, since the same store decides both |
| The wizard's prints from inside the edit | CUT (cause removed) | printed once, from the view, by both routes |
| `remove`'s question under `--dry-run` | CUT | nothing changes, so there is nothing to consent to |
| `--yes` under `--dry-run` | KEEP (no effect) | refusing it would break scripts that always pass it |
| `--force` under `--dry-run` | KEEP | it changes which writes are refused, so the preview must honour it to keep parity |
| `--dry-run` requires `--write-config` | KEEP | otherwise the flag does nothing silently |
| The wizard's interactive selection in a dry run | KEEP | it is input to the change, not consent |
| Taking the config lock in a dry run | KEEP | needed to predict lock and journal refusals (ruled) |
| `RewriteMode` reuse | n/a | internal, never seen by a user |

## Rows (written failing first)

Every row runs the built binary against a temp config and a `files` store
directory, and snapshots both trees before and after.

1. Bytes: for each of the four commands, after a successful dry run the config
   file and every store file are byte-identical, and the only path that may
   appear is the lock sidecar.
2. Success (4): exit 0, and the expected `add`/`remove`/`skip` lines.
3. Refusal parity (4), dry run against real run on the same fixture, with the
   same stderr and the same exit code: `add` with a secret reference that does
   not resolve; `remove` of a missing backend; `setup wizard --yes` with a
   discovered server whose reference does not resolve;
   `cap discover --write-config --shadow` with nothing adoptable.
4. Store line: an `add` with a credential-named `--env-file` value prints the
   line exactly once. An `add` with no such value does not print it.
5. Export split: `setup export --dry-run` stdout and stderr are byte-identical
   before and after the split (golden captured from the base commit).
6. Safety lists: the family row passes with eight `dry_run` leaves. The mutant
   removes `dry_run` from `add`, and `check` reports
   `PREVIEWS: add has no dry_run argument`.
7. New print sites get their `src/print_sites.tsv` entries where the output
   guard requires them.

## Rulings recorded

- Lock: take it (A). The help text names the sidecar and the wait.
- Leaf count: eight. `skills generate` stays in `PREVIEWS`.
- `run_config_export` is split into load + export, with no output change.
- No visibility change. `plan_text` stays `pub(crate)`.

## Still open

- Realigning `upgrade` and `setup export` to the shared shape: the default is
  no.
