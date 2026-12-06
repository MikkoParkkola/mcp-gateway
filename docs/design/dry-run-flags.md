# `--dry-run` for the config writers

Status: design, awaiting review.

## Problem

`add`, `remove`, `setup wizard` and `cap discover --write-config` change the
gateway config, and some of them move values into the secret store. None of
them can show the change first. `upgrade`, `setup export`, `cap import-url` and
`skills generate` already can.

The plan/apply split in `config_persistence_plan.rs` makes a preview cheap:
`plan_config` works out the whole write and writes nothing, and
`ConfigPlan::apply` does the writing. A dry run is a plan, a print, and a drop.

## What a dry run promises

1. It works out the same change the real run would make, from the same inputs,
   through the same edit closure.
2. It prints what would change in the config file, by name. It never prints
   values.
3. The config file and the secret store are byte-identical afterwards.
4. It exits 0 when the real run would succeed.
5. A refusal the real run would hit (a bad secret reference, a missing backend,
   a write that cannot be made in place without `--force`, a pending journal,
   a busy lock) is printed the same way and exits with the same code.
6. One exception. A dry run never opens the secret store, so it cannot predict
   the store's own refusals (store unavailable, value too large). When the plan
   would move at least one value to the store, the dry run prints one line
   saying so (see "The store line").

## Shared mechanism

`config_write.rs` gains one sibling of `write`, a function `preview` with the
same signature. It calls `plan_config`, takes `plan.view()`, and drops the plan,
which releases the lock. Each command picks `write` or `preview` from the
`RewriteMode` enum (`Apply`, `DryRun`) that already exists in `config_write.rs`
for `upgrade`. It is reused, not duplicated, and it replaces the clap boolean
at every call site.

Since both paths run the same closure and their errors go through the same
`fail` call with the same exit code, refusal parity holds by construction,
not by a second copy of the checks.

### Lock (pending the lead's ruling)

`plan_config` takes the CLI config lock. The lock is a sidecar file
(`.<config name>.lock`) next to the config. It is created when absent and never
deleted.

- Chosen: the dry run takes the lock, as the merged plan module intends. Lock
  and journal refusals are predicted, and the only unpredicted class is the
  store's. Cost: the dry run may create the zero-byte sidecar, and it waits up
  to 30 s while another writer holds the lock, as a real run would.
- Rejected: lock-free, the way `upgrade --dry-run` reads. It creates no sidecar,
  but a busy lock and a pending journal go unpredicted, which adds a second
  exception the acceptance criteria do not allow.

The sidecar is not the config file or the store, so promise 3 holds.

## Output shape

The three existing previews read differently: `upgrade` puts `[dry-run] ` in
front of each line, `setup export` opens with a "Dry-run mode" line, and
`cap import-url` opens with "Dry run: would generate N ..." and closes with
"Rerun without --dry-run to write files." The four new previews follow
`cap import-url`, which is the closest to a summary followed by a next step:

```
Dry run: would <verb> <config path>:
  <one line per change, names only>
<the store line, when any value would go to the store>
Rerun without --dry-run to write <config path>.
```

`<verb>` is `create` when `PlanView::creates` is set, and `change` otherwise.
When `PlanView::changes` is false, the whole output is
`Dry run: <config path> would not change.` and the command exits 0.

Lines that are the same for every command:

- Fields bound for the store, from `PlanView::stored_fields`:
  `  <field> would go to the secret store; the file would hold a reference`.
- Comment lines the in-place write would drop, from
  `PlanView::dropped_comments`:
  `  comments that would be dropped: line N; line M`.
- `PlanView::decided_at_apply`:
  `  the final layout is decided when the store is opened; the real run may still refuse it`.

Rendered text and diffs are never printed. While the plan is being made, a value
bound for the store is still in the edited config as a literal, and only
`apply` swaps it for a reference. Printing the text would print the secret.

Realigning `upgrade` and `setup export` to this shape is out of scope here:
it changes output that scripts and rows may rely on. That is a question for the
lead (open question 2).

## Per command

### `add NAME`

- Plan: the same `-e` / `--env-file` reading, `resolve_backend`, and edit
  closure (`add_backend` followed by `plan_backend_literals`), passed to
  `preview` in place of `write`.
- Change line: `  add backend '<name>' (<transport>)`, followed by the closure's
  notes, as the real run prints them.
- A config that does not exist yet gets `create` as its verb, and the same
  "authentication off" note the real run prints, with its verbs in the
  conditional.
- Refusals: usage errors (exit 2), `resolve_backend` errors, and errors from the
  closure all come from the shared code, with the same `fail` and the same exit
  codes.

### `remove NAME`

- No question is asked. A dry run removes nothing, so there is nothing to
  consent to. The plan runs `remove_edit` with `Consent::Given`. A missing
  backend still fails inside `remove_backend` first, with the real run's
  message and exit code.
- `--yes` is accepted and changes nothing in a dry run.
- Change line: `  remove backend '<name>'`, plus the dropped-comment line when
  the entry carried comments.

### `setup wizard`

- Discovery and selection run as they do today. Selection is input, not
  consent, so the interactive picker still asks. Off a terminal without
  `--yes`, the command is refused before it starts, as it is today.
- The merge closure currently prints `Added '<name>'` and `Skipping ...` from
  inside the edit. It is changed to collect those lines and return them. The
  caller prints them after the write, or, in a dry run, as
  `  add backend '<name>'` and `  skip '<name>' (already in config)`. The real
  run's wording does not change. Only where it is printed moves.
- First run (no config): the real run runs `init`'s writer and then merges into
  the new file. The dry run makes no file. It builds the same template text
  (`build_init_config`), runs the same read-only target check
  (`preflight_init_targets`), and plans the merge with `plan_text` against that
  text. Lines: `  create from the local starter template`,
  `  create sample capability <path>` for each sample, and
  `  auth.bearer_token would go to the secret store; the file would hold a reference`.
  The store line follows, because init stores the admin credential.
- Empty discovery: the dry run prints what `handle_empty_discovery` would do:
  either `use existing <path>`, or the first-run lines above with no merge.
- `--configure-client`: the client export runs in its own dry-run mode, which
  already exists (`setup export --dry-run`). On a first run, the export needs
  the config that does not exist yet. `run_config_export` is split into "load"
  and "export from a `Config`", and the wizard passes in the planned config.
  The export's output does not change (open question 3).

### `cap discover --write-config`

- `--dry-run` requires `--write-config` (clap `requires`). Without it,
  discovery writes nothing anyway, and a flag that silently does nothing is a
  trap.
- Both write paths take the mode: the plain one and `--shadow`. The "no
  adoptable local shadow servers" refusal comes before any write, so a dry run
  reports it the same way, with the same exit code.
- The closure saves the plan-time adoption outcomes before it returns. Lines:
  `  adopt '<name>'` per adopted server, and `  skip '<name>': <reason>` per
  server skipped at plan time. A server the store would skip for size is
  decided only at apply, so the store line covers it.
- With `--format json|yaml`, the dry-run lines go to the same stream as the
  other status lines (stderr), so stdout stays one document.

## Exit codes

| Case | Exit |
|---|---|
| The real run would succeed, including "would not change" | 0 |
| Usage error (bad `-e`, `--dry-run` without `--write-config`) | 2, as today |
| A refusal the real run would hit | the real run's code (`CliExit::LocalFailure`) |
| A store refusal | not predicted, 0 plus the store line |

## Safety lists

In `src/cli/command_classes.rs`:

- `add` and `cap discover` move from `NEITHER` to `PREVIEWS`.
- `remove` and `setup wizard` move from `CONFIRMS` to `CONFIRMS_AND_PREVIEWS`.
- `CONFIRMS` keeps `skills remove`.
- `PREVIEWS` becomes `add`, `cap discover`, `cap import-url`, `setup export`,
  `skills generate`, `upgrade`. That is eight `dry_run` leaves in all, because
  `skills generate` was already there (open question 1).
- The comment on `CONFIRMS_AND_PREVIEWS` ("none until ...") is replaced by one
  that describes the list.

The existing `check` already fails a leaf whose list and `dry_run` argument
disagree, so no new checker code is needed. The mutant row removes `dry_run`
from `add` and asserts that `check` reports `PREVIEWS: add has no dry_run argument`.

## Option classes

| Item | Class | Reason |
|---|---|---|
| `--dry-run` on the four commands | KEEP | the only way to see a config or store change before it happens |
| A separate preview subcommand per command | CUT | duplicates `--dry-run` |
| `--dry-run` requires `--write-config` on `cap discover` | KEEP | without it the flag would do nothing silently |
| `--dry-run` asking `remove`'s question | CUT | nothing changes, so there is nothing to consent to |
| A flag to print the rendered config or a diff | CUT | it would print values the store is meant to hold |
| The store line | AUTOMATE | shown exactly when something would go to the store |
| `RewriteMode` reuse | none | internal, never user-facing |

## Test plan (rows, written failing first)

Each row runs the built binary against a temporary config and a `files` store
directory. It snapshots both trees before and after the run, and compares the
dry run's stderr and exit code with the real run's where the case is a
refusal.

- Per command (4): a success row (exit 0, change lines, both trees
  byte-identical), and a refusal row compared with the real run. The refusals
  are: `add` with a secret reference that does not resolve; `remove` of a
  missing backend; `setup wizard --yes` with a discovered server whose reference
  does not resolve; `cap discover --write-config --shadow` with nothing
  adoptable.
- The store line: an `add` whose `--env-file` holds a credential-named value
  prints the line exactly once, and an `add` with no such value does not print
  it.
- Safety lists: the existing family row passes with the moved entries, and the
  mutant row described above.
- New print lines get their rows in `src/print_sites.tsv` where the output guard
  requires them.

## Open questions for the lead

1. The ticket says seven `dry_run` leaves, but `skills generate` makes it eight.
   This design keeps `skills generate` in `PREVIEWS`.
2. Realign `upgrade` and `setup export` to the shared shape, now or never?
3. The `run_config_export` split for the first-run `--configure-client` dry
   run: approve it, or print that the client step is not previewed on a first
   run?
4. The lock choice above.

### The store line

Printed once, after the change lines, whenever `stored_fields` is non-empty or
the plan has adoption outcomes still to settle:

```
Not checked: the secret store is not opened in a dry run, so its own refusals (store unavailable, value too large) can still stop the real run.
```

When nothing would go to the store, the line is left out, since there is
nothing it could refuse.
