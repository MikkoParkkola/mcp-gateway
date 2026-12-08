# `--dry-run` for the config writers

Status: design, third revision after seat review; awaiting delta seats.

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
2. It prints what would change, by name, escaped for the terminal. It never
   prints a value.
3. The config file, the secret store and every client file are byte-identical
   afterwards.
4. It exits 0 when the real run would succeed.
5. Parity covers every refusal that can be known before anything is written,
   the same contract as `plan_config`'s own doc: a bad secret reference, a
   missing backend, a write that cannot be made in place without `--force`, a
   pending journal, a busy lock, an unloadable file. Such a refusal is printed
   the same way and exits with the same code. Failures that only the write
   itself meets (disk full, a permission denied at write time) are outside the
   promise. The help text says so, and no output line does.
6. A dry run never opens the secret store, so the store's own refusals (store
   unavailable, value too large) are not predicted. One line says so (the
   store line).

## One route

All four commands go through a single function, `config_write::preview`. It is
the sibling of `config_write::write` and takes the same arguments and the same
edit closure. It calls `plan_config(..)?`, prints the plan's view through the
shared printer, and drops the plan. Each command picks `write` or `preview`
with the `RewriteMode` enum (`Apply`, `DryRun`) that already lives in
`config_write.rs` for `upgrade`. It is reused, not duplicated, and replaces the
clap boolean at each call site.

Both routes run the same closure, and their errors reach the same `fail` call
with the same exit code. Refusal parity is a consequence of the structure, not
a second copy of the checks.

There is one exception, the target that does not exist yet (the wizard's first
run). There the plan is made by `plan_text` over `init`'s template text, in
memory and without a lock, because there is nothing to lock. So the route is
`plan_config` for an existing file and `plan_text` over the template for a
missing one. `plan_text`
stays `pub(crate)`, so there is no visibility change. Both plans feed the same
`PlanView` and the same printer.

The plan is kept until the caller has read everything it needs: the wizard
reads the planned `Config` and computes the client-export rows from it. Only
then is the plan dropped, which releases the lock. Even when nothing would
change, the plan runs the same read-only target identity check that `apply`
runs before it writes (`may_write`, through a new `ConfigPlan::check_target`
that writes nothing).

### What the plan reports

`PlanView` already holds `creates`, `changes`, `dropped_comments`,
`stored_fields` and `decided_at_apply`. It gains name-only fields, filled in
`core` where the plan is made:

- `added` and `removed`: backend names, from the keys of the config before and
  after the edit.
- `replaced`: adopted candidates whose name the config held before the edit.
- `skipped`: the adoption rule's plan-time skips, as the `Outcome::Skipped`
  values `SecretPlan::outcomes` already carries.
- `also_creates`: paths besides the config that the real run would create
  (the wizard's first run: the parent folder and the sample capability files).

All of these are names, codes and paths, never values, so `PlanView` stays
value-free as its doc promises.

### Lock (ruled: take it)

`plan_config` takes the CLI config lock. The lock is a sidecar file,
`.<config name>.lock`, next to the config. It is created when absent and never
deleted. A dry run may therefore create that empty sidecar, and it waits up to
30 s while another writer holds the lock, exactly as a real run would. In
exchange, busy-lock and pending-journal refusals are predicted.

The sidecar is not the config file, the store or a client file, so promise 3
holds. The `--dry-run` help text, shared by all four commands: "Shows the
change and writes nothing. May create the empty lock file next to the config
and wait for another writer. Store refusals, and failures only the write itself
meets, are not predicted."

## One output format for all eight

The shared printer lives in one module and is the only code that prints a
dry-run header or footer. Every name and field goes through the existing
`cli_support::shown` escaping. No new escaping function is added.

```
Dry run: would <verb> <target>:
  <change lines>
<store line, when it applies>
Rerun without --dry-run to <verb> <target>.
```

When nothing would change, the output is
`Dry run: <target> would not change.`, followed by any skip lines (for
example, every server already in the config). It has no footer, and the exit
is 0.

The four config writers' change lines come from `PlanView`, in this order:

- `  create <path>`, for each entry of `also_creates`
- `  add backend '<name>'`. Only a `cap discover` adoption candidate with a
  value bound for the store is printed as conditional instead:
  `  would adopt '<name>'; may be skipped when written: size`, because the
  store decides the size skip at apply. A candidate with no such value is an
  `add backend` line. A wizard or `add` import with stored values stays an
  `add backend` line plus the store line: its oversized value refuses the
  write rather than skipping the server.
- `  replace backend '<name>'`, for an adopted candidate named like a backend
  the file already holds (from the backend keys before the edit); with a value
  bound for the store it reads
  `  would replace '<name>'; may be skipped when written: size`.
- `  remove backend '<name>'`
- `  skip <describe_skipped text>`, from the same `describe_skipped` the real
  run uses
- `  <field> would go to the secret store`
- `  comments dropped: line N; line M`
- `  decided when written: layout`: printed when `decided_at_apply` is set. It
  is its own line, never folded under the store line. The plan could not
  render the in-place write, because which servers the store keeps decides the
  layout. Exit stays 0, since the real run may still succeed.

The four existing previews keep their own body lines (the migration steps for
`upgrade`, client rows for `setup export`, file names for `cap import-url` and
`skills generate`), but they use the shared header and footer in place of their
current ones: `upgrade`'s `[dry-run] ` prefix, `setup export`'s "Dry-run mode"
line, and the opening and closing lines of `cap import-url` and
`skills generate`, wherever those differ. Each such wording change is listed in
the upgrade notes.

A dry run prints the preview and nothing that claims a result. The wizard's
"Imported N server(s)" line and its next-steps block, `add`'s "Added" line and
its "authentication off" note, and `cap discover`'s "Wrote" and "Adopted"
lines are printed only after an actual write.

Rendered text and diffs are never printed. While the plan is being made, a
value bound for the store is still a literal in the edited config, and only
`apply` swaps it for a reference.

With `cap discover --format json|yaml`, the preview goes to stderr like that
command's other status lines, so stdout stays one document. The printer writes
to whatever status writer the command already uses.

### The store line

```
Not checked: the secret store is not opened in a dry run, so its own refusals (store unavailable, value too large) can still stop the real run.
```

It is printed once, exactly when `stored_fields` is non-empty. With nothing
bound for the store, it is left out: nothing remains that the store could
refuse.

## Per command

### `add NAME`

The call site switches between `write` and `preview` by mode. The input reading
and the closure are shared. A first write of a new config gets `create` as its
verb.

### `remove NAME`

The dry run settles consent as the real path does, but asks no question,
because nothing is written:

- If the read-only check finds the backend, the plan runs with
  `Consent::Given`. That is the consent a "yes" would give, and the dry run
  says what that removal would change.
- If the check does not find it, the plan runs with `Consent::Ask`, as the real
  path does. A backend that is still missing fails in `remove_backend`. One
  that appeared since the check (another writer) is refused by `remove_edit`'s
  "appeared after it was checked" rule. Both refusals are the real run's own,
  with the same message and code.
- `--yes` is honoured exactly as the real command honours it: with `--yes`, the
  plan runs with `Consent::Given` and skips the read-only check, as the real
  path does.

### `setup wizard`

- Discovery and selection run as today. Selection is input, not consent, so
  the picker still asks. Off a terminal without `--yes`, the command is still
  refused before it starts.
- Skips, with the cause removed: the merge closure today prints `Added` and
  `Skipping ... (already in config)` from inside the edit. It stops printing.
  Added names reach the printer through `PlanView::added`. The merge returns
  its duplicate skips as `Outcome::Skipped` values, with reason code
  `already_in_config`, skipped by rule. The caller passes them to the printer
  in a dry run, and prints them after the write in a real run, through the same
  `describe_skipped`. They are not pushed into the `SecretPlan`: `core` reads
  `SecretPlan::outcomes` to decide whether an adoption defers its layout
  check, and a duplicate skip must not change that. The real run's
  `Skipping '<name>' (already in config)` wording becomes the
  `describe_skipped` form, and this is listed in the upgrade notes.
- First run (no config), as ruled. The real first run keeps
  `write_init_files` followed by the `plan_config` merge. The dry run:
  1. Runs `init`'s read-only checks: `preflight_init_targets`, the
     store-setting validation `write_init_files` runs first
     (`init_store_choice`), the pending-journal check, and a read-only check
     that the destination is still absent. It takes no lock, because nothing
     exists to lock.
  2. Plans the merge with `plan_text` over the same template text
     `build_init_config` produces, in memory. The merge then plans against the
     same commented text that the real run edits, so comment-loss refusals
     match, and nothing is built by hand. This also covers a missing parent
     folder.
  3. Adds `init`'s own writes to the view: the parent folder (when it is
     missing) and the sample files go into `also_creates`, and
     `auth.bearer_token` goes into `stored_fields`, because `init` stores the
     admin credential. The store line prints by the ordinary rule.
  The names printed match what the real first run creates, and a row checks
  this.
  4. The real first run is two steps: `init` commits the config, the sample
     files and the admin credential, and only then can the merge refuse. When
     the merge would refuse, the preview prints `init`'s creations and then
     gives the merge's refusal, with the real run's stderr and exit code. A
     refused merge is never previewed as a clean no-op.
  5. If the config appears after the first look, it is checked again just
     before planning, and the existing-file route is taken, as the real run
     would.
- Client export: the export always works from the planned config with every
  value bound for the store replaced by a placeholder
  (`ConfigPlan::config_for_preview`, and the same for `plan_text`'s config).
  No literal the real write would store can reach the export rows. The export
  entry itself reads only the server address. A row checks that no stored
  value appears anywhere in the output, and that the planned entry equals what
  `setup export --dry-run` prints after the real import.
- Empty discovery on an existing config with `--configure-client`: the real
  run still exports to the clients, so the preview prints the "would not
  change" line followed by the export's own dry run.
- Empty discovery: an existing config prints the "would not change" line. A
  missing one prints the first-run view without a merge.
- `--configure-client`: `run_config_export` is split into `load` followed by
  `export(config, ...)`. The real wizard, `setup export`, and the dry run all
  call the same pair, so one load function and one export function remain. The
  wizard's dry run hands `export` the plan's `Config` together with
  `dry_run = true`. The export output is unchanged apart from the shared
  header and footer, and a row pins it.

### `cap discover --write-config`

`--dry-run` requires `--write-config` (clap `requires`). Otherwise the flag
would do nothing, so it is refused as a usage error instead of being accepted
silently. Both write paths take the mode: the plain one and `--shadow`. The "no
adoptable local shadow servers" refusal comes before any write, so the dry run
gives it unchanged. Skips the adoption rule makes at plan time are printed
through `skipped`. A store size skip is decided at apply, and the store line
covers it. There is no early success path: an empty discovery result prints
the "would not change" preview.

## Exit codes

| Case | Exit |
|---|---|
| The real run would succeed, including "would not change" and "decided when written" | 0 |
| Usage error (bad `-e`, `--dry-run` without `--write-config`) | 2, as today |
| A refusal knowable before writing | the real run's code (`CliExit::LocalFailure`) |
| A store refusal, or a failure only the write meets | not predicted |

## Safety lists (`src/cli/command_classes.rs`)

- `add` and `cap discover` move from `NEITHER` to `PREVIEWS`.
- `remove` and `setup wizard` move from `CONFIRMS` to `CONFIRMS_AND_PREVIEWS`.
- `CONFIRMS` keeps `skills remove`.
- `PREVIEWS` holds `add`, `cap discover`, `cap import-url`, `setup export`,
  `skills generate` and `upgrade`. Together with `CONFIRMS_AND_PREVIEWS`, that
  makes eight leaves.
- The "none until ..." comment on `CONFIRMS_AND_PREVIEWS` is replaced by a plain
  description of the list.

The existing `check` already fails a leaf whose list and `dry_run` argument
disagree, so no checker code is added.

## Classes: every flag, step and knob touched

| Item | Class | Reason |
|---|---|---|
| `--dry-run` on the four commands | KEEP | the only way to see a config or store change before it is made |
| A preview subcommand per command | CUT | duplicates `--dry-run` |
| A new output format, `--format`, env var or setting for the preview | CUT | one fixed format serves all eight |
| Per-command preview printing or headers | CUT | one printer, one header and footer for all eight |
| A new escaping function | CUT | `cli_support::shown` already escapes |
| Printing the rendered config or a diff | CUT | it would print values bound for the store |
| Which stream the preview goes to | AUTOMATE | signal: the command's existing status writer |
| The store line | AUTOMATE | signal: `stored_fields` is non-empty |
| The "decided when written" line | AUTOMATE | signal: `decided_at_apply` |
| An output line for write-time failures | CUT | stated once in the help text |
| Result lines ("Imported", "Added", next steps) in a dry run | CUT | nothing was done |
| The wizard printing from inside the edit | CUT (cause removed) | one source, printed once |
| `remove`'s question under `--dry-run` | CUT | nothing is written, so there is nothing to consent to |
| `--yes` under `--dry-run` | KEEP | honoured as in the real run, so a scripted preview takes the same path |
| `--force` under `--dry-run` | KEEP | it changes which writes are refused, so the preview must honour it to keep parity |
| `--dry-run` requires `--write-config` | KEEP | otherwise the flag does nothing silently |
| The wizard's interactive selection in a dry run | KEEP | it is input to the change, not consent |
| Taking the config lock in a dry run | KEEP | predicts lock and journal refusals (ruled) |
| The lock-free `plan_text` route for an existing file | CUT | one route for an existing file (ruled); `plan_text` only where no file exists |
| `RewriteMode` reuse | n/a | internal, never seen by a user |

## Rows (written failing first)

Every row runs the built binary against a temp config, a `files` store
directory and temp client files, and snapshots all of them before and after.

1. Bytes: for each of the four commands, after a successful dry run the config,
   every store file and every client file are byte-identical. The only path
   that may appear is the lock sidecar.
2. Success (4): exit 0, and the expected change lines.
3. Refusal parity (4), comparing the dry run with the real run on the same
   fixture (same stderr, same exit code): `add` with a secret reference that
   does not resolve; `remove` of a missing backend; `setup wizard --yes` with a
   discovered server whose reference does not resolve;
   `cap discover --write-config --shadow` with nothing adoptable.
4. `remove` when another writer adds the backend between the check and the plan
   (the existing D19 seam): the dry run gives the real run's refusal.
5. Store line: an `add` with a credential-named `--env-file` value prints it
   once. An `add` with no such value does not print it.
6. Decided when written: an adoption whose layout is deferred prints the
   "decided when written" line, separately from the store line, and exits 0.
7. Redaction: across rows 2, 5 and 6, no literal value given as input appears
   anywhere in stdout or stderr.
8. First-run bootstrap: in an empty folder, the dry run's printed creates and
   adds equal the paths and backends that a real first run then creates,
   including the case where the parent folder is missing.
9. Wizard client files: `setup wizard --dry-run --configure-client` leaves every
   client file byte-identical, and its export lines match
   `setup export --dry-run`.
10. Structured discovery: `cap discover --write-config --dry-run --format json`
    puts exactly one JSON document on stdout, with the preview on stderr.
11. Wizard result lines: a dry run prints neither "Imported" nor the next-steps
    block.
12. Export split: `setup export --dry-run` body lines are byte-identical before
    and after the split (golden taken at the base commit), apart from the shared
    header and footer.
13. Shared format: each of the eight leaves' dry-run output starts with the
    shared header. A change output ends with the shared footer; the one-line
    no-change output (plus any skip lines) has no footer.
14. Safety lists: the family row passes with eight `dry_run` leaves. The mutant
    drops `dry_run` from `add`, and `check` reports
    `PREVIEWS: add has no dry_run argument`.
15. New print sites get their `src/print_sites.tsv` entries where the output
    guard requires them.

## Rulings recorded

- Lock: take it. The help text names the sidecar and the wait.
- Leaf count: eight. `skills generate` stays in `PREVIEWS`.
- `run_config_export` is split into load + export, used by every caller.
- No visibility change. `plan_text` stays `pub(crate)` and is used only for a
  target that does not exist yet.
- Wizard first run: the real run keeps `init`'s writer. The dry run plans the
  merge with `plan_text` over the init template in memory, after `init`'s
  read-only checks.
- Parity covers refusals knowable before writing; write-time failures are
  named in the help text only.
- One output format for all eight leaves. Wording changes go to the upgrade
  notes.
