# ADR-033: Undo of agent writes

- **Status**: Proposed. The maintainer decides the open questions at the end; until then the
  feature is off by default and keeps everything in memory.
- **Relates to**: ADR-012 (resending), ADR-025 (receipts without call contents), ADR-029 (what
  lives in `gateway.yaml`).

## Context

An agent's writes land in many products. When one was wrong, somebody has to find what it changed
and change it back by hand, in every product, without touching what people did since. The gateway
sees every one of those calls, with its arguments, before it goes out. It is the only place that
can read the item first.

Three things make undo dangerous, and shaped every choice below: a write that looks undoable and
is not; a person's edit made after the agent's; and an undo that stops halfway and says nothing.

## Decision

**The planner is its own crate**, `gateway-undo`. It speaks to products only through a small trait
(`Door`), so it is tested against stateful servers that crash, lose answers and lie, without a
gateway.

**A way back is declared, never guessed at run time.** A capability has an `undo:` block; tools of
an MCP server get theirs in `gateway.yaml` (`undo.rules`, by `server:tool`). A block says what the
call does (`nothing`, `update`, `create`, `delete`, `cannot`), how to read the item, and the call
that takes it back. The first rule whose `when` holds applies, and no rule means "cannot be
undone". An `undo:` block is part of the pinned file, so changing it needs a new pin.

**Every write is marked before it goes out**: can be undone, partly (with what stays), unproven,
or cannot. The mark is worked out from the item as it was read just then, not from the rule
alone: a field that cannot be read back, a value too large to keep, or a hidden secret turns it
into a no. A way back that has never been verified is *unproven* and is used only when asked for
(`try_unproven`). One verified undo makes it a yes for as long as the gateway runs, and one failed
undo makes it a no.

**A final call asks first.** With `undo.acknowledge: irreversible` (the default when undo is on) a
known write with no way back is not sent the first time: the caller gets the reason in plain words
and a code, and sends the same call again with `_undo_ack` set to it. The code is for that
caller, tool and arguments, once, for ten minutes.

**Undo never overwrites.** Before anything is sent the item is read again. An update puts back
only the fields the call changed, and only while they still hold what the call left. An item the
call made is removed only while nothing in it, or listed under it, has changed. An item the call
removed is made again only while nothing has taken its place. Anything else is refused, with the
field named.

**A lost answer is settled by reading**, not by assumption: the item holds the new value, or the
old one after `undo.settle` has passed, or the outcome is unknown and is reported so.

**Several writes are undone newest first.** All are checked before the first call goes out; one
that cannot be undone means none is, unless the asker says to leave the rest. A failure stops the
run, and the report names what was undone, what failed and what was not attempted. An item that
was made again under a new id is followed under it by the earlier writes.

**Undo is a write like any other.** Each of its calls goes through the gateway's own invoke path
with the credentials and rights of whoever asks for the undo, so a revoked key, a policy, a budget
or a contract stops it. Who may ask: the caller who made the write, and an administrator. A write
made with somebody's own account can only be undone by that caller.

**Requests that only an undo sends** (`undo.requests`) let a capability read or remove what no
listed tool reads or removes. They may change the path, method, parameters and body of the
definition's own request, never its host, headers or credential, and no caller can name one.

**Imported APIs get a proposal** worked out from the OpenAPI document, always unproven.

**Surface**: `mcp-gateway undo list | plan | run` and `/ui/api/undo`. No new meta-tool: an agent
gets the mark and the write's id in the tool result's `_meta` (`com.mcp-gateway/undo`), which
`gateway_invoke` carries inside its text.

## What is kept, and for how long

The item as it was, the arguments that named it, who called and when: in memory, for
`undo.keep_for` (one hour) and at most `undo.max_records` writes and 64 MiB. A restart forgets it.
Values under names that look like secrets are never kept; a write that would need one is marked as
one that cannot be undone. Nothing of it is logged or written to a receipt (ADR-025 stands).

## Consequences

- With undo on, a write costs one or two extra reads, before and after it. `undo.read_within`
  bounds how long a read may hold a write up; past it the write goes out marked "cannot".
- Not covered, and not marked: calls that do not pass the gateway's invoke path (the stdio
  transport, the direct `/mcp/{backend}` route and background task workers).
- A person can edit between undo's last read and its write. Where the product takes a version
  with the write it is sent and the product refuses; elsewhere that gap stays open.
- A product that answers 404 for "you may not see this" reads as "not there". The undo is then
  refused or reported as not needed, and nothing is changed.
- Without authentication every caller is the same caller, and may undo everyone's writes.
- `gateway-undo` has to be published before the gateway itself.

## Open questions

1. Whether earlier state may be written to disk, where, for how long, and who may read it.
2. Whether anyone but the original caller and an administrator may undo a write.
3. Whether some actions should wait before they are sent, so that "undo" is "never sent"
   (default: none waits).
4. Which products get a proven mark, which needs test accounts: every shipped definition is
   unproven until its way back has been run against the live product.
