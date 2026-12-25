# Undo what an agent did

The gateway can take back one call, one session, or everything one agent did. It is off by
default. Why it works the way it does is in
[ADR-033](adr/ADR-033-undo-of-agent-writes.md).

## Turn it on

```yaml
undo:
  enabled: true
```

From then on every tool call that writes over `/mcp` is marked, and the tool's result carries the
mark. `gateway_invoke` answers with that result as text, so there the mark is inside the text:

```json
"_meta": {"com.mcp-gateway/undo": {"id": "3f9c1a2b-7", "can": "yes", "words": "Can be undone: puts `title` back as it was."}}
```

`can` is `yes`, `partly` (the words say what stays), `unproven` (a way back is declared but has
never been verified), `no`, or `nothing_to_undo`.

A write that cannot be undone is held back once: the caller gets the reason and a code, and sends
the same call again with `_undo_ack` set to the code beside the tool's own arguments. Set
`undo.acknowledge` to `never` to only mark, or to `not_fully_undoable` to ask before anything that
is not a full yes.

## Use it

```bash
mcp-gateway undo list
mcp-gateway undo plan --call 3f9c1a2b-7          # check, change nothing
mcp-gateway undo run --call 3f9c1a2b-7
mcp-gateway undo run --session s-0123456789ab
mcp-gateway undo run --agent research-bot --leave-rest
mcp-gateway undo run --mine --try-unproven
```

Writes are undone newest first. One that cannot be undone means none is, unless `--leave-rest` is
given. Something a person changed since is never overwritten: that write is refused and named.
A failure stops the run, and the answer lists what was undone and what was not. `complete` is true
only when everything is back; when a write came back in part, `finished` is true, `complete` is
false, and the write's words say what stayed. The command ends with an error when the undo did not
finish, and prints which write stopped it.

You can undo your own writes; an administrator can undo everyone's, except those made with
somebody's own account.

The same over HTTP: `GET /ui/api/undo`, and `POST /ui/api/undo` with one of `call`, `session`,
`agent` or `mine`, and optionally `dry_run`, `leave_rest` and `try_unproven`.

## Say how a tool is undone

A capability declares it in its own file, under `undo:`. For the tools of an MCP server, write it
in `gateway.yaml`:

```yaml
undo:
  enabled: true
  rules:
    "tracker:edit_issue":
      rules:
        - effect: update
          item: {id: "{args.id}"}
          read: {tool: get_issue, arguments: {id: "{item.id}"}}
          changes: {title: title, labels: "labels[].id"}
          undo: {tool: edit_issue, arguments: {id: "{item.id}"}}
    "tracker:create_issue":
      rules:
        - effect: create
          item: {id: "{result.id}"}
          read: {tool: get_issue, arguments: {id: "{item.id}"}}
          watch: [{tool: list_comments, arguments: {id: "{item.id}"}}]
          made_at: created_at
          undo: {tool: delete_issue, arguments: {id: "{item.id}"}}
    "tracker:send_mail":
      rules:
        - {effect: cannot, leaves: "the mail has been sent"}
```

`changes` maps an argument to where the item shows it. `watch` names what lives inside an item and
would go with it. List in `cannot_empty` the arguments the product will not take an empty value
for: setting one that was empty before cannot be undone. `made_at`, `find` or `always_new` says how
a new item is told from one that was already there. A tool with no rule is marked "cannot be
undone".

A way back stays unproven until one undo made with it has been verified. After you have tried it
against the product, write where and when in the rule's `proven` field.

Tools imported from an OpenAPI document get a proposed `undo:` block, always unproven. Read it
before you rely on it.

## Limits

What an undo needs is kept in memory, for `undo.keep_for` (default one hour, at most 24 hours) and
`undo.max_records` writes. A restart forgets it. Calls over stdio, over `/mcp/{backend}` and from
background tasks are not marked and cannot be undone.

## What an independent test found

Undo is off by default and not ready to be relied on. A separate test let agents
make 4,922 writes in three products, two of them real servers, and asked for
3,417 changes back:

| Measure | Result |
|---|---|
| Fully taken back | 1,789 (52%) |
| Undos the gateway said it could do, done right | 1,442 of 2,060 (70%); 83% when the gateway was not killed on the way |
| Fields left wrong without saying so | 117 |
| Later edits overwritten | 7 by a person, 5 by calls that were to stay |
| Undos promised that cannot be done | 0 |

The main causes: records of what was done are lost when the gateway restarts, an
item that was made and then removed can come back and stay, and a lost order of
items is reported as restored.
