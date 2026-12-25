# ADR-035: Moving from another MCP gateway

- **Status**: Proposed, 2026-12-25
- **Relates to**: ADR-029 (policies live in `gateway.yaml`), ADR-013 (one licence),
  `docs/MIGRATING.md`

## Context

A company that already runs an MCP gateway has servers, tool rules, people and limits in
that gateway's files. Moving them by hand takes `add` for each server, and every access
rule must be rewritten by someone who knows how both products read wildcards, rule order
and tools that are added later. A rule rewritten slightly wrong gives somebody access they
never had, and nothing says so.

## Decision

`mcp-gateway migrate FROM PATH...` reads the files of eight products (Docker MCP Gateway,
MetaMCP, ContextForge, LiteLLM, agentgateway, Obot, Kong AI Gateway, Portkey) and writes
one change to `gateway.yaml`.

1. **The check comes first.** Every reader turns its product's files into one model: for
   each person and server, a rule over tool names. The finished `gateway.yaml` is read back
   into the same model, and every person is compared on every tool the files know, on every
   name a rule mentions, and on names not yet used. If anyone gained anything the move
   stops and writes nothing.
2. **What cannot be said here gets stricter.** `gateway.yaml` knows exact names and
   `prefix*`. A rule on an argument, an address, a time of day or an outside policy service
   leaves the tool off. The report names each one, why, and what to do.
3. **Closed world.** A setting the reader does not know switches its server off, or shuts
   the rule it belongs to, and is named. A file of a newer major version, or a damaged one,
   stops the move.
4. **Secrets stay where they are.** A key that the old gateway stores as a SHA-256 digest
   keeps working by its digest. Any other secret becomes a reference to a variable, and the
   report says where the value stands today. No value is printed or written.
5. **One writer, one undo.** The change goes through the same writer as `add`, which keeps
   comments and checks the result before it is saved. The earlier bytes are saved first, in
   a file only its owner can read, and `migrate --undo` puts them back.
   `--yes` means "write without asking" here, not "remove without asking" as on `remove`:
   a move adds, and removes nothing.
6. **The old gateway is only read.** `--compare` asks both gateways for their tool lists
   and calls a tool only when both say it is read-only and it needs no argument.
7. **Model routing stays behind.** Models, prompts and token budgets of the old product are
   listed as "not carried, by design".

The readers, the model and the check live in the crate `gateway-migrate`, which does no
I/O. The command in the main crate reads files, asks, writes and undoes.

## Consequences

- The crate states, for each product, the source revision its rules follow. A product that
  changes the meaning of a rule needs a change there; the reader cannot notice it.
- People known only by an address or a group need the key server and an identity provider
  (`--issuer`, `--audience`). Here the first matching sign-in rule is the only one read, so
  someone in two groups may reach less than before.
- The main crate depends on `gateway-migrate` by path and version, so a release must publish
  that crate first.

## Alternatives considered

- **Writing a script per product.** Eight readings of the destination's rules, none of them
  checked. Rejected.
- **Carrying the closest rule and warning.** A warning is read after the fact; the access is
  already open. Rejected.
- **Asking the running old gateway for its settings.** Needs an administrator's credential
  for it and a call to every product's own API. Files and database dumps give the same facts.
  Rejected.
