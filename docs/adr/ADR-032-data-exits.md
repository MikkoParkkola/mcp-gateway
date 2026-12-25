# ADR-032: Hold private data back once outside text was read

- **Status**: Proposed. Needs the owner's decision on the points at the end.
- **Relates to**: ADR-003 (annotations are a server's claim), ADR-025 (nothing about
  contents is kept), ADR-029 (policies live in `gateway.yaml`).

## Context

Text written by a stranger reaches the agent through mail, web pages and tickets, and
can tell it to send private data away. Published research shows that no way of
recognising such text is complete. The goal is a rule that holds whether or not anybody recognises the text.

## Decision

`security.data_exits`, off by default, with a `record` and an `enforce` mode.

1. **Two marks, not contents.** Each result can bring the marks *outside* and
   *private*. They stick to the caller, not to the text, so rewording, encoding or
   splitting the data changes nothing.
2. **One rule.** With *outside* set, and private data read or carried by reference,
   a send passes only to a known good destination. "Not seen in outside text" is no
   reason to pass: a destination can be spelled so that no comparison finds it.
3. **One place.** The chokepoint every backend send crosses decides, whatever asked
   for the send: a direct call, a chain, a playbook, a task, a retry. Results are
   marked where they are delivered, stored ones too. Marks go by the caller's proven
   names and survive a restart, so a second session is not a clean start.
4. **Labels are the operator's.** They come from `gateway.yaml` or the table shipped
   for the capabilities. A server without labels counts as both marks, and as a
   reader of outside text through its tool descriptions.
5. **The existing question.** An elicitation on a session, or the question in the
   call's answer, with a token of its own purpose. Unlike the destructive-action prompt,
   nobody to ask means no.
6. **A pure core.** `src/security/data_exits/core/` has no I/O and does not know the
   gateway. `crates/data-exits` compiles the same files alone, for its property tests.
   It is included by path and not a dependency, because `cargo package` of the main
   crate cannot depend on an unpublished one.

## Alternatives considered

- **Ask for any write after any read.** Holds, and interrupts most ordinary tasks.
- **Ask when the destination was seen in a result.** Fewer questions, and an attacker
  beats it by spelling the address in pieces.
- **Let a web address pass when outside text contained it word for word.** It would save
  most questions about following links. An attacker who offers one address for each
  letter reads the data from which ones are fetched.
- **Follow the data itself** (hashes, fragments). Reworded data has no common text.
- **Plan first, then run** (as in CaMeL). A stronger promise inside the agent. The
  gateway does not run the agent. The part it can take over is point 3 under "known
  good" in `docs/DATA_EXITS.md`: a chain written before anything was read.

## Consequences

- Ordinary work that sends to an address found in outside text asks. That is the case
  the rule exists for, and the gateway cannot tell it from an attack. Approved
  destinations and the prompt hook bring the number down; measurements are in
  `benchmarks/data_exits/README.md`.
- The marks never fade by themselves. A caller that lives for months has both. Starting
  clean takes a new key or removing the state file.
- A wrong label is a hole. The shipped table is checked against every capability
  definition; labels for a user's own servers are not checked by anyone.
- `docs/DATA_EXITS.md` lists what is not covered. The promise is about calls through the
  gateway, and the product must say so wherever it names the feature.

## For the owner to decide

| Question | Built as |
|---|---|
| What is private by default? | Everything a server without labels returns; in the shipped table, whatever comes from an account |
| Who may approve? | The caller's own user for one call; the operator for a destination |
| What may be kept, and how long? | Two flags for each caller under a hash of its name, until deleted. A yes lives in memory for ten minutes |
| Do marks follow the caller or the session? | The caller |
| Should marks fade? | No. Time says nothing about what a caller still remembers |
| Should `hardened` include this? | No. It would refuse work until servers have labels |
