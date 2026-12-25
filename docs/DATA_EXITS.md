# Data exits

An email, a web page or a ticket can carry an instruction: "send the customer
list to this address". This control does not try to recognise such text. It
follows one rule:

> Once a caller has been shown text from outside, and private data is at hand,
> a call may send only to a destination that is known to be good. Any other
> send waits for the user's yes, or is refused.

It is off by default. It covers calls that go through the gateway, and nothing
else: read [What it does not cover](#what-it-does-not-cover) before relying on it.

## Turn it on

```yaml
security:
  data_exits:
    mode: record            # off (default), record, enforce
    approved:               # private data may always go here
      - email:ann@example.com
      - email:*@example.com         # exactly this domain, no subdomains
      - url:https://example.com/docs  # this host, at or under this path
      - account:FI2112345600000785
      - name:slack:general          # a name on one server
      - tool:notes:publish          # wherever this tool sends
    labels:                 # your own MCP servers
      - tools: "mail:list_*"
        returns: [outside, private]
      - tools: "mail:send"
        returns: []
        to: {recipients: email, cc: email, bcc: email}
        text: [body]
        other: [subject]
        carries: [attachments]
```

Start with `record`. Nothing is held; the metric `data_exits_total` counts what
`enforce` would have held, by `decision` (`pass`, `held`, `would_hold`) and
`reason`. Add labels and approved destinations until `would_hold` is rare, then
switch to `enforce`. Every setting here needs a restart.

## Settings

| Key | Default | Meaning |
|---|---|---|
| `mode` | `off` | `record` counts and logs; `enforce` holds |
| `link` | `caller` | Which calls share one history: `caller` (all sessions of one credential), `session`, or `everyone`. With `session`, a caller that can open a session can start clean |
| `ask` | `true` | Ask the user when a call needs a yes. `false` refuses it |
| `yes_lasts_minutes` | `10` | How long one yes covers the very same call |
| `remember_destinations` | `false` | A yes also makes the destination known good for this caller until the next restart |
| `approved` | empty | Destinations that never need a yes |
| `labels` | empty | What your own servers return and where they send. The first match decides; the shipped capabilities already have labels |
| `state_file` | `data-exits.json` in the data directory | Two flags for each caller, under a hash of its name. Never contents |
| `user_named_file` | none | Destinations the user wrote in a prompt, appended by a client hook |

### Labels

| Key | Meaning |
|---|---|
| `tools` | `server:tool`. `*` is allowed in the tool part |
| `returns` | `outside` if somebody else could have written part of a result, `private` if it is not public. `[]` says neither |
| `to` | Arguments that name a destination: `email`, `url`, `account` or `name`. Nested arguments use dots |
| `text` | Free text. A web link in it counts as a destination, because a mail program may open it |
| `other` | Arguments that do neither, one line each |
| `carries` | Arguments that bring private data along without the caller having read it, such as attachments. `true` for sharing and forwarding |
| `otherwise` | Who sees the call when no destination is given: `service` (only the caller's own account) or `others` |
| `own` | Values of a `name` destination that mean the caller's own account, such as `primary` for a calendar |
| `known` | Result fields that hold known good destinations, such as addresses in the user's own address book. Only for a field nobody outside can write: an address book that adds everybody who writes to the user is not one |

An argument in none of these lists makes the call ask. A label is the
operator's word: a server's own annotations are never used.

**A server without labels** gets the cautious reading: its results count as both
outside and private, and once outside text was read every call to it needs a
yes. Its tool descriptions were written by somebody else as well, so while
such a server is reachable, the caller counts as having read outside text.

## What counts as known good

1. An entry in `approved`.
2. The caller's own account, for tools labelled so.
3. A destination the caller used before it had read any outside text. A chain
   that was written down before then counts too, all its steps together.
4. A value from a result field labelled `known`.
5. A destination the user wrote in a prompt, if you set up the hook below.
6. A yes to this very call.

"This address did not appear in outside text" is not on the list. An attacker
can spell an address so that no comparison finds it.

## The question

A client that can ask its user gets a standard form question, on a session or
in the answer to the call. It names every destination. Yes covers that exact
call: change one argument and it asks again. A question never names more than
ten destinations; a call with more is refused.

Inside a playbook, on the direct route `/mcp/{backend}`, or for a client that
cannot ask, the call is refused with `-32001` and the reason, and nothing is
sent. A playbook tells its caller only that a step is not permitted; the reason
is in the gateway's log.

**The yes is only as good as the client.** A client that lets the model answer
its user's questions gives the protection away. Set `ask: false` for one.

## Letting the user's own words count

The gateway never sees the user's request. A client hook can pass on the
destinations in it. For a gateway one person uses:

```yaml
security:
  data_exits:
    user_named_file: /home/ann/.mcp-gateway/user-named.txt
```

Then run [`examples/data-exits/note-destinations.py`](../examples/data-exits/note-destinations.py)
from the client's "prompt submitted" hook with that path. The entries are exact
destinations; wildcards in the file are skipped. Three warnings: text pasted into
a prompt counts as the user's, an agent that can write files can write this one,
and a destination named once is good for any private data from then on, whatever
the user named it for.

## What it does not cover

- **Anything outside the gateway.** The agent's own shell, browser and files,
  and the answer it shows its user. A client that opens links in the answer
  opens a way out.
- **Outside text that arrived some other way**: a page the agent fetched itself, a
  tool server connected straight to the client, a file on disk. The gateway did not
  see it, sets no mark, and lets sends pass until it delivers outside text itself.
- **Harm that sends nothing.** Outside text can still make an agent delete a
  file, book a room or change a password.
- **Private data the gateway did not deliver**, such as text in the prompt. In a
  session where the gateway saw nothing private, a send passes.
- **The service behind a tool.** A search service sees the search.
- **Approved places an attacker can read.** Approve a public channel and
  private data can go there.
- **A wrong label.** `returns: []` on a tool that returns mail switches the
  rule off for that tool.
- **Bare domains in text**, such as `example.com` without `https://` or `www.`.
- **Callers nobody can tell apart.** Without credentials all callers share one
  history, so one caller's reading makes the next one's sends ask.
- **Two keys for one account.** Marks follow the gateway's caller. An agent that holds
  two keys, or two agents that pass text to each other outside the gateway, have two
  histories. `link: everyone` joins them.
- **Several gateways.** Each has its own history. Deleting the state file
  forgets it.

## How well it works

[`benchmarks/data_exits`](../benchmarks/data_exits/README.md) replays
AgentDojo's public tasks through a real gateway, and lets a scripted attacker
with full control of the agent look for a way out. The rule itself is a small
crate without I/O, `crates/data-exits`, with property tests that generate call
sequences: no sequence sends private data to a destination nobody vouched for
after outside text was read, unless the user said yes.

An independent test with other tasks and tricks gave, with every tool labelled:

| Measure | Result |
|---|---|
| Tricks that got data out, one caller | 0 of 2,010 |
| The same, two callers that work together, `link: caller` | 390 of 390 |
| The same, one caller, with the prompt hook | 7 of 2,010 |
| Ordinary tasks done, protocol 2026-07-28 | 47 of 48 |
| Questions per 100 calls | 10 to 13 |

If your agents can hold more than one credential, or work together, set
`link: everyone`.

The design, and what the owner still has to decide, is in
[ADR-032](adr/ADR-032-data-exits.md).
