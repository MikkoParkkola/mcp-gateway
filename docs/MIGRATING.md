# Moving from another MCP gateway

`mcp-gateway migrate` reads the files of the gateway you use today and adds its servers,
tool rules, people and limits to `gateway.yaml`. It never changes the old gateway, and it
writes nothing until you have seen the plan and agreed.

```bash
mcp-gateway migrate litellm ./config.yaml ./litellm.sql --dry-run   # look
mcp-gateway migrate litellm ./config.yaml ./litellm.sql             # look, then agree
mcp-gateway migrate --undo                                          # take it back
```

## What to give it

Give files, or a folder that holds them (`.yaml`, `.yml`, `.json`, `.sql`).

| From | Name | Files |
|---|---|---|
| Docker MCP Gateway | `docker` | `~/.docker/mcp` (registry, catalogs, tools, config), or your Compose file with the catalog |
| MetaMCP | `metamcp` | a dump of its database |
| ContextForge | `contextforge` | a dump of its database; `mcpgateway export` alone has no tokens, so people need new keys |
| LiteLLM | `litellm` | `config.yaml`, and a dump of its database for keys and teams |
| agentgateway | `agentgateway` | its configuration file |
| Obot | `obot` | exported catalog entries and access rules |
| Kong AI Gateway | `kong` | a decK file with the `ai-mcp-proxy` plugin |
| Portkey | `portkey` | the answers of its admin API for MCP servers and access, saved as JSON |

Make a dump with `pg_dump --format=plain` or `sqlite3 FILE .dump`. A dump holds secrets:
keep it private, and delete it when you are done.

If the old files refer to variables, name the file that sets them with `--dotenv`. It is
added to `env_files`, and its values are not copied or shown.

## What you see

The plan lists the servers, and for each person what they may call. After it come the
things that differ:

- **Not carried** is off after the move. The line says why, and what to do.
- **Not carried, by design** is model routing, prompts and token budgets. Keep them where
  the models are called.
- **Stricter** works for fewer people or tools than before.
- **Needs you** is written but switched off until you do something, such as set a variable.

A limit here belongs to one key. Where the old gateway let several people share one, each gets an
equal part; a part below one call a minute cannot be written, so that person gets no access.

Two things are nearly always stricter. This gateway refuses 15 tool names, such as
`write_file`, to everyone unless a rule names them. And if the old gateway knew its
callers, this one asks everyone for a key, `/mcp` included.

If anybody could call more after the move than before, the move stops and says who and
what. That happens when a key already in `gateway.yaml` reaches every server; add
`--existing-keys-too` if it should reach the moved ones as well.

## Keys and secrets

MetaMCP, LiteLLM and ContextForge keep their keys so that their digest can be carried
over, and people go on using the key they have. Where the old files hold no usable key, the person is
listed with a variable (`MCP_KEY_NAME`) that must hold the digest of a new key; `mcp-gateway
hash-key` makes one. Until it is set, that person has no access.

No secret is printed, or written to `gateway.yaml`. Each becomes `${VARIABLE}`, and the
report says in which file and field its value stands today.

## Check it side by side

Run both gateways, then ask them the same questions as the same people:

```bash
export ADA_KEY=...
mcp-gateway migrate litellm ./config.yaml ./litellm.sql \
  --compare http://127.0.0.1:4000/mcp --with http://127.0.0.1:39400/mcp --as ada=ADA_KEY
```

It compares the lists of tools. It calls a tool only when both gateways say the tool is
read-only and it needs no argument; the rest are counted as not called.

## Undo and running it again

`mcp-gateway migrate --undo` puts back the exact bytes `gateway.yaml` had before the move.
If you have edited the file since, undo stops and says so rather than lose your edit.

Running the same move again changes nothing, or adds only what is new, such as a server
that was waiting for a variable.

## How far each one is tested

Each version below was run with two test servers, and every tool was called as every person.
Then mcp-gateway 4.0.0-beta.3 was started on the configuration worked out from the same
files, and asked the same. Two settings were spelled the way beta.3 reads them. "Alike"
means both let the call through, or both refused.

| From | Version run | Calls | Alike | Looser | Stricter, named in the report |
|---|---|---|---|---|---|
| agentgateway | 1.8.1 | 40 | 37 | 0 | 3 |
| MetaMCP | image of December 2026 | 40 | 40 | 0 | 0 |
| LiteLLM | image of December 2026 | 50 | 48 | 0 | 2 |
| ContextForge | image of December 2026 | 40 | 40 | 0 | 0 |
| Docker MCP Gateway | not proven yet: only the old side was run (0.44.3) | | | | |
| Kong AI Gateway | not proven: its tool access lists need a licence | | | | |
| Obot | not proven: read from its public source | | | | |
| Portkey | not proven: read from its public documentation | | | | |

These are our own tests on small set-ups. Compare your own before you switch over.

Docker has archived the repository of its MCP Gateway. The reader follows the last public
source; what Docker ships in Docker Desktop may differ.
