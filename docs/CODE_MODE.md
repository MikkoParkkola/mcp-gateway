# Code Mode

Code Mode shrinks what your AI client sees to two tools: `gateway_search` and `gateway_execute`. Every backend tool and REST capability is still reachable, through those two. Use it when you want the smallest possible tool list in the prompt, whatever the number of backends.

It is off by default. Without it the client gets the normal meta-tool set (9 to 17 tools, 11 in the default HTTP deployment; see [Meta-tools](../README.md#meta-tools)).

## Turn it on

Add this to `gateway.yaml` and restart the gateway:

```yaml
code_mode:
  enabled: true
```

The config file must be readable only by you (`chmod 600 gateway.yaml`). The gateway refuses to load one that other users can read.

## What the client sees

`tools/list` returns exactly two tools:

| Tool | Does |
|------|------|
| `gateway_search` | Finds tools by keyword, multi-word query or glob (`file_*`). Returns `server:tool` names. |
| `gateway_execute` | Runs one tool by its `server:tool` name, or a `chain` of calls in order. |

Tools listed under `meta_mcp.surfaced_tools` are not added in this mode, so the count stays at two.

Existing clients that call `gateway_invoke` by name keep working. It is not listed, but it still answers, and it passes the same checks as `gateway_execute`: a tool your policy denies is refused the same way on both paths.

## A session

Search first:

```json
{"name": "gateway_search", "arguments": {"query": "tide harbour"}}
```

```json
{"matches": [{"tool": "tidebook:tide_table", "description": "Look up the tide table for a harbour.", "score": 14.0}],
 "query": "tide harbour", "total": 1, "total_available": 1}
```

`gateway_search` answers at detail level L0 by default: name, one-line purpose, score. Pass `"detail": "l1"` for the signature and required parameters, `"detail": "l2"` for the full input schema, and `"explain": true` for ranking diagnostics. `limit` defaults to 10 and is capped at 25. `query` is at most 256 characters, counted as sent.

Then execute, using the name exactly as search returned it:

```json
{"name": "gateway_execute", "arguments": {"tool": "tidebook:tide_table", "arguments": {"harbour": "Oslo"}}}
```

The answer is the backend tool's own result, plus a `_trace_id` you can find in the gateway log.

To run several calls in order, pass `chain` instead of `tool`:

```json
{"name": "gateway_execute", "arguments": {"chain": [
  {"tool": "tidebook:tide_table", "arguments": {"harbour": "Oslo"}},
  {"tool": "tidebook:tide_table", "arguments": {"harbour": "Bergen"}}
]}}
```

The answer lists each step's result in order:

```json
{"steps": 2, "results": [
  {"step": 0, "tool": "tidebook:tide_table", "result": {"content": [{"type": "text", "text": "..."}]}},
  {"step": 1, "tool": "tidebook:tide_table", "result": {"content": [{"type": "text", "text": "..."}]}}
]}
```

## Programs: many calls, one answer

Turn on programs and the model can send one small script instead of many calls. Only the script's answer goes back to the model.

```yaml
code_mode:
  enabled: true
  programs: true
  program_max_calls: 100   # default
  program_timeout: 60s     # default, tool calls included
```

`tools/list` still returns two tools; `gateway_execute` now also takes `program`:

```json
{"name": "gateway_execute", "arguments": {"program":
  "found = call_all([('tidebook:tide_table', {'harbour': h}) for h in ['Oslo', 'Bergen']])\nreturn max(t['metres'] for t in found)"}}
```

```json
{"calls": 2, "result": 2.5}
```

The language is a subset of Python: functions, loops, comprehensions, f-strings, `try`, slices, and `json`, `re`, `math`, `datetime`, `collections` and `statistics`. There are no classes, no files and no network.

- `call("server:tool", {...})` makes one call and returns the tool's result, with JSON already parsed. A refused or failed call raises `ToolError`.
- `call_all([("server:tool", {...}), ...])` makes calls that do not depend on each other at once, up to eight at a time. With `return_errors=True` a failure takes its place in the list instead of ending the program.
- `args` is the `arguments` you sent beside the program.
- `return` or `print` gives the answer, up to 32 KB.

**Each call is checked as if the client had made it itself**: access rules, firewall, approvals, budgets, the key's rate limit, receipts and the audit log. A program can do nothing its caller cannot. When a call needs a person's approval the program pauses and the client gets the question; answer it as usual within ten minutes and the program goes on without repeating what it did.

A program that fails comes back with `isError: true`, the line, what it printed, and the calls that had finished. Those are not undone.

Programs need the HTTP transport. Over stdio, in background tasks, and where every call must carry a signed nonce, they are refused.

## Kits: a tested program for a job you repeat

A kit is a YAML file in `code_mode.kits_dir`:

```yaml
name: tide-sum
description: Add up the tides of two harbours
jobs: ['add up the tides of (?P<one>\w+) and (?P<two>\w+)']
input_schema: {type: object, properties: {one: {type: string}, two: {type: string}}}
tools: [{tool: "tidebook:tide_table"}]
notes: The answer is in metres.
program: |
  found = call_all([("tidebook:tide_table", {"harbour": h}) for h in (args["one"], args["two"])])
  return sum(t["metres"] for t in found)
```

- `gateway_search` lists the kits that fit the query under `kits`, with their arguments filled in when the query is a whole job.
- `gateway_execute` with `{"kit": "tide-sum", "arguments": {...}}` runs one.
- `gateway_execute` with `{"job": "Add up the tides of Oslo and Bergen"}` runs the one kit whose pattern matches the whole text. No model is needed. When no kit does the whole job, or two do, nothing runs and the call is refused, so the caller can hand the job to a model.

A kit gives no rights. A caller who cannot see one of its tools does not see the kit. Give a tool a `shape` (the fingerprint `learn.py` writes) and the kit is set aside when that tool's schema changes. Kits are read at start.

`benchmarks/routine_jobs/learn.py` makes kits from recorded runs and keeps those that also do jobs they were not learned from.

## Smaller answers

By default an answer is the tool's whole result printed as indented JSON inside a text block. With

```yaml
meta_mcp:
  compact_results: true
```

`gateway_invoke` and `gateway_execute` deliver the tool's own content blocks: JSON without its spaces, said once, with `isError` on the result itself. Numbers and key order are untouched. A client that parses the printed wrapper must read the blocks instead, so this is off by default. A tool called by its own name still returns its `structuredContent`.

## Search and starting servers

Backend tools show up in search once the gateway has started their servers and fetched their tool lists. That takes a moment after startup, so a search in the first seconds can come back empty for a backend that is still starting.

## Errors

A failed call comes back as a normal tool result whose payload has `"isError": true` and a message saying what went wrong. Read the payload, not only the outer result.

| You did | You get |
|---------|---------|
| Named a tool the backend does not have (`tidebook:no_such_tool`) | `isError: true`, "the backend does not list a tool named `no_such_tool`" |
| Named a server that is not configured (`nosuch:tool`) | `isError: true`, "Backend not found: nosuch", `_recovery.error_code: TOOL_NOT_FOUND` |
| Passed a bare tool name (`tide_table`) | JSON-RPC error `-32602`: the reference is missing its server prefix; use `server:tool_name` from `gateway_search` |
| Sent a query over 256 characters | JSON-RPC error `-32602`: 'query' is longer than 256 characters; shorten it (a glob like `file_*` needs only a few) |
| Called a backend whose server will not start | `isError: true`, a transport error such as "stdio backend ... exited before initialize (exit status: 3): missing_module, stderr matched \"Cannot find module\"", `_recovery.error_code: BACKEND_ERROR`, `_recovery.retry: true` |
| Called a tool `security.tool_policy` denies | HTTP 403 with JSON-RPC error `-32600`: "Tool '...' on server '...' is blocked by security policy" |

On a backend where each user has their own tool catalogue (identity propagation), a tool your
catalogue does not offer is answered as JSON-RPC error `-32601`, exactly as a name the gateway does
not know, rather than with the "does not list" text above.

A backend that fails does not take the gateway down: other backends keep answering.

## Tested

`tests/e2e_code_mode_journey.rs` runs this page against the built binary in CI: the two-tool listing, search, execute (with its `_trace_id`), a two-step chain, every error in the table with the fields shown, and `gateway_invoke` by name, including the policy refusal it shares with `gateway_execute`. `tests/e2e_code_mode_programs.rs` does the same for programs, kits and smaller answers.
