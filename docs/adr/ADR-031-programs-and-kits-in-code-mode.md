# ADR-031: One program over many tool calls, and kits learned from past runs

- **Status**: Proposed, 2026-12-25. Needs the owner's decision before release.
- **Builds on**: ADR-015 (two-tool mode stays opt-in), ADR-025 (call contents are not kept)

## Context

A model that works through the gateway pays for each tool answer again on every later turn. Most routine work is loops, filters and sums over answers the model does not need to read. A small model also loses its way over many turns more often than a large one. Three things help: say each answer once, let one small program do the loop, and reuse a program that is known to be right.

## Decision

1. **Compact results** (`meta_mcp.compact_results`, off by default). A `gateway_invoke` or `gateway_execute` answer is the tool's own content blocks. JSON text loses the whitespace between its tokens and nothing else. A `structuredContent` that the text already says is dropped; one it does not say is added as text. A tool called by its own name keeps its `structuredContent`, because its schema promises it. Receipts are rebuilt from the delivered answer, in this shape as in the old one.
2. **Programs** (`code_mode.programs`, off by default). `gateway_execute` takes a `program`. No meta-tool is added: the list stays at two.
3. **The interpreter is our own**, a subset of Python in `crates/gateway-program`: safe Rust, `serde_json` and `indexmap`, no file, network, clock or environment access in the crate at all. Its only way out is a callback that asks for tool calls. Steps, wall time, memory, calls, source and output are limited.
4. **A program adds no rights.** Each call it makes goes back through `POST /mcp` as a new request with the outer request's own headers and identity. So access rules, the firewall, approvals, budgets, rate limits, receipts and the audit record apply to it by construction, not by a second list of checks. The outer call has its own record too.
5. **Approval pauses a program.** When a call asks a question, the program stops and the question is the answer. What the program had been told stays in memory, for its caller only, for ten minutes. The reply runs the program again over the same answers; a call that finished is not sent twice. A program is deterministic, so the second run makes the same calls; if it does not, it is refused.
6. **Kits** (`code_mode.kits_dir`). A kit is a YAML file: a tested program, its arguments, the tools it uses with a fingerprint of each schema, notes, and the evidence it was kept on. `gateway_search` shows a kit only to a caller who can see all of its tools. `gateway_execute` runs one by `kit` name, or from a `job` text that one kit's pattern matches as a whole, with no model at all. A kit is set aside when a tool it uses has another schema than the one it was tested on.
7. **Learning happens outside the gateway**, on runs the operator recorded on purpose (`benchmarks/routine_jobs/learn.py`). A kit is kept only if it succeeds on jobs it was not learned from. The gateway still keeps no call contents. Learning from live traffic would need a decision of its own: opt-in, private details removed, with a time limit.

## Alternatives

- **An existing interpreter.** The closest Python subset in Rust needs a newer compiler than this project, contains `unsafe`, and its authors advise a separate process for untrusted code. JavaScript and Starlark engines contain `unsafe` or have no memory limit. A C engine was not considered: the gateway sits on the trust path.
- **A sandboxed process or container per program.** Stronger isolation, but it needs a runtime on every host, starts slowly, and still needs the same way back in for tool calls.
- **Checking the inner calls in the program runner.** A second copy of the checks drifts from the first.
- **A new meta-tool.** Every listed tool costs every request.

## Consequences

- An inner call costs a full trip through the request path. That is the price of having one set of checks.
- Programs work on plain HTTP `tools/call` only. Stdio, background tasks, and gateways that require a signed nonce for each call refuse them with a clear message.
- A program that fails halfway leaves its finished calls in place; the answer names them. There is no undo.
- A caller's text can start a kit's writes with no model reading the answers. That is safe only because the pattern must match the whole text, and because the calls are the caller's own.
- The program tells the model less than a transcript would. An audit reads the inner calls' records, which are the same as for single calls.
- `gateway-program` must be published to crates.io before the gateway that depends on it.
