#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// Reads one MCP answer on stdin (plain JSON, or the event-stream form with
// `data:` lines) and exits 0 only if the reply with id <id> has a result, no
// error, isError not true, and lists a tool whose name is exactly <tool>.
// Usage: smoke-tools-list-has.js <id> <tool>
'use strict';
const [id, tool] = [Number(process.argv[2]), process.argv[3]];
let text = '';
process.stdin.on('data', (d) => { text += d; }).on('end', () => {
  const parse = (s) => { try { return JSON.parse(s); } catch { return undefined; } };
  const messages = /^\s*[{[]/.test(text) ? [parse(text)].flat()
    : text.split('\n').filter((l) => l.startsWith('data:')).map((l) => parse(l.slice(5).trim()));
  const reply = messages.find((m) => m && m.id === id);
  const why = !reply ? `no reply with id ${id}` : reply.error ? 'an error reply'
    : !reply.result ? 'no result' : reply.result.isError === true ? 'isError is true' : '';
  if (why) { console.error(`tools/list check: ${why}`); process.exit(1); }
  // The listing is the meta tool's value, as structured content or as the
  // JSON text of a content item.
  const values = [reply.result.structuredContent,
    ...(reply.result.content || []).filter((c) => c.type === 'text').map((c) => parse(c.text))];
  const names = values.flatMap((v) => (v && Array.isArray(v.tools) ? v.tools.map((t) => t && t.name) : []));
  if (!names.includes(tool)) { console.error(`tools/list check: no tool named '${tool}' (saw: ${names.join(', ') || 'none'})`); process.exit(1); }
});
