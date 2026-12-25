# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Put the old behaviour back under the new names, so the new rows compile and must fail."""
import pathlib

EDITS = [
    # No sweep: expired answers wait for a caller.
    ("src/gateway/server/background.rs", "            meta_mcp.drop_expired_answers();\n", ""),
    # No limit in bytes.
    ("src/cache/limits.rs", "            || self.bytes.load(Ordering::Relaxed).saturating_add(incoming) > self.max_bytes\n", ""),
    ("src/cache.rs", "if bytes > self.max_bytes {", "if false {"),
    # One entry at a time, not an eighth.
    ("src/cache/limits.rs", "max => max - (max / 8).max(1),", "max => max - 1,"),
    ("src/cache/limits.rs", "if left <= keep_entries && bytes.saturating_add(incoming) <= keep_bytes {",
     "if left <= keep_entries && (keep_bytes > 0 || bytes > 0) {"),
]
for path, old, new in EDITS:
    file = pathlib.Path(path)
    text = file.read_text()
    assert text.count(old) == 1, (path, old, text.count(old))
    file.write_text(text.replace(old, new))
    print("changed", path)
