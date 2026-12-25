# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Put back what the review found wrong, under today's names: each row written for a finding must go red."""
import pathlib

FOUND = {
    "src/cache/limits.rs": [
        # Parallel stores do not see each other: the answer is counted only once room was found.
        ("        self.bytes.fetch_add(bytes, Ordering::Relaxed);\n        let fits = self.make_room();\n",
         "        let fits = self.make_room();\n        self.bytes.fetch_add(bytes, Ordering::Relaxed);\n"),
        # Room is made by key alone.
        ("self.evict_if(&key, |entry| entry.cached_at == stored)", "self.evict_if(&key, |entry| entry.cached_at >= stored)"),
        # The weight reads lengths, and nothing beside the answer.
        ("    bytes.next_multiple_of(16)\n", "    bytes\n"),
        ("items.capacity() * size_of", "items.len() * size_of"),
        (" + tenants + writes.weight()", " + (tenants + writes.weight()) / 1_000"),
    ],
    # What a store replaces stays counted.
    "src/cache.rs": [("            self.bytes.fetch_sub(replaced.bytes, Ordering::Relaxed);\n", "            drop(replaced);\n")],
}
for name, edits in FOUND.items():
    file = pathlib.Path(name)
    text = file.read_text()
    for new, old in edits:
        assert text.count(new) == 1, f"{name} holds {text.count(new)} times: {new}"
        text = text.replace(new, old)
    file.write_text(text)
    print("put back in", name)
