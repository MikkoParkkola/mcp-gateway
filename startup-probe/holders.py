"""Who holds the live heap: holders.py COLLAPSED. One line a stack, root first: "a;b;c BYTES"."""
import collections
import re
import sys

innermost, inclusive, foreign, total = (collections.Counter() for _ in range(4))
RUNTIME = re.compile(r"^(<?(alloc|core|std|hashbrown)::|__rust|__rdl|_?_?(malloc|calloc|realloc|posix_memalign|aligned_alloc)|<unresolved|0x)")
for line in open(sys.argv[1], errors="replace"):
    stack, _, size = line.rstrip().rpartition(" ")
    if not size.isdigit():
        continue
    size, frames = int(size), [f.strip() for f in stack.split(";")]
    total["bytes"] += size
    own = [f for f in frames if "mcp_gateway" in f]
    innermost[own[-1] if own else "(no gateway frame)"] += size
    for frame in set(own):
        inclusive[frame] += size
    outside = [f for f in frames if not RUNTIME.match(f)]
    foreign[outside[-1] if outside else "(runtime only)"] += size
print(f"HEAP live after the warm-up: {total['bytes'] / 2**20:.1f} MiB")
for title, table, most in (("INNERMOST", innermost, 45), ("INCLUSIVE", inclusive, 70), ("LIBRARY", foreign, 40)):
    for name, size in table.most_common(most):
        print(f"{title} {size / 2**20:7.2f} MiB {name[:230]}")
