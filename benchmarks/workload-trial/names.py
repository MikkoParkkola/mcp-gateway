#!/usr/bin/env python3
"""The tables of names.sh: names.py <out> <rounds>, or names.py --self-test.
Throwaway, diagnostic. A sample stands for one period of its event, so the
tables add up to a count; "covered" compares that with perf stat's own count of
other passes over the same calls. A function inlined into another counts there."""
import collections
import json
import math
import re
import statistics as st
import sys

CALLS = 300
PERIOD = {"cycles": 200003, "instructions": 100003, "cache-misses": 2003}  # as in names.sh
ARMS = ("old", "new", "sys", "thp", "nothp")
SAMPLE = re.compile(r"^\s*(?:(\S+):\s+)?([0-9a-f]+)\s+(.*?)\s+\(([^()]*(?:\([^()]*\))?[^()]*)\)\s*$")
HEAP = re.compile(r"^(?:_?mi_\w+|(?:__libc_|__)?(?:malloc|free|calloc|realloc|memalign)(?:_\w+)?|_int_\w+"
                  r"|cfree|aligned_alloc|posix_memalign|_mid_memalign|tcache_\w+|unlink_chunk\S*|sysmalloc|systrim\S*"
                  r"|checked_request2size|arena_get\S*|(?:__rustc::)?__(?:rust|rdl|rg)_(?:alloc|dealloc|realloc)\w*)$")


def clean(symbol):
    symbol = re.sub(r"::h[0-9a-f]{16}$", "", symbol)
    return re.sub(r"\[[0-9a-f]{8,}\]", "", symbol)


def path(symbol):
    """The path a function is defined under: `<a::B as c::D>::e` is under a::B."""
    found = re.match(r"[<&*(\[]*(?:(?:const|mut|dyn|impl) )*([A-Za-z_]\w*(?:::[A-Za-z_]\w*)*)", symbol)
    return found.group(1).split("::") if found else [symbol]


def is_heap(symbol):
    return bool(HEAP.match(re.sub(r"@.*$", "", symbol)))


def group(symbol, dso):
    """Our module (two levels), or the dependency's crate, or the C library."""
    if symbol == "[unknown]":
        return "not named"
    if is_heap(symbol):
        return "malloc and free"
    parts = path(symbol)
    if "::" not in symbol:
        return "C library" if "libc" in dso else "other C or assembly"
    if parts[0] != "mcp_gateway":
        return "crate " + parts[0]
    modules = [p for p in parts[1:-1] if not p[0].isupper()][:2]
    return "src/" + "/".join(modules)


def samples(file):
    with open(file, errors="replace") as f:
        for text in f:
            found = SAMPLE.match(text)
            if found and found.group(1):
                yield re.match(r"[a-z-]+", found.group(1)).group(0), clean(found.group(3)), found.group(4)


def rounds_of(out, arm, rounds, key):
    """{event: {key: [count per call, one number a round]}}"""
    table = {event: collections.defaultdict(lambda: [0.0] * rounds) for event in PERIOD}
    for i in range(1, rounds + 1):
        for event, symbol, dso in samples(f"{out}/{arm}.rec.{i}.txt"):
            table[event][key(symbol, dso)][i - 1] += PERIOD[event] / CALLS
    return table


def counted(out, arm, kind, rounds):
    """{event: [count of each pass]} from perf stat."""
    totals = collections.defaultdict(list)
    for i in range(1, rounds + 1):
        with open(f"{out}/{arm}.{kind}.{i}") as f:
            for part in (line.split(";") for line in f if line.count(";") > 3):
                if not part[0].isdigit():
                    sys.exit(f"void: {arm} {kind} {i}: {part[2]} was {part[0]}")
                totals[part[2]].append(int(part[0]))
    return totals


def table(title, event, rows, total):
    print(f"\n== {title}, {event}:u a call (± is twice the standard error over rounds)")
    for name, value, error in rows:
        print(f"{value:+12.0f} ±{error:8.0f} {value / total:7.1%}  {name[:190]}")


def largest(values, limit):
    rows = [(name, st.fmean(v), 2 * st.stdev(v) / math.sqrt(len(v))) for name, v in values.items()]
    return sorted(rows, key=lambda r: -r[1])[:limit]


def differences(a, b, rounds, limit):
    """b minus a, the largest rises and falls."""
    rows, none = [], [0.0] * rounds
    for name in set(a) | set(b):
        x, y = a.get(name, none), b.get(name, none)
        error = 2 * math.sqrt((st.variance(x) + st.variance(y)) / rounds)
        rows.append((name, st.fmean(y) - st.fmean(x), error))
    return sorted(rows, key=lambda r: -abs(r[1]))[:limit]


def elapsed(out, rounds):
    wall, bare = {}, {}
    for arm, kind in [(a, k) for a in ARMS for k in ("bare", "stat", "rec")] + [
            (a, k) for a in ("oldfp", "newfp") for k in ("bare", "chain")]:
        runs = [json.load(open(f"{out}/{arm}.{kind}.{i}.json"))["wall_ms_median"] for i in range(1, rounds + 1)]
        wall[arm, kind] = st.median(runs)
        if kind == "bare":
            bare[arm] = runs
        print(f"ELAPSED {arm:6} {kind:6} {st.median(runs):.4f} ms a call [{min(runs):.4f}..{max(runs):.4f}]")
    for a, b in (("old", "new"), ("old", "sys"), ("new", "sys"), ("new", "thp"), ("new", "nothp"), ("old", "nothp")):
        gap = [y - x for x, y in zip(bare[a], bare[b])]
        print(f"PAIRED {b} minus {a}: {st.fmean(gap):+.4f} ms a call, ±{2 * st.stdev(gap) / math.sqrt(rounds):.4f} (two standard errors)")
    for arm in ARMS:
        pages = collections.defaultdict(list)
        for i in range(1, rounds + 1):
            with open(f"{out}/{arm}.bare.{i}.pages") as f:
                for name, value in (text.split(":") for text in f):
                    pages[name].append(int(value.split()[0]))
        print(f"PAGES {arm}: " + ", ".join(f"{name} {st.median(v):.0f}" for name, v in pages.items()) + " (sizes in KiB)")
    for arm in ("old", "new"):
        cost = wall[arm + "fp", "bare"] / wall[arm, "bare"] - 1
        print(f"FRAME POINTERS {arm}: {cost:+.1%} elapsed; call chains {'usable' if abs(cost) <= 0.03 else 'NOT usable, over 3 %'}")


def callers(out, arm, rounds):
    """Allocator cycles by the nearest function of ours that asked, from chains."""
    asked, seen, whole = collections.Counter(), 0, 0
    for i in range(1, rounds + 1):
        with open(f"{out}/{arm}.chain.{i}.txt", errors="replace") as f:
            for block in f.read().split("\n\n"):
                chain = [clean(m.group(3)) for m in map(SAMPLE.match, block.splitlines()) if m]
                whole += bool(chain)
                if not chain or not is_heap(chain[0]):
                    continue
                seen += 1
                ours = next((s for s in chain if path(s)[0] == "mcp_gateway"), "no function of ours in the chain")
                asked[ours] += 1
    unit = PERIOD["cycles"] / CALLS / rounds
    print(f"\n== who asks for malloc and free, {arm}: {seen * unit:.0f} of {whole * unit:.0f} cycles:u a call")
    for name, n in asked.most_common(25):
        print(f"{n * unit:12.0f} {n / max(seen, 1):7.1%} n={n:<6} {name[:190]}")


def main(out, rounds):
    elapsed(out, rounds)
    count = {arm: counted(out, arm, "stat", rounds) for arm in ARMS}
    idle = {arm: counted(out, arm, "idle", 7) for arm in ARMS}
    for event in count["old"]:
        for arm in ARMS:
            v = [n / CALLS for n in count[arm][event]]
            still = st.median(idle[arm][event]) / 2
            print(f"COUNTER {arm} {event:16} {st.median(v):10.0f} a call [{min(v):.0f}..{max(v):.0f}]; without calls "
                  f"{still:.0f} a second, so four idle seconds over 300 calls add {still * 4 / CALLS:.0f}")
    names = {arm: rounds_of(out, arm, rounds, lambda s, d: s) for arm in ARMS}
    groups = {arm: rounds_of(out, arm, rounds, group) for arm in ARMS}
    for event in PERIOD:
        total = {arm: st.fmean(count[arm][event + ":u"]) / CALLS for arm in ARMS}
        for arm in ARMS:
            everything = sum(st.fmean(v) for v in groups[arm][event].values())
            unnamed = st.fmean(groups[arm][event].get("not named", [0.0]))
            share = (everything - unnamed) / total[arm]
            print(f"\nCOVERED {arm} {event}:u: named {everything - unnamed:.0f} of {total[arm]:.0f} counted, {share:.1%}"
                  f"{'' if share >= 0.9 else ' UNDER 90 %, void'}; not named {unnamed:.0f}")
        for arm in ARMS:
            table(f"{arm} by module and crate", event, largest(groups[arm][event], 40), total[arm])
        for a, b in (("old", "new"), ("old", "sys"), ("new", "sys"), ("new", "thp"), ("new", "nothp")):
            table(f"{b} minus {a} by module and crate", event, differences(groups[a][event], groups[b][event], rounds, 40), total[a])
        for arm in ARMS:
            table(f"{arm} by function", event, largest(names[arm][event], 40), total[arm])
        for a, b in (("old", "new"), ("new", "sys"), ("new", "thp"), ("new", "nothp")):
            table(f"{b} minus {a} by function", event, differences(names[a][event], names[b][event], rounds, 40), total[a])
    for arm in ("oldfp", "newfp"):
        callers(out, arm, rounds)


def self_test():
    line = " cycles/period=200003/u:      aaaadf12 <mcp_gateway::gateway::router::State as core::clone::Clone>::clone (/x/mcp-gateway)"
    found = SAMPLE.match(line)
    assert found.group(1) == "cycles/period=200003/u" and found.group(4) == "/x/mcp-gateway", found
    assert group(found.group(3), found.group(4)) == "src/gateway/router"
    plain = SAMPLE.match("\t    ffff9 _int_malloc (/usr/lib/aarch64-linux-gnu/libc.so.6)")
    assert plain.group(1) is None and group(plain.group(3), plain.group(4)) == "malloc and free"
    assert SAMPLE.match(" cache-misses/period=2003/u:  12 [unknown] ([unknown])").group(3) == "[unknown]"
    assert clean("mcp_gateway::a::f::h0123456789abcdef") == "mcp_gateway::a::f"
    for symbol, dso, want in (
            ("mcp_gateway::jsonrpc::parse", "x", "src/jsonrpc"),
            ("mcp_gateway::gateway::router::handlers::go::{closure#0}", "x", "src/gateway/router"),
            ("serde_json::de::from_str::<mcp_gateway::A>", "x", "crate serde_json"),
            ("mi_free", "x", "malloc and free"), ("__rust_alloc", "x", "malloc and free"),
            ("__libc_malloc@@GLIBC_2.17", "libc.so.6", "malloc and free"),
            ("__memcpy_generic", "libc.so.6", "C library"), ("[unknown]", "x", "not named"),
            ("sha256_block_data_order", "x", "other C or assembly")):
        assert group(symbol, dso) == want, (symbol, group(symbol, dso))
    print("ok")


if __name__ == "__main__":
    self_test() if sys.argv[1] == "--self-test" else main(sys.argv[1], int(sys.argv[2]))
