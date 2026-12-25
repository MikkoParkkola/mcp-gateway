#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""The module graph of the one large crate, read from its source, and the cheapest places to cut it.

Walks the module tree from src/lib.rs the way rustc does (`mod x;`, `#[path]`, inline modules), and resolves every
`crate::`, `mcp_gateway::`, `super::` and `self::` path, `use` groups included, to the module it names. Product and
test code are counted apart: a reference under `#[cfg(test)]`, a `tpK` part cfg or `#[test]` is a test reference.
Reads source text only and builds nothing, so it can be re-run on any newer commit in a few seconds.

    crate_graph.py loops [--depth N]        the dependency loops, largest first
    crate_graph.py leaves [--max N]         modules that can leave now: everything they need leaves with them
    crate_graph.py cuts [--depth N]         the cheapest cuts of the largest loop, by a parametric minimum cut
    crate_graph.py edges FROM TO            every reference from module FROM to module TO, with file and line
    crate_graph.py json [--depth N]         the whole graph, for another script

A cut puts a set of modules in lower crates. Every reference from that set to a module outside it must be turned
round first (a trait, a moved type, a callback), so the cost of a cut is the number of such references in product
code, and its worth is the product and test lines that leave the large crate. For a price per 1,000 lines the best
set is a minimum cut (project selection), found exactly; raising the price step by step lists the best cuts from the
smallest to the largest.
"""
from __future__ import annotations

import argparse
import collections
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CRATE_NAMES = ("crate", "mcp_gateway")

TOKEN = re.compile(
    r"""(?P<skip>\s+|//[^\n]*)
      | (?P<block>/\*)
      | (?P<raw>(?:b|c)?r(?P<hash>\#*)")
      | (?P<str>(?:b|c)?"(?:[^"\\]|\\.)*")
      | (?P<char>b?'(?:[^'\\]|\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.))')
      | (?P<life>'[A-Za-z_]\w*)
      | (?P<ident>(?:r\#)?[A-Za-z_]\w*)
      | (?P<num>\d[\w.]*)
      | (?P<op>::|[^\w\s])""",
    re.X | re.S,
)


def lex(text: str) -> list[tuple[str, str, int]]:
    """(kind, text, line) for every token; comments dropped, string bodies kept only as literals."""
    out = []
    i, line = 0, 1
    while i < len(text):
        m = TOKEN.match(text, i)
        if not m:
            i += 1
            continue
        kind = m.lastgroup if m.lastgroup != "hash" else "raw"
        end = m.end()
        if m.group("block"):
            depth, j = 1, end
            while depth and j < len(text):
                if text.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif text.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            end, kind = j, "skip"
        elif m.group("raw"):
            close = text.find('"' + m.group("hash"), end)
            end = len(text) if close < 0 else close + 1 + len(m.group("hash"))
            kind = "str"
        if kind != "skip":
            out.append((kind, text[i:end], line))
        line += text.count("\n", i, end)
        i = end
    return out


@dataclass
class Module:
    path: tuple[str, ...]
    file: str
    test: bool
    lines: int = 0


@dataclass
class Ref:
    source: tuple[str, ...]
    target: tuple[str, ...]  # the full path named, items included
    file: str
    line: int
    test: bool


@dataclass
class Crate:
    root: Path
    modules: dict[tuple[str, ...], Module] = field(default_factory=dict)
    refs: list[Ref] = field(default_factory=list)
    files: dict[str, bool] = field(default_factory=dict)  # file -> is test code
    size: dict[str, int] = field(default_factory=dict)
    owner: dict[str, tuple[str, ...]] = field(default_factory=dict)  # file -> the module it holds
    missing: list[str] = field(default_factory=list)


def is_test_attr(tokens: list[str]) -> bool:
    """An attribute that keeps its item out of the product build."""
    text = "".join(tokens)
    if text in ("test", "tokio::test") or text.startswith("tokio::test("):
        return True
    if not text.startswith("cfg("):
        return False
    inner = text[4:-1]
    terms = [inner]
    if inner.startswith("all("):  # only the terms every build must meet; a term inside any() or not() proves nothing
        terms, depth, word = [], 0, ""
        for ch in inner[4:-1] + ",":
            depth += (ch == "(") - (ch == ")")
            if ch == "," and depth == 0:
                terms.append(word)
                word = ""
            else:
                word += ch
    return any(re.fullmatch(r"test|tp\d+|kani|doctest", t) for t in terms)


def _use_tree(tokens: list, i: int, prefix: list[str], out: list) -> int:
    """Expand one use tree from tokens[i]; append (path, alias, line); return the index after it."""
    path = list(prefix)
    while i < len(tokens):
        kind, text, line = tokens[i]
        if text == "{":
            i += 1
            while i < len(tokens) and tokens[i][1] != "}":
                i = _use_tree(tokens, i, path, out)
                if i < len(tokens) and tokens[i][1] == ",":
                    i += 1
            return i + 1
        if text == "::":
            i += 1
            continue
        if kind == "ident" and text != "as" or text == "*":
            if text == "self" and path:
                pass  # `a::{self}` names a itself
            else:
                path.append(text)
            i += 1
            if i < len(tokens) and tokens[i][1] == "::":
                continue
            alias = path[-1] if path else ""
            if i + 1 < len(tokens) and tokens[i][1] == "as":
                alias = tokens[i + 1][1]
                i += 2
            out.append((path, alias, line))
            return i
        return i + 1
    return i


class Walker:
    def __init__(self, root: Path, lib: str = "src/lib.rs", names: tuple[str, ...] = CRATE_NAMES) -> None:
        self.crate = Crate(root)
        self.names = names
        self.uses: list[tuple[tuple[str, ...], list[str], str]] = []
        self.raw: list[tuple[tuple[str, ...], list[str], str, int, bool]] = []
        self.file(root / lib, (), False, (root / lib).parent)

    def absolute(self, module: tuple[str, ...], path: list[str]) -> list[str] | None:
        if not path:
            return None
        if path[0] in self.names:
            return path[1:]
        if path[0] == "self":
            return [*module, *path[1:]]
        if path[0] == "super":
            base = list(module)
            i = 0
            while i < len(path) and path[i] == "super":
                if not base:
                    return None
                base.pop()
                i += 1
            return [*base, *path[i:]]
        return None

    def file(self, path: Path, module: tuple[str, ...], test: bool, child_dir: Path) -> None:
        rel = str(path.relative_to(self.crate.root))
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            self.crate.missing.append(rel)
            return
        self.crate.files[rel] = test and self.crate.files.get(rel, True)
        self.crate.owner.setdefault(rel, module)
        self.crate.size[rel] = sum(1 for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("//"))
        self.crate.modules.setdefault(module, Module(module, rel, test))
        self.body(lex(text), module, test, path, child_dir, rel)

    def body(self, toks: list, module: tuple[str, ...], test: bool, path: Path, child_dir: Path, rel: str) -> None:
        # stack entries: (module, test, child_dir) to restore at the closing brace.
        stack: list[tuple[tuple[str, ...], bool, Path]] = []
        attrs: list[list[str]] = []
        pending = False  # the item being read is test-only
        i, n = 0, len(toks)
        while i < n:
            kind, text, line = toks[i]
            if text == "#" and i + 1 < n and toks[i + 1][1] in ("[", "!"):
                inner = toks[i + 1][1] == "!"
                j = i + (2 if inner else 1)
                if j < n and toks[j][1] == "[":
                    depth, k, body = 0, j, []
                    while k < n:
                        if toks[k][1] == "[":
                            depth += 1
                        elif toks[k][1] == "]":
                            depth -= 1
                            if depth == 0:
                                break
                        if k > j:
                            body.append(toks[k][1])
                        k += 1
                    if is_test_attr(body):
                        if inner:
                            test = True
                        else:
                            pending = True
                    if not inner:
                        attrs.append(body)
                    i = k + 1
                    continue
            if kind == "ident" and text == "mod" and i + 2 < n and toks[i + 1][0] == "ident" \
                    and toks[i + 2][1] in (";", "{"):
                name = toks[i + 1][1]
                child = (*module, name)
                child_test = test or pending
                if toks[i + 2][1] == ";":
                    self.child(attrs, name, child, child_test, path, child_dir)
                    pending, attrs = False, []
                else:
                    self.crate.modules.setdefault(child, Module(child, rel, child_test))
                    stack.append((module, test, child_dir))
                    module, test, child_dir = child, child_test, child_dir / name
                    pending, attrs = False, []
                i += 3
                continue
            if kind == "ident" and text == "use":
                j = i + 1
                while j < n and toks[j][1] != ";":
                    j += 1
                found: list = []
                start = i + 1 + (toks[i + 1][1] == "::")
                _use_tree(toks[start:j], 0, [], found)
                for p, alias, at in found:
                    self.uses.append((module, p, alias))
                    self.raw.append((module, p, rel, at, test or pending))
                pending, attrs = False, []
                i = j + 1
                continue
            if kind == "ident" and text in (*self.names, "super", "self") and i + 1 < n and toks[i + 1][1] == "::":
                p = [text]
                j = i + 1
                while j + 1 < n and toks[j][1] == "::" and toks[j + 1][0] == "ident":
                    p.append(toks[j + 1][1])
                    j += 2
                self.raw.append((module, p, rel, line, test or pending))
                i = j
                continue
            if text == "{":
                stack.append((module, test, child_dir))
                test = test or pending
                pending, attrs = False, []
            elif text == "}":
                if stack:
                    module, test, child_dir = stack.pop()
                pending, attrs = False, []
            elif text in (";", ","):
                pending, attrs = False, []
            i += 1

    def child(self, attrs: list[list[str]], name: str, module: tuple[str, ...], test: bool, parent: Path,
              child_dir: Path) -> None:
        paths = [a[2].strip('"') for a in attrs if len(a) == 3 and a[:2] == ["path", "="]]
        bare = name.removeprefix("r#")
        if paths:
            base = parent.parent
            target = (base / paths[0]).resolve()
            self.file(target, module, test, target.parent if target.name == "mod.rs" else target.with_suffix(""))
            return
        flat, nested = child_dir / f"{bare}.rs", child_dir / bare / "mod.rs"
        target = flat if flat.exists() else nested
        self.file(target, module, test, child_dir / bare)

    def finish(self) -> Crate:
        # `crate::Error` is `pub use error::Error` at the root: a reference to it is a reference to `error`.
        reexport = {}
        for module, path, alias in self.uses:
            target = self.absolute(module, path) or path
            if module == () and tuple(target[:1]) in self.crate.modules:
                reexport[alias] = target
        for module, p, rel, line, test in self.raw:
            target = self.absolute(module, p)
            if target and len(target) and (target[0],) not in self.crate.modules and target[0] in reexport:
                target = [*reexport[target[0]], *target[1:]]
            if target:
                self.crate.refs.append(Ref(module, tuple(target), rel, line, test))
        return self.crate


def load(root: Path = ROOT, lib: str = "src/lib.rs") -> Crate:
    return Walker(root, lib).finish()


# ---- the graph at a depth ----------------------------------------------------------------------------------------

@dataclass
class Graph:
    nodes: dict[str, dict]  # name -> {"product": lines, "test": lines}
    product: dict[tuple[str, str], int]
    test: dict[tuple[str, str], int]


def node_of(crate: Crate, path: tuple[str, ...], depth: int) -> str:
    """The graph node a path falls in: its longest module prefix, at most `depth` long; "(root)" for the crate root."""
    best: tuple[str, ...] = ()
    for k in range(min(len(path), depth), 0, -1):
        if path[:k] in crate.modules:
            best = path[:k]
            break
    return "::".join(best) or "(root)"


def graph(crate: Crate, depth: int = 1) -> Graph:
    nodes: dict[str, dict] = collections.defaultdict(lambda: {"product": 0, "test": 0})
    for path in crate.modules:
        nodes[node_of(crate, path, depth)]
    for rel, size in crate.size.items():
        nodes[node_of(crate, crate.owner[rel], depth)]["test" if crate.files[rel] else "product"] += size
    product: dict[tuple[str, str], int] = collections.Counter()
    test: dict[tuple[str, str], int] = collections.Counter()
    for r in crate.refs:
        a, b = node_of(crate, r.source, depth), node_of(crate, r.target, depth)
        if a != b:
            (test if r.test else product)[(a, b)] += 1
    return Graph(dict(nodes), dict(product), dict(test))


def components(nodes: list[str], edges: dict[tuple[str, str], int]) -> list[list[str]]:
    """Strongly connected components (Tarjan, iterative), largest first."""
    out_edges = collections.defaultdict(list)
    for a, b in edges:
        out_edges[a].append(b)
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    stack: list[str] = []
    on: set[str] = set()
    result = []
    for start in nodes:
        if start in index:
            continue
        work = [(start, iter(out_edges[start]))]
        index[start] = low[start] = len(index)
        stack.append(start)
        on.add(start)
        while work:
            v, it = work[-1]
            for w in it:
                if w not in index:
                    index[w] = low[w] = len(index)
                    stack.append(w)
                    on.add(w)
                    work.append((w, iter(out_edges[w])))
                    break
                if w in on:
                    low[v] = min(low[v], index[w])
            else:
                work.pop()
                if work:
                    low[work[-1][0]] = min(low[work[-1][0]], low[v])
                if low[v] == index[v]:
                    comp = []
                    while True:
                        w = stack.pop()
                        on.discard(w)
                        comp.append(w)
                        if w == v:
                            break
                    result.append(sorted(comp))
    return sorted(result, key=lambda c: (-len(c), c))


def closure(start: set[str], edges: dict[tuple[str, str], int]) -> set[str]:
    out_edges = collections.defaultdict(set)
    for a, b in edges:
        out_edges[a].add(b)
    seen, todo = set(start), list(start)
    while todo:
        for w in out_edges[todo.pop()]:
            if w not in seen:
                seen.add(w)
                todo.append(w)
    return seen


# ---- cheapest cuts -----------------------------------------------------------------------------------------------

def min_cut(nodes: list[str], cap: dict[tuple[str, str], float], s: str, t: str) -> set[str]:
    """The source side of a minimum s-t cut (Dinic)."""
    adj: dict[str, list[int]] = collections.defaultdict(list)
    to: list[str] = []
    room: list[float] = []
    for (a, b), c in cap.items():
        adj[a].append(len(to))
        to.append(b)
        room.append(c)
        adj[b].append(len(to))
        to.append(a)
        room.append(0.0)
    while True:
        level = {s: 0}
        queue = [s]
        for v in queue:
            for e in adj[v]:
                if room[e] > 1e-9 and to[e] not in level:
                    level[to[e]] = level[v] + 1
                    queue.append(to[e])
        if t not in level:
            return set(level)
        it = {v: 0 for v in level}

        def push(v: str, flow: float) -> float:
            if v == t:
                return flow
            while it[v] < len(adj[v]):
                e = adj[v][it[v]]
                if room[e] > 1e-9 and level.get(to[e], -1) == level[v] + 1:
                    got = push(to[e], min(flow, room[e]))
                    if got > 0:
                        room[e] -= got
                        room[e ^ 1] += got
                        return got
                it[v] += 1
            return 0.0

        while push(s, float("inf")) > 0:
            pass


def cheapest_cuts(g: Graph, pin: set[str], prices: list[float]) -> list[dict]:
    """For each price (references worth paying per 1,000 lines moved), the best set of modules to move below the
    rest. `pin` modules (the crate root and the top of the product) always stay."""
    out, seen = [], set()
    for price in prices:
        cap: dict[tuple[str, str], float] = {}
        for name, size in g.nodes.items():
            if name in pin:
                cap[(name, "<t>")] = float("inf")
            else:
                cap[("<s>", name)] = price * (size["product"] + size["test"]) / 1000
        for (a, b), refs in g.product.items():
            cap[(a, b)] = cap.get((a, b), 0.0) + refs
        side = min_cut(list(g.nodes), cap, "<s>", "<t>") - {"<s>"}
        key = frozenset(side)
        if not side or key in seen:
            continue
        seen.add(key)
        crossing = {e: n for e, n in g.product.items() if e[0] in side and e[1] not in side}
        out.append({
            "price": price, "modules": sorted(side), "references": sum(crossing.values()),
            "product": sum(g.nodes[m]["product"] for m in side), "test": sum(g.nodes[m]["test"] for m in side),
            "crossing": sorted(((n, a, b) for (a, b), n in crossing.items()), reverse=True),
        })
    return out


def leaves(g: Graph, limit: int) -> list[dict]:
    """Modules whose product closure stays small: each can leave with everything it needs, no reference turned."""
    rows = []
    for name in g.nodes:
        if name == "(root)":
            continue
        need = closure({name}, g.product)
        if "(root)" in need or len(need) > limit:
            continue
        outside = collections.Counter()
        for (a, b), n in g.test.items():
            if a in need and b not in need:
                outside[b] += n
        rows.append({"module": name, "needs": sorted(need - {name}),
                     "product": sum(g.nodes[m]["product"] for m in need),
                     "test": sum(g.nodes[m]["test"] for m in need), "test_refs_out": dict(outside.most_common())})
    return sorted(rows, key=lambda r: -(r["product"] + r["test"]))


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=("loops", "leaves", "cuts", "edges", "json"))
    ap.add_argument("names", nargs="*")
    ap.add_argument("--depth", type=int, default=1)
    ap.add_argument("--max", type=int, default=12)
    ap.add_argument("--root", type=Path, default=ROOT)
    args = ap.parse_args(argv[1:])
    crate = load(args.root)
    if crate.missing:
        print(f"crate_graph: {len(crate.missing)} module files not found: {crate.missing[:5]}", file=sys.stderr)
    g = graph(crate, args.depth)
    total = sum(s["product"] + s["test"] for s in g.nodes.values())
    if args.command == "json":
        json.dump({"nodes": g.nodes, "product": [[a, b, n] for (a, b), n in sorted(g.product.items())],
                   "test": [[a, b, n] for (a, b), n in sorted(g.test.items())]}, sys.stdout, indent=1)
        print()
    elif args.command == "loops":
        for comp in components(sorted(g.nodes), g.product):
            if len(comp) < 2:
                break
            product = sum(g.nodes[m]["product"] for m in comp)
            print(f"{len(comp)} modules, {product} product lines "
                  f"({100 * product / max(1, sum(s['product'] for s in g.nodes.values())):.0f}%): {' '.join(comp)}")
    elif args.command == "leaves":
        for r in leaves(g, args.max):
            print(f"{r['module']:32} product {r['product']:6} test {r['test']:6}  needs {','.join(r['needs']) or '-'}"
                  f"  test-only refs {r['test_refs_out'] or '-'}")
    elif args.command == "cuts":
        pin = {"(root)", "gateway", "commands", "cli"} | {n for n in g.nodes if n.split("::")[0] in ("commands", "cli")}
        for cut in cheapest_cuts(g, pin, [0.05, 0.1, 0.2, 0.3, 0.5, 0.75, 1, 1.5, 2, 3, 4, 6, 8, 12, 16, 24]):
            moved = cut["product"] + cut["test"]
            print(f"\nprice {cut['price']}: {len(cut['modules'])} modules, {moved} lines ({100 * moved / total:.0f}% of "
                  f"the crate), {cut['references']} references to turn round")
            print("  " + " ".join(cut["modules"]))
            for n, a, b in cut["crossing"][:12]:
                print(f"  {n:5}  {a} -> {b}")
    else:
        a, b = args.names
        for r in crate.refs:
            if node_of(crate, r.source, args.depth) == a and node_of(crate, r.target, args.depth) == b:
                print(f"{r.file}:{r.line}: {'::'.join(r.target)}{'  (test)' if r.test else ''}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
