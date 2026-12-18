#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Zero-unclassified check for docs/design/surface-4.0.md (MIK-8044).

Extracts every item on four user-facing surfaces from the source and fails
when one is missing from the inventory, carries no valid class, or when the
inventory lists an item the code no longer has.

Surfaces: config (gateway.yaml keys), env (MCP_GATEWAY_* variables),
routes (HTTP listener paths), lib (crate-root public items in src/lib.rs).
Every public item below the crate root is held in docs/design/public-api.txt,
and any difference from the code fails. To accept an intended API change, run
`--write-public-api` and commit the file in the same PR. The snapshot is a
lexical change detector for this repository, not a Rust parser; on 2026-12-08
it differed from the previous matcher's list by one line (r#override). Limits
that stand: names only, no signatures; an out-of-line module inside an inline
module is looked up without the inline module's directory; `extern` blocks
and macro input are not told apart from module scope; a multiline
`cfg(test)` can be misread; an explicit re-export plus an overlapping glob
list one binding twice; one module declared with several `#[path]` variants
is read once; `pub use{..}` with no space, spaces around `::`, an alias of a
module alias, and `super::` globs or module re-exports are not followed; a
glob or alias cycle that leads back to a module under a different path (an
alias) is cut there, so items reachable only along that path are missed;
`extract_lib` and the snapshot read use-trees separately.

cli (subcommands and flags): membership is tests/cli_surface_inventory.rs
only, which walks clap's built Command; this script has no cli extractor.
Row format is unchanged for all tables, cli included: class, reason,
migration, one row per item, and a defined-at path under src/cli/.

Usage:
  check_surface_inventory.py            check the doc, exit 1 on any gap
  check_surface_inventory.py --list S   print extracted items of surface S
  check_surface_inventory.py --write-public-api   rewrite docs/design/public-api.txt from the code
  check_surface_inventory.py --fix-citations REF   move each cli row's cited line after a code change,
                                                   by the diff from git ref REF; lists rows it cannot move
"""

from __future__ import annotations

import argparse
import difflib
import importlib.util
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
# The one shared test-only judgement (MIK-9387.TCFG.2).
_spec = importlib.util.spec_from_file_location("check_orphan_test_modules", ROOT / "scripts/dev/check-orphan-test-modules.py")
_orphan = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_orphan)
CFG_RE = re.compile(r"#\[cfg\(([^\]]*)\)\]")


def test_gated(attrs: str) -> bool:
    """Whether an attribute run carries a `#[cfg(..)]` that compiles only under test."""
    return any(_orphan.cfg_is_test(m.group(1)) for m in CFG_RE.finditer(attrs))
DOC = ROOT / "docs/design/surface-4.0.md"
# A route row cites this file by its `owned_routes!` constant, `file:NAME`.
ROUTES_FILE = "src/gateway/routes.rs"
CLASSES = {"KEEP", "AUTO", "INTERNAL", "REMOVE"}
SURFACES = ("config", "cli", "env", "routes", "lib")


def rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def is_test_path(path: Path) -> bool:
    """Test-only sources never define user surface."""
    s = rel(path)
    name = path.name
    return (
        "/tests/" in s
        or re.search(r"_tests?/", s) is not None
        or name.endswith("_tests.rs")
        or name in {"tests.rs", "test_support.rs"}
        or "fixture" in name
        or name.startswith("test_")
    )


def src_files() -> list[Path]:
    return sorted(p for p in SRC.rglob("*.rs") if not is_test_path(p))


def scan(text: str) -> tuple[str, str]:
    """Return (code, mask), both the length of `text`.

    `code` blanks comments; `mask` also blanks string and char literal
    contents, so brace matching and splitting never see a `{` or `,` inside
    a literal. Newlines survive in both, keeping line numbers.
    """
    code, mask = list(text), list(text)
    i, n = 0, len(text)

    def blank(a: int, b: int, both: bool) -> None:
        for k in range(a, b):
            if text[k] != "\n":
                mask[k] = " "
                if both:
                    code[k] = " "

    while i < n:
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            blank(i, j, True)
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            blank(i, j, True)
            i = j
        elif (rm := re.match(r'(b?r)(#*)"', text[i : i + 12])) and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            close = '"' + rm.group(2)
            j = text.find(close, i + rm.end())
            j = n if j < 0 else j + len(close)
            blank(i + rm.end(), j - len(close), False)
            i = j
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            blank(i + 1, j, False)
            i = j + 1
        elif c == "'" and (cm := re.match(r"'(\\.[^']*|[^'\\])'", text[i : i + 12])):
            blank(i + 1, i + cm.end() - 1, False)
            i += cm.end()
        else:
            i += 1
    return "".join(code), "".join(mask)


def matching_brace(mask: str, open_idx: int) -> int:
    """Index of the bracket closing the one at `open_idx`."""
    depth = 0
    for i in range(open_idx, len(mask)):
        c = mask[i]
        if c in "{([":
            depth += 1
        elif c in "})]":
            depth -= 1
            if depth == 0:
                return i
    raise ValueError("unbalanced brackets")


def prod_scan(path: Path) -> tuple[str, str]:
    """`scan` of a file with every `#[cfg(test)]`-gated inline module blanked."""
    return prod_scan_text(path.read_text(encoding="utf-8"))


def prod_scan_text(text: str) -> tuple[str, str]:
    """`prod_scan` of source text already in hand."""
    code, mask = scan(text)
    for m in reversed(list(re.finditer(r"((?:#\[[^\]]*\]\s*)+)(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{", mask))):
        if not test_gated(m.group(1)):
            continue
        end = matching_brace(mask, m.end() - 1)
        blank = re.sub(r"[^\n]", " ", code[m.start() : end + 1])
        code = code[: m.start()] + blank + code[end + 1 :]
        mask = mask[: m.start()] + blank + mask[end + 1 :]
    return code, mask


def split_top(code: str, mask: str, sep: str = ",") -> list[tuple[int, str]]:
    """Split `code` on `sep` outside brackets; returns (offset, piece) pairs."""
    parts, depth, start = [], 0, 0
    for i, c in enumerate(mask):
        if c in "<([{":
            depth += 1
        elif c in ">)]}" and not (c == ">" and i and mask[i - 1] == "-"):
            depth -= 1
        if c == sep and depth == 0:
            parts.append((start, code[start:i]))
            start = i + 1
    if code[start:].strip():
        parts.append((start, code[start:]))
    return parts


def line_of(text: str, idx: int) -> int:
    return text.count("\n", 0, idx) + 1


# ── Rust item model ──────────────────────────────────────────────────────────

@dataclass
class Member:
    """A struct field or an enum variant."""

    name: str
    attrs: str  # every `#[...]` text joined
    ty: str  # field type, or variant payload ("" unit, "{...}" struct, "(...)" tuple)
    line: int


@dataclass
class Item:
    kind: str  # "struct" or "enum"
    name: str
    file: Path
    line: int
    attrs: str
    members: list[Member] = field(default_factory=list)
    tuple_body: str | None = None  # `struct X(T);`


def leading_attrs(code: str, mask: str) -> tuple[str, int]:
    """Attributes at the head of a member chunk, and where the rest starts."""
    attrs, i = [], len(code) - len(code.lstrip())
    while code.startswith("#[", i):
        end = matching_brace(mask, i + 1)
        attrs.append(code[i + 2 : end])
        i = end + 1
        i += len(code[i:]) - len(code[i:].lstrip())
    return " ".join(attrs), i


ITEM_RE = re.compile(r"(?:pub(?:\([^)]*\))?\s+)?(struct|enum)\s+([A-Z]\w*)(?:<[^>{(]*>)?\s*(?:where[^{]*)?([{(;])")
# A run of outer attributes. Atomic: an attribute, once matched, is never
# re-split, so a line of many attributes followed by a non-match fails in
# linear time rather than trying every split (py/redos).
ATTR_RUN = r"(?>#\[[^\n]*\]\s*)*"
OUTER_ATTRS_RE = re.compile(rf"({ATTR_RUN})$")


def parse_items(path: Path) -> list[Item]:
    code, mask = prod_scan(path)
    items = []
    for m in ITEM_RE.finditer(mask):
        kind, name, opener = m.group(1), m.group(2), m.group(3)
        before = code[max(0, m.start() - 600) : m.start()]
        outer = OUTER_ATTRS_RE.search(before).group(1)
        item = Item(kind, name, path, line_of(code, m.start(1)), outer)
        start = m.end() - 1
        if opener == ";":
            items.append(item)
            continue
        end = matching_brace(mask, start)
        if opener == "(":
            item.tuple_body = code[start + 1 : end]
            items.append(item)
            continue
        body_c, body_m = code[start + 1 : end], mask[start + 1 : end]
        for off, chunk in split_top(body_c, body_m):
            attrs, k = leading_attrs(chunk, body_m[off : off + len(chunk)])
            rest = re.sub(r"^pub(\([^)]*\))?\s+", "", chunk[k:].strip())
            if not rest:
                continue
            ln = line_of(code, start + 1 + off + k)
            if kind == "struct":
                fm = re.match(r"(?:r#)?(\w+)\s*:\s*(.+)$", rest, re.S)
                if fm:
                    item.members.append(Member(fm.group(1), attrs, " ".join(fm.group(2).split()), ln))
            else:
                vm = re.match(r"(\w+)\s*(.*)$", rest, re.S)
                if vm:
                    payload = vm.group(2).strip()
                    if not payload.startswith(("{", "(")):
                        payload = ""  # unit variant, maybe with a discriminant
                    item.members.append(Member(vm.group(1), attrs, payload, ln))
        items.append(item)
    return items


def attr_bodies(attrs: str, name: str) -> list[str]:
    """Bodies of every `name(...)` attribute in `attrs`."""
    _, mask = scan(attrs)
    out = []
    for m in re.finditer(rf"(?<![\w:]){name}\(", mask):
        end = matching_brace(mask, m.end() - 1)
        out.append(attrs[m.end() : end])
    return out


def attr_value(attrs: str, name: str, key: str) -> str | None:
    """`key = "v"` inside `name(...)`: "v"; bare `key`: ""; absent: None."""
    for body in attr_bodies(attrs, name):
        for _, part in split_top(*scan(body)):
            part = part.strip()
            kv = re.match(rf"{key}\s*=\s*(.+)$", part, re.S)
            if kv:
                return kv.group(1).strip().strip('"')
            if part == key:
                return ""
    return None


def serde_attr(attrs: str, key: str) -> str | None:
    return attr_value(attrs, "serde", key)


def member_fields(payload: str, path: Path) -> list[Member]:
    """Fields of a `{ ... }` enum-variant payload."""
    code, mask = scan(payload)
    end = matching_brace(mask, 0)
    out = []
    for off, chunk in split_top(code[1:end], mask[1:end]):
        attrs, k = leading_attrs(chunk, mask[1 + off : 1 + off + len(chunk)])
        fm = re.match(r"(?:pub\s+)?(?:r#)?(\w+)\s*:\s*(.+)$", chunk[k:].strip(), re.S)
        if fm:
            out.append(Member(fm.group(1), attrs, " ".join(fm.group(2).split()), 0))
    return out


# ── Surface: config ──────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Entry:
    """One extracted surface item."""

    id: str
    file: str
    line: int
    note: str = ""
    hidden: bool = False  # lib: `#[doc(hidden)]`, so not documented API


class Index:
    """Every struct and enum in the non-test sources, by name."""

    def __init__(self) -> None:
        self.by_name: dict[str, list[Item]] = {}
        self.manual: set[str] = set()
        for path in src_files():
            for item in parse_items(path):
                self.by_name.setdefault(item.name, []).append(item)
            text = path.read_text(encoding="utf-8")
            for m in re.finditer(r"impl<'de>\s+(?:serde::)?Deserialize<'de>\s+for\s+(\w+)", text):
                self.manual.add(m.group(1))

    def resolve(self, qualified: str, near: Path, derive: str = "Deserialize") -> Item | None:
        name = qualified.split("::")[-1]
        cands = [i for i in self.by_name.get(name, []) if re.search(rf"derive\([^)]*\b({derive})\b", i.attrs)]
        if len(cands) <= 1:
            return cands[0] if cands else None
        mods = [p for p in qualified.split("::")[:-1] if p not in {"crate", "self", "super"}]
        if mods:
            hits = [i for i in cands if all(m in rel(i.file) for m in mods)]
            if len(hits) == 1:
                return hits[0]
        top = lambda f: f.relative_to(SRC).parts[0]  # noqa: E731
        for test in (
            lambda i: i.file == near,
            lambda i: i.file.parent == near.parent,
            lambda i: top(i.file) == top(near),
        ):
            same = [i for i in cands if test(i)]
            if len(same) == 1:
                return same[0]
        raise SystemExit(f"ambiguous type {qualified} near {rel(near)}: {[rel(i.file) for i in cands]}")


SEQ = {"Vec", "BTreeSet", "HashSet", "VecDeque", "IndexSet", "SmallVec"}
MAP = {"HashMap", "BTreeMap", "IndexMap"}
WRAP = {"Option", "Box", "Arc", "Rc"}


def generic(ty: str) -> tuple[str, list[str]]:
    """`a::B<C, D>` -> ("a::B", ["C", "D"])."""
    ty = ty.strip().lstrip("&")
    m = re.match(r"([\w:]+)\s*<(.*)>$", ty, re.S)
    if not m:
        return ty, []
    return m.group(1), [a.strip() for _, a in split_top(*scan(m.group(2)))]


def rename(name: str, rule: str | None) -> str:
    if not rule or (rule == "snake_case" and name.islower()):
        return name
    words = re.findall(r"[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])", name) if "_" not in name else name.split("_")
    words = [w.lower() for w in words]
    if rule == "kebab-case":
        return "-".join(words)
    if rule == "camelCase":
        return words[0] + "".join(w.title() for w in words[1:])
    if rule == "lowercase":
        return "".join(words)
    if rule == "SCREAMING_SNAKE_CASE":
        return "_".join(words).upper()
    return "_".join(words)


def feature_of(attrs: str) -> str:
    m = re.search(r'cfg\(\s*feature\s*=\s*"([^"]+)"', attrs)
    return f"feature {m.group(1)}" if m else ""


class ConfigWalker:
    def __init__(self) -> None:
        self.index = Index()
        self.out: dict[str, Entry] = {}

    def emit(self, key: str, file: Path, line: int, note: str) -> None:
        self.out.setdefault(key, Entry(key, rel(file), line, note))

    def walk_type(self, ty: str, key: str, near: Path, line: int, note: str, seen: tuple) -> None:
        head, args = generic(ty)
        base = head.split("::")[-1]
        if base in WRAP and args:
            return self.walk_type(args[0], key, near, line, note, seen)
        if base in SEQ and args:
            return self.walk_type(args[0], key + "[]", near, line, note, seen)
        if base in MAP and len(args) == 2:
            return self.walk_type(args[1], key + ".<name>", near, line, note, seen)
        item = self.index.resolve(head, near)
        if item is None or item.name in self.index.manual or item.name in seen:
            return
        self.walk_item(item, key, note, seen + (item.name,))

    def walk_item(self, item: Item, key: str, note: str, seen: tuple) -> None:
        via = serde_attr(item.attrs, "try_from") or serde_attr(item.attrs, "from")
        if via:
            return self.walk_type(via, key, item.file, item.line, note, seen)
        rule = serde_attr(item.attrs, "rename_all")
        if item.kind == "struct":
            if item.tuple_body is not None:
                return self.walk_type(item.tuple_body, key, item.file, item.line, note, seen)
            transparent = serde_attr(item.attrs, "transparent") is not None
            self.walk_fields(item.members, item, key, rule, note, seen, transparent)
            return
        # enum: unit-only enums are a scalar value; payload variants add keys
        tagged = serde_attr(item.attrs, "untagged") is not None or serde_attr(item.attrs, "tag") is not None
        # Adjacent tagging nests each variant's payload under the content key.
        content = serde_attr(item.attrs, "content")
        tagged_key = (f"{key}.{content}" if key else content) if content else key
        # An internally or adjacently tagged enum adds its tag (and content) key.
        for attr in ("tag", "content"):
            name = serde_attr(item.attrs, attr)
            if name:
                self.emit(f"{key}.{name}" if key else name, item.file, item.line, note)
        for v in item.members:
            if serde_attr(v.attrs, "skip") is not None or serde_attr(v.attrs, "skip_deserializing") is not None:
                continue
            vname = serde_attr(v.attrs, "rename") or rename(v.name, rule)
            vkey = tagged_key if tagged else f"{key}.{vname}".lstrip(".")
            vnote = feature_of(v.attrs) or note
            if v.ty.startswith("{"):
                if not tagged:
                    self.emit(vkey, item.file, v.line, vnote)
                fields = member_fields(v.ty, item.file)
                for f in fields:
                    f.line = v.line
                self.walk_fields(fields, item, vkey, serde_attr(v.attrs, "rename_all"), vnote, seen, False)
            elif v.ty.startswith("("):
                inner = v.ty[1:-1].strip()
                if "," not in inner:
                    if not tagged:
                        self.emit(vkey, item.file, v.line, vnote)
                    self.walk_type(inner, vkey, item.file, v.line, vnote, seen)

    def walk_fields(self, fields, item, key, rule, note, seen, transparent) -> None:
        for f in fields:
            a = f.attrs
            if serde_attr(a, "skip") is not None or serde_attr(a, "skip_deserializing") is not None:
                continue
            fnote = feature_of(a) or note
            if transparent or serde_attr(a, "flatten") is not None:
                self.walk_type(f.ty, key, item.file, f.line, fnote, seen)
                continue
            name = serde_attr(a, "rename") or rename(f.name, rule)
            fkey = f"{key}.{name}" if key else name
            self.emit(fkey, item.file, f.line, fnote)
            if serde_attr(a, "with") is None and serde_attr(a, "deserialize_with") in (None, *SAME_KEYS_DESERIALIZERS):
                self.walk_type(f.ty, fkey, item.file, f.line, fnote, seen)


# Custom deserializers that read the declared type with its own keys, so the
# walker keeps descending through them: `null_as_default` only maps a YAML null
# to the default and defers everything else to the type (MIK-8299).
SAME_KEYS_DESERIALIZERS = ("null_as_default",)


def extract_config() -> list[Entry]:
    w = ConfigWalker()
    root = w.index.resolve("Config", SRC / "config/mod.rs")
    w.walk_item(root, "", "", ("Config",))
    # Retired keys still load (with a warning) and removed keys are refused by
    # name (MIK-8044); either way a user can still write them, so both are rows.
    sk = SRC / "config/strict_keys.rs"
    code, _ = scan(sk.read_text(encoding="utf-8"))
    for block, prefix, note in (
        ("REMOVED_BACKEND_KEYS", "backends.<name>.", "removed: refused at load"),
        ("REMOVED_KEYS", "", "removed: refused at load"),
        ("RETIRED_KEYS", "", "retired: loads with a warning"),
    ):
        m = re.search(rf"const {block}\b[^=]*=\s*&\[", code)
        body = code[m.end() : code.index("];", m.end())]
        for t in re.finditer(r"\(\s*(&\[[^\]]*\]|\"[^\"]+\")", body):
            key = prefix + ".".join(re.findall(r'"([^"]+)"', t.group(1)))
            w.out.setdefault(key, Entry(key, rel(sk), line_of(code, m.end() + t.start()), note))
    for e in annotation_rows(code, sk):
        w.out.setdefault(e.id, e)
    # Keys the loader resolves before any struct reads them: no field declares
    # them, so they are anchored to the resolver.
    for key, path, anchor in LOADER_KEYS:
        src = SRC / path
        text = src.read_text(encoding="utf-8")
        at = text.find(anchor)
        if at < 0:
            raise SystemExit(f"{rel(src)}: loader key {key} lost its anchor {anchor!r}")
        w.out.setdefault(key, Entry(key, rel(src), line_of(text, at), "resolved by the loader"))
    return sorted(w.out.values(), key=lambda e: e.id)


# (key, file under src, text that marks where the loader resolves it)
LOADER_KEYS = (("backends.<name>.url", "config/config_file.rs", "fn resolve_backend_urls"),)

QUOTED = r"""(?:'[^']*'|"[^"]*")"""
# A pure disjunction of prefix tests is the only shape `annotation_rows` can read.
ANNOTATION_BODY = re.compile(rf"\s*key\.starts_with\({QUOTED}\)(?:\s*\|\|\s*key\.starts_with\({QUOTED}\))*\s*")
# The two loaders that let an annotation key through: top-level keys and backend
# keys (strict_keys.rs). Each branch is pinned whole, condition and body through
# its closing brace, modulo
# whitespace: any edit to either one, a narrowing, a negation or a removal, fails
# closed and asks a human to re-read the annotation rows. Threat model (MIK-8077):
# a careless edit, not an adversary; exact pinning ends the spelling rounds.
ANNOTATION_BRANCHES = tuple(
    re.compile(r"\s+".join(map(re.escape, b.split())))
    for b in (
        "if let KeyPath::Map { key: leaf, .. } = &key && is_annotation(leaf) { ignored.insert(path, Ignored::Annotation); } else if",
        "} else if is_annotation(key) { ignored.insert(path, Ignored::Annotation); } else {",
    )
)


def annotation_rows(code: str, path: Path) -> list[Entry]:
    """One row per key prefix `is_annotation` lets load at any mapping level.

    Fails closed: a body that is not a plain `starts_with` disjunction, or a
    changed number of production call sites, yields a row no doc can hold.
    """
    code, mask = prod_scan_text(code)
    m = re.search(r"fn is_annotation\b[^{]*\{(.*?)\n\}", code, re.S)
    if m is None:
        return []
    line = line_of(code, m.start())
    if not ANNOTATION_BODY.fullmatch(m.group(1)):
        return [Entry("is_annotation: unrecognised body, re-read the annotation rows", rel(path), line)]
    # Matched on the mask, so a string literal cannot stand in for a branch;
    # each branch exactly once, and no other caller that could disagree.
    found = [len(b.findall(mask)) for b in ANNOTATION_BRANCHES]
    calls = len(re.findall(r"(?<!fn )\bis_annotation\(", mask))
    if found != [1] * len(ANNOTATION_BRANCHES) or calls != len(ANNOTATION_BRANCHES):
        return [Entry("is_annotation: accepting branches changed, re-read the annotation rows", rel(path), line)]
    prefixes = re.findall(r"starts_with\((?:'([^']*)'|\"([^\"]*)\")\)", m.group(1))
    return [Entry(f"{a or b}*", rel(path), line, "annotation: any mapping level, never read") for a, b in prefixes]


# ── Surface: env ─────────────────────────────────────────────────────────────

ENV_RE = re.compile(r"MCP_GATEWAY_[A-Z0-9_]*")
# User-facing docs whose env names count as published surface.
ENV_DOC_GLOBS = (
    "README.md",
    "docs/*.md",
    "docs/runbooks/**/*",
    "docs/runtime/**/*",
    "docs/capabilities/**/*",
    "gateway.example.yaml",
    "examples/**/*",
    "deploy/**/*",
)
ENV_DOC_SKIP = re.compile(r"UPGRADING-|release-notes|CHANGELOG")


def extract_env() -> list[Entry]:
    out: dict[str, Entry] = {}
    for path in src_files():
        # doctor's tables list hidden names; the code that reads each lives elsewhere.
        if path == HIDDEN_TABLE:
            continue
        code, _ = prod_scan(path)
        for m in ENV_RE.finditer(code):
            name = m.group()
            if name == "MCP_GATEWAY_":
                name, note = "MCP_GATEWAY_<SECTION>__<KEY>", "config overlay: any gateway.yaml key"
            else:
                note = "read by the binary"
            out.setdefault(name, Entry(name, rel(path), line_of(code, m.start()), note))
    for glob in ENV_DOC_GLOBS:
        for path in sorted(ROOT.glob(glob)):
            if not path.is_file() or ENV_DOC_SKIP.search(path.name):
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            for m in ENV_RE.finditer(text):
                name = m.group()
                if name == "MCP_GATEWAY_":
                    continue
                note = "documented overlay spelling" if "__" in name else "documented only"
                out.setdefault(name, Entry(name, rel(path), line_of(text, m.start()), note))
    return sorted(out.values(), key=lambda e: e.id)


# ── Surface: routes ──────────────────────────────────────────────────────────


# Path-taking calls (`.route`, `.route_service`, `.nest`, `.nest_service`) that are not HTTP registrations: the continuation in-flight
# table's `route(key, now)`. Any other non-constant `.route(` becomes an item
# the inventory must classify, so a new listener path cannot slip past.
NOT_HTTP_ROUTES = {
    ("src/gateway/meta_mcp/chain_interim.rs", "&payload.hold_key"),
    ("src/gateway/meta_mcp/invoke/continuation.rs", "&payload.hold_key"),
    ("src/gateway/meta_mcp/task_confirmation.rs", "&payload.hold_key"),
    ("src/protocol/continuation/ledger/in_flight_lifetime.rs", "&key"),
}


def route_constants(code: str) -> list[tuple[str, str, int]]:
    """(NAME, path, line) for each `NAME = "path",` entry of `owned_routes!`."""
    return [
        (m.group(1), m.group(2), line_of(code, m.start()))
        for m in re.finditer(r"\b([A-Z][A-Z0-9_]*)\s*=\s*\"([^\"]+)\"", code)
    ]


def extract_routes() -> list[Entry]:
    path = SRC / "gateway/routes.rs"
    code, _ = scan(path.read_text(encoding="utf-8"))
    out = {}
    owned = set()
    for name, route, line in route_constants(code):
        owned.add(name)
        out[route] = Entry(route, rel(path), line, name)
    # A listener path that is not one of the owned constants: the webhook
    # receiver under `webhooks.base_path`, the backend OAuth callback listener.
    for p in src_files():
        code, _ = prod_scan(p)
        # A `routes::NAME` the table does not declare is an item nobody classified.
        for m in re.finditer(r"\broutes::([A-Z][A-Z0-9_]*)\b", code):
            if m.group(1) not in owned and m.group(1) != "OWNED":
                rid = f"unresolved routes::{m.group(1)} ({rel(p)})"
                out.setdefault(rid, Entry(rid, rel(p), line_of(code, m.start()), "not in routes.rs"))
        # Method calls take the path first; `Router::route(router, path, ..)` takes it second.
        calls = [(m, m.group(1)) for m in re.finditer(r"\.\s*(?:route|route_service|nest|nest_service)\s*\(\s*([^,]+?)\s*,", code)]
        calls += [(m, m.group(1)) for m in re.finditer(r"\bRouter\s*(?:::\s*<[^>]*>\s*)?::\s*(?:route|route_service|nest|nest_service)\s*\(\s*[^,]+?,\s*([^,]+?)\s*,", code)]
        for m, arg in calls:
            # Only a bare declared constant is already a row; any expression over one is not.
            if (re.fullmatch(r"routes::([A-Z][A-Z0-9_]*)", arg) and arg[8:] in owned) or (rel(p), arg) in NOT_HTTP_ROUTES:
                continue
            rid = f"dynamic {arg} ({rel(p)})"
            out.setdefault(rid, Entry(rid, rel(p), line_of(code, m.start()), "path from config"))
    return sorted(out.values(), key=lambda e: e.id)


# ── Surface: lib ─────────────────────────────────────────────────────────────


MACRO_EXPORT_RE = re.compile(rf"^#\[macro_export(?:\([^)]*\))?\][^\n]*\n{ATTR_RUN}macro_rules!\s*(\w+)", re.M)
LIB_ITEM_RE = re.compile(
    rf"^({ATTR_RUN})pub\s+(?:(?:const(?=\s+(?:async\s+|unsafe\s+|extern(?:\s+\"[^\"]*\")?\s+)*fn\b)|async|unsafe|extern(?:\s+\"[^\"]*\")?)\s+)*"
    r"(mod|use|fn|const\s+fn|const|static|struct|enum|trait|type|union|extern\s+crate)\s+([^;{(=<]+)",
    re.M,
)


def module_files(root: Path) -> list[Path]:
    """Files compiled into the crate rooted at `root`: `mod x;` declarations, `#[path]` honoured, test modules skipped."""
    seen: list[Path] = []
    stack = [root]
    while stack:
        f = stack.pop()
        if f in seen or not f.exists():
            continue
        if f != root and _orphan.file_is_test(f):
            continue  # its leading inner cfg makes it, and its children, test-only
        seen.append(f)
        code, mask = prod_scan(f)
        child_dir = f.parent if f.name in ("lib.rs", "main.rs", "mod.rs") else f.parent / f.stem
        for m in re.finditer(r"((?:#\[[^\]]*\]\s*)*)(?:pub(?:\([^)]*\))?\s+)?mod\s+(?:r#)?(\w+)\s*;", mask):
            attrs = code[m.start(1) : m.end(1)]
            if test_gated(mask[m.start(1) : m.end(1)]):
                continue
            via = re.search(r'path\s*=\s*"([^"]+)"', attrs)
            if via:
                stack.append(f.parent / via.group(1))
            else:
                stack += [child_dir / f"{m.group(2)}.rs", child_dir / m.group(2) / "mod.rs"]
    return sorted(seen)


def extract_lib(path: Path | None = None) -> list[Entry]:
    # `#[macro_export]` puts a macro at the crate root from any module of the library.
    path = path or SRC / "lib.rs"
    files = module_files(path)
    code, mask = prod_scan(path)
    out = []
    for f in files:
        fcode = code if f == path else prod_scan(f)[0]
        for m in MACRO_EXPORT_RE.finditer(fcode):
            out.append(Entry(f"mcp_gateway::{m.group(1)}!", rel(f), line_of(fcode, m.start()), "exported macro", is_hidden(m.group(0))))
    for m in LIB_ITEM_RE.finditer(code):
        kind, rest = m.group(2).split()[-1], " ".join(m.group(3).split())
        note = feature_of(m.group(1))
        hidden = is_hidden(m.group(1))
        if kind == "use":
            end = code.index(";", m.start())
            body = " ".join(code[m.end(2) : end].split())
            root, _, names = body.partition("{")
            for name in (names.rstrip("}").split(",") if names else [root.rsplit("::", 1)[-1]]):
                name = name.strip()
                if name:
                    out.append(Entry(f"mcp_gateway::{name}", rel(path), line_of(code, m.start(2)), f"re-export from {root.strip(' :')}", hidden))
            continue
        # `extern crate a as b` exports `b`.
        name = rest.split(" as ")[-1].split(":")[0].strip()
        out.append(Entry(f"mcp_gateway::{name}", rel(path), line_of(code, m.start(2)), " ".join(x for x in (kind, note) if x), hidden))
    return sorted(out, key=lambda e: e.id)


def is_hidden(attrs: str) -> bool:
    """Whether one of `attrs`' lines is exactly `#[doc(hidden)]`. Any other
    spelling (sharing a line, inside a string) reads as not hidden, so the
    item is refused rather than passed."""
    return any(line.strip() == "#[doc(hidden)]" for line in attrs.splitlines())


# Crate-root items documented as public API on purpose (MIK-8044.SURF.5): none.
# The library is internal to the binary; every root item is `#[doc(hidden)]`.
LIB_KEEP: frozenset[str] = frozenset()


def lib_documented(path: Path | None = None, keep: frozenset[str] = LIB_KEEP) -> list[str]:
    """Problems with the documented crate-root API: any root item that is not
    `#[doc(hidden)]` and not in `keep`, and, failing closed, any construct
    `extract_lib` does not model: a `macro_export` token anywhere in the
    library (`cfg_attr` included), a conditional module path, a root `extern`
    block, a root inline `mod name { .. }`, a root `include!`. Lexical by
    design; `rustdoc.yml` is the compiler-backed gate."""
    path = path or SRC / "lib.rs"
    errors = [
        f"{e.file}:{e.line}: {e.id} is documented crate-root API; add #[doc(hidden)] or list it in LIB_KEEP"
        for e in extract_lib(path)
        if not e.hidden and e.id not in keep
    ]
    for f in module_files(path):
        mask = prod_scan(f)[1]
        for m in re.finditer(r"\bmacro_export\b", mask):
            errors.append(f"{rel(f)}:{line_of(mask, m.start())}: #[macro_export] is not modelled by the lib check; refused")
        for m in re.finditer(r"cfg_attr\s*\([^\]]*\bpath\s*=", mask):
            errors.append(f"{rel(f)}:{line_of(mask, m.start())}: a conditional module path is not modelled by the lib check; refused")
    mask = prod_scan(path)[1]
    for m in re.finditer(r"^[ \t]*(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?extern\s*(?:\"[^\"]*\"\s*)?\{", mask, re.M):
        errors.append(f"{rel(path)}:{line_of(mask, m.start())}: a root extern block is not modelled by the lib check; refused")
    for m in re.finditer(r"^[ \t]*(?:pub(?:\([^)]*\))?\s+)?mod\s+(?:r#)?\w+\s*\{", mask, re.M):
        errors.append(f"{rel(path)}:{line_of(mask, m.start())}: a root inline module is not modelled by the lib check; refused")
    for m in re.finditer(r"\binclude\s*!", mask):
        errors.append(f"{rel(path)}:{line_of(mask, m.start())}: a root include! is not modelled by the lib check; refused")
    return errors


# ── Public API snapshot ──────────────────────────────────────────────────────
# Every public item reachable from the crate root, one sorted line each, kept
# in PUBLIC_API so a new or removed public item is a deliberate, reviewed edit
# of that file in the same PR. Lexical, like the rest of this file: names, not
# signatures; methods, fields and variants follow their type; cfg is ignored on
# purpose (one list on every OS and feature set), test-only code is skipped.

PUBLIC_API = ROOT / "docs/design/public-api.txt"
PUBLIC_API_HEADER = (
    "# Public items of the mcp-gateway library crate, one per line, sorted.\n"
    "# Checked by scripts/release/check_surface_inventory.py: a PR that adds or\n"
    "# removes a public item updates this file in the same PR. Regenerate with\n"
    "#   python3 scripts/release/check_surface_inventory.py --write-public-api\n"
    "# Names only: methods, fields and variants follow their type; cfg is ignored.\n"
)


# LIB_ITEM_RE, also matching an indented item (the body of an inline module), an
# item after `;`, `{` or `}` on the same line, and `pub use {..};`.
PUB_ITEM_RE = re.compile(
    r"(?:^|(?<=[;{}]))[ \t]*" + LIB_ITEM_RE.pattern.removeprefix("^").replace(r"([^;{(=<]+)", r"([^;{(=<]+|(?=\{))"),
    re.M,
)


def _depths(mask: str) -> list[int]:
    """Brace depth before each character of `mask`."""
    out, d = [], 0
    for c in mask:
        out.append(d)
        d += (c == "{") - (c == "}")
    return out


def _use_leaves(body: str) -> list[tuple[str, str]]:
    """(source path, exported name) for each leaf of a `use` tree body."""
    body = " ".join(body.split())
    if "{" not in body:
        src, _, alias = body.partition(" as ")
        src = src.strip()
        name = alias.strip() or src.rsplit("::", 1)[-1]
        if name == "self":
            src = src.rsplit("::", 1)[0]
            name = src.rsplit("::", 1)[-1]
        return [(src, name)]
    head = body[: body.index("{")]
    inner = body[body.index("{") + 1 : body.rindex("}")]
    out = []
    for _, part in split_top(inner, inner):
        part = part.strip()
        if part:
            out += [
                (head + s if s != "self" else head.rstrip(":"), n if n != "self" else head.rstrip(":").rsplit("::", 1)[-1])
                for s, n in _use_leaves(part)
            ]
    return out


NO_PRUNE = 1 << 30  # walk_scope result: no ancestor was pruned


def public_api(root: Path | None = None) -> list[str]:
    """Sorted `path kind` lines for every public item reachable from `root`."""
    root = root or SRC / "lib.rs"
    found: set[str] = set()

    def child_file(f: Path, name: str, attrs: str) -> Path | None:
        name = name.removeprefix("r#")
        via = re.search(r'path\s*=\s*"([^"]+)"', attrs)
        if via:
            return f.parent / via.group(1)
        base = f.parent if f.name in ("lib.rs", "main.rs", "mod.rs") or f == root else f.parent / f.stem
        return next((c for c in (base / f"{name}.rs", base / name / "mod.rs") if c.exists()), None)

    scopes: dict[Path, tuple | None] = {}
    walked: set[tuple] = set()
    pending: dict[tuple, tuple[int, int]] = {}  # (file, start, path) of a cut-short walk -> (ancestor index, ancestor's walk id)
    trail: list[str] = []  # path of each `seen` entry, index for index
    ids: list[int] = []  # walk id of each `seen` entry: a pending entry is reusable only while its ancestor's walk runs
    waiting: list[list[tuple]] = []  # pending keys waiting on each `seen` entry; settled when that walk ends
    next_id = [0]

    def file_scope(f: Path) -> tuple | None:
        if f not in scopes:
            if f != root and _orphan.file_is_test(f):
                scopes[f] = None
            else:
                code, mask = prod_scan(f)
                scopes[f] = (f, code, mask, 0, len(code))
        return scopes[f]

    def find_mod(scope: tuple, name: str) -> tuple | None:
        """The module `name` declared directly in `scope`, as a scope of its own."""
        f, code, mask, start, end = scope
        depth = _depths(mask[start:end])
        base = depth[0] if depth else 0
        decl = re.compile(
            rf"(?:^|(?<=[;{{}}]))[ \t]*({ATTR_RUN})(?:pub(?:\([^)]*\))?\s+)?mod\s+(?:r#)?{re.escape(name)}\s*([;{{])", re.M
        )
        for m in decl.finditer(code, start, end):
            at = m.start(2)
            if mask[at] == " " or depth[at - start] != base or test_gated(m.group(1)):
                continue
            if m.group(2) == "{":
                return (f, code, mask, at + 1, matching_brace(mask, at))
            child = child_file(f, name, m.group(1))
            return file_scope(child) if child is not None else None
        return None

    def resolve(scope: tuple, segs: list[str]) -> tuple | None:
        for s in segs:
            scope = find_mod(scope, s) if scope else None
        return scope

    def walk_scope(scope: tuple, path: str, seen: tuple) -> tuple[int, int]:
        """Record the public items of `scope` under `path`. Returns two `seen` indexes (NO_PRUNE if none):
        the shallowest ancestor pruned on the way, and the shallowest pruned under a path other than its own."""
        f, code, mask, start, end = scope
        if (f, start) in seen:
            i = seen.index((f, start))
            return i, (i if trail[i] != path else NO_PRUNE)  # another path: what this walk misses is lost
        if (f, start, path) in walked:
            return NO_PRUNE, NO_PRUNE
        # Cut short by an ancestor still being walked: that ancestor's walk supplies what this one
        # missed, so a second visit adds nothing new. Reuse it, or converging branches rescan it once
        # per route through a glob cycle (exponential in the chain's depth).
        cut = pending.get((f, start, path))
        if cut is not None and cut[0] < len(ids) and ids[cut[0]] == cut[1]:
            return cut[0], NO_PRUNE
        level = len(seen)
        low = lost = NO_PRUNE
        seen += ((f, start),)
        trail.append(path)
        ids.append(next_id[0])
        next_id[0] += 1
        waiting.append([])

        def into(child: tuple, child_path: str) -> None:
            nonlocal low, lost
            child_low, child_lost = walk_scope(child, child_path, seen)
            low, lost = min(low, child_low), min(lost, child_lost)
        depth = _depths(mask[start:end])
        base = depth[0] if depth else 0
        for m in PUB_ITEM_RE.finditer(code, start, end):
            if mask[m.start(2)] == " " or depth[m.start(2) - start] != base or test_gated(m.group(1)):
                continue  # inside a comment or string, nested in a body, or test-only
            kind = m.group(2).split()[-1]
            if kind == "use":
                stop = code.index(";", m.end(2))
                for src, name in _use_leaves(code[m.end(2) : stop]):
                    segs = [s.removeprefix("r#") for s in src.split("::") if s and s != "*"]
                    origin = scope
                    if segs and segs[0] == "crate":
                        origin, segs = root_scope, segs[1:]
                    elif segs and segs[0] == "self":
                        segs = segs[1:]
                    target = resolve(origin, segs) if segs and "super" not in segs and not src.startswith("::") else None
                    if name == "_":
                        continue  # `as _` binds no name
                    if name != "*":
                        found.add(f"{path}::{name} use")
                        if target is not None:  # a re-exported module: its public items are reachable under the new name
                            into(target, f"{path}::{name}")
                    elif target is None:
                        found.add(f"{path}::* glob {'::'.join(segs)}")  # not resolved: the glob itself is the item
                    else:
                        into(target, path)
                continue
            name = " ".join(m.group(3).split()).split(" as ")[-1].split(":")[0].removeprefix("mut ").split()[0]
            if kind == "crate":
                kind = "extern crate"
            found.add(f"{path}::{name} {kind}")
            if kind != "mod":
                continue
            opener = re.match(r"\s*([;{])", mask[m.end(3) :])
            if opener and opener.group(1) == "{":
                open_at = m.end(3) + opener.start(1)
                into((f, code, mask, open_at + 1, matching_brace(mask, open_at)), f"{path}::{name}")
            else:
                child = child_file(f, name, m.group(1))
                inner = file_scope(child) if child is not None else None
                if inner is not None:
                    into(inner, f"{path}::{name}")
        # A walk cut short by an ancestor ABOVE it (cycle) misses members, so only a walk whose pruned
        # ancestors all lie inside itself is final and cacheable.
        trail.pop()
        ids.pop()
        deps = waiting.pop()  # pending walks below that wait on this one
        key = (f, start, path)
        if low >= level:
            # Final, so the walks waiting on it are final too.
            walked.add(key)
            walked.update(deps)
            for k in deps:
                pending.pop(k, None)
        elif lost >= level:
            # Cut only by same-path ancestors: hand this walk and its waiters to the shallowest of them.
            for k in (*deps, key):
                pending[k] = (low, ids[low])
            waiting[low] += [*deps, key]
        else:
            # Cut by an ancestor under another path: what it missed is lost, so neither it nor its waiters is final.
            for k in deps:
                pending.pop(k, None)
        return low, lost

    root_scope = file_scope(root)
    walk_scope(root_scope, "mcp_gateway", ())
    return sorted(found)


def write_public_api(snapshot: Path = PUBLIC_API, root: Path | None = None) -> None:
    """Accept the code's public API: rewrite the snapshot from public_api()."""
    snapshot.write_text(PUBLIC_API_HEADER + "".join(f"{x}\n" for x in public_api(root)), encoding="utf-8")


def public_api_errors(snapshot: Path = PUBLIC_API, root: Path | None = None) -> list[str]:
    """Lines public_api() and the checked-in snapshot disagree on."""
    have = set(public_api(root))
    try:
        text = snapshot.read_text(encoding="utf-8")
    except FileNotFoundError:
        return [f"{rel(snapshot)} is missing; create it with `python3 scripts/release/check_surface_inventory.py --write-public-api`"]
    want = {line for line in text.splitlines() if line.strip() and not line.startswith("#")}
    hint = f"if intended, run `python3 scripts/release/check_surface_inventory.py --write-public-api` and commit {rel(snapshot)} in this PR"
    return [f"new public item not in the snapshot: {x}; {hint}" for x in sorted(have - want)] + [
        f"snapshot lists a public item the code no longer has: {x}; {hint}" for x in sorted(want - have)
    ]


# ── The inventory doc ────────────────────────────────────────────────────────

EXTRACTORS = {
    "config": extract_config,
    "env": extract_env,
    "routes": extract_routes,
    "lib": extract_lib,
}


@dataclass
class Row:
    surface: str
    id: str
    cls: str
    reason: str
    migration: str
    defined: str
    lineno: int
    cell: int = -1  # the index of the `Defined at` cell in the row's table


def cells(line: str) -> list[str]:
    """A table row's cells; an escaped `\\|` stays inside its cell, unescaped."""
    body = line.strip()
    body = body[1:] if body.startswith("|") else body
    body = body[:-1] if body.endswith("|") and not body.endswith("\\|") else body
    return [c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", body)]


def parse_doc(text: str) -> list[Row]:
    """Rows of every `## Surface: <name>` table; columns found by header name."""
    rows, surface, header = [], None, None
    for n, line in enumerate(text.splitlines(), 1):
        h = re.match(r"##\s+Surface:\s*(\w+)", line)
        if h:
            surface, header = h.group(1), None
            continue
        if line.startswith("## "):
            surface = None
            continue
        if surface is None or not line.lstrip().startswith("|"):
            continue
        c = cells(line)
        if header is None:
            header = [x.lower() for x in c]
            continue
        if set("".join(c)) <= set("-: "):
            continue

        def get(name: str) -> str:
            i = header.index(name) if name in header else len(c)
            return c[i] if i < len(c) else ""

        item = re.sub(r"^`(.*)`$", r"\1", get("item"))
        defined_cell = header.index("defined at") if "defined at" in header else -1
        rows.append(
            Row(surface, item, get("class"), get("reason"), get("migration"), get("defined at").strip("`"), n, defined_cell)
        )
    return rows


# Matched against the reason's letters only, lower-cased: "N/A" is "na", "TBD." is "tbd".
# A careless author is the threat, not an adversary, so a word list is enough (MIK-8077).
PLACEHOLDER_REASONS = {"na", "none", "null", "nil", "unknown", "todo", "tbd", "fixme", "xxx", "later", "pending"}


def has_reason(text: str) -> bool:
    """A reason says something: a word of three or more letters, not a stock placeholder."""
    letters = re.sub(r"[^a-z]", "", text.lower())
    return re.search(r"[A-Za-z]{3,}", text) is not None and letters not in PLACEHOLDER_REASONS


def check(doc_text: str, extracted: dict[str, list[Entry]]) -> list[str]:
    """Every problem with the doc, one line each; empty when the doc is complete."""
    errors = []
    by_surface: dict[str, dict[str, Row]] = {s: {} for s in SURFACES}
    for r in parse_doc(doc_text):
        if r.surface not in by_surface:
            errors.append(f"line {r.lineno}: unknown surface {r.surface!r}")
            continue
        if r.id in by_surface[r.surface]:
            errors.append(f"line {r.lineno}: {r.surface} item {r.id!r} listed twice")
        by_surface[r.surface][r.id] = r
        if r.cls not in CLASSES:
            errors.append(f"line {r.lineno}: {r.id!r} has class {r.cls!r}, want one of {sorted(CLASSES)}")
        elif not has_reason(r.reason):
            errors.append(f"line {r.lineno}: {r.id!r} has no reason")
        elif r.cls != "KEEP" and r.migration in {"", "-"}:
            errors.append(f"line {r.lineno}: {r.cls} item {r.id!r} has no migration story")
    for surface in sorted(set(extracted) - set(SURFACES)):
        errors.append(f"{surface}: extracted surface has no section in the doc's vocabulary")
    for surface in SURFACES:
        if surface in MEMBERSHIP_ELSEWHERE:
            # No extractor here: membership is another check's (see the map).
            # Each row's place is still checked.
            prefix = MEMBERSHIP_ELSEWHERE[surface]
            for r in by_surface[surface].values():
                if not r.defined.startswith(prefix):
                    errors.append(f"line {r.lineno}: {surface} item {r.id!r} is defined at {r.defined!r}, want {prefix}...")
            continue
        entries = extracted.get(surface)
        if not entries:
            # An extractor that finds nothing is broken, never "all classified".
            errors.append(f"{surface}: extractor returned no items")
            continue
        listed = by_surface[surface]
        for e in entries:
            r = listed.pop(e.id, None)
            if r is None:
                errors.append(f"{surface}: unclassified {e.id!r} ({e.file}:{e.line})")
            elif r.defined.split(":")[0] != e.file:
                errors.append(f"line {r.lineno}: {e.id!r} is defined in {e.file}, doc says {r.defined!r}")
            elif surface == "routes" and e.file == ROUTES_FILE and r.defined != f"{e.file}:{e.note}":
                # The constant, not a line: a line number goes stale with every
                # route added above it, and a stale one was never caught.
                errors.append(f"line {r.lineno}: {e.id!r} cites {r.defined!r}, want {e.file}:{e.note}")
        for r in listed.values():
            errors.append(f"line {r.lineno}: {surface} item {r.id!r} no longer exists in the code")
    return errors


# Surfaces with no extractor here: membership (missing and stale rows) is another
# check's, and this script checks only the path prefix their rows must name, plus
# the row format every table gets. cli: membership is tests/cli_surface_inventory.rs,
# which walks clap's own built Command, so no clap feature can hide a flag. This
# script once parsed the clap derive source by pattern and missed subcommand flags.
MEMBERSHIP_ELSEWHERE = {"cli": "src/cli/"}

# ── cli cites ────────────────────────────────────────────────────────────────
# A cli row's "Defined at" line must still declare that row's item: line numbers go stale whenever code above them
# moves, and nothing else here reads cli lines (membership is the Rust test's). The cited declaration is the cited
# line plus the attributes and doc comments directly above it; it must name the item (its field, long, short or
# value name) or the command the item belongs to (the command's variant, or `struct Cli` for the root).

DECL_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:r#)?\w+\s*(?::[^:]|[{(])")


def declaration(lines: list[str], n: int) -> str:
    """Line `n` and everything directly above it back to the previous declaration, a brace or a blank line."""
    out, i = [lines[n - 1]], n - 2
    while i >= 0:
        s = lines[i].strip()
        if not s or s.startswith("}") or s.endswith("{") or (DECL_RE.match(lines[i]) and not s.startswith(("#", "/"))):
            break
        out.append(lines[i])
        i -= 1
    return "\n".join(out)


def camel(word: str) -> str:
    return "".join(p[:1].upper() + p[1:] for p in re.split(r"[-_]", word))


def command_names(words: list[str]) -> list[str]:
    """How a command's declaration names it: its variant, its explicit name, or `struct Cli` for the root."""
    cmd = [w for w in words if not w.startswith(("-", "<"))]
    last = cmd[-1] if cmd else "mcp-gateway"
    return ["struct Cli"] if last == "mcp-gateway" else [camel(last), f'"{last}"']


def item_names(item: str) -> tuple[list[str], str | None]:
    """The texts one of which a row's declaration must hold, and the short letter a bare `short` may stand for."""
    words = item.split()
    last = words[-1]
    if last in ("--help", "-h", "help"):
        return command_names(words[:-1]), None
    if re.fullmatch(r"-[A-Za-z]", last):
        return [f"short = '{last[1]}'", f"short_alias = '{last[1]}'"] + command_names(words[:-1]), last[1]
    if last.startswith("--"):
        return [last[2:].replace("-", "_"), f'"{last[2:]}"'] + command_names(words[:-1]), None
    if last.startswith("<"):
        value = last.strip("<>")
        return [value.lower(), f'"{value}"'] + command_names(words[:-1]), None
    return command_names(words), None


def names_item(decl: str, item: str) -> bool:
    want, letter = item_names(item)
    if any(w in decl for w in want):
        return True
    # A bare `short` takes the field name's first letter.
    field = re.search(r"(?m)^\s*(?:pub\s+)?(\w+)\s*:", decl)
    return bool(letter and field and field.group(1).startswith(letter) and re.search(r"\bshort\b(?!\s*=|_)", decl))


def cli_cite_errors(doc_text: str, root: Path = ROOT) -> list[str]:
    """Every cli row whose cited line no longer declares its item."""
    errors, files = [], {}
    for r in parse_doc(doc_text):
        if r.surface != "cli":
            continue
        path, _, n = r.defined.partition(":")
        if path not in files:
            p = root / path
            files[path] = p.read_text(encoding="utf-8").split("\n") if p.is_file() else None
        lines = files[path]
        if lines is None or not n.isdigit() or not 1 <= int(n) <= len(lines):
            errors.append(f"line {r.lineno}: cli item {r.id!r} cites {r.defined!r}, which is no line of a file")
        elif not names_item(declaration(lines, int(n)), r.id):
            errors.append(f"line {r.lineno}: cli item {r.id!r} cites {r.defined!r}, which does not declare it")
    return errors


def extract_all() -> dict[str, list[Entry]]:
    return {s: f() for s, f in EXTRACTORS.items()}


HIDDEN_TABLE = SRC / "commands" / "doctor" / "hidden_keys.rs"


def check_hidden_table(doc_text: str, table_src: str) -> list[str]:
    """`doctor`'s hidden-key table must list exactly the INTERNAL and AUTO config rows."""
    m = re.search(r"HIDDEN_CONFIG_KEYS: &\[&str\] = &\[(.*?)\];", table_src, re.S)
    if m is None:
        return [f"{rel(HIDDEN_TABLE)}: no HIDDEN_CONFIG_KEYS table"]
    table = re.findall(r'"([^"]+)"', m.group(1))
    want = {r.id for r in parse_doc(doc_text) if r.surface == "config" and r.cls in {"INTERNAL", "AUTO"}}
    errors = [f"hidden-key table lists {k!r} twice" for k in sorted({k for k in table if table.count(k) > 1})]
    errors += [f"hidden-key table misses {k!r} (an INTERNAL or AUTO config row)" for k in sorted(want - set(table))]
    errors += [f"hidden-key table lists {k!r}, which is not an INTERNAL or AUTO config row" for k in sorted(set(table) - want)]
    return errors + hidden_env_errors(doc_text, table_src)


def hidden_env_errors(doc_text: str, table_src: str) -> list[str]:
    """`doctor`'s variable table must hold exactly the env rows the inventory hides."""
    found = re.search(r"HIDDEN_ENV_VARS: &\[&str\] = &\[(.*?)\];", table_src, re.S)
    if found is None:
        return [f"{rel(HIDDEN_TABLE)}: no HIDDEN_ENV_VARS table"]
    names = re.findall(r'"([^"]+)"', found.group(1))
    hidden = {r.id for r in parse_doc(doc_text) if r.surface == "env" and r.cls in {"INTERNAL", "AUTO"}}
    out = [f"variable table repeats {n!r}" for n in sorted({n for n in names if names.count(n) > 1})]
    out += [f"variable table lacks {n!r}, a hidden env row" for n in sorted(hidden - set(names))]
    out += [f"variable table holds {n!r}, not a hidden env row" for n in sorted(set(names) - hidden)]
    return out + debug_only_errors(doc_text, found.group(1))


# The inventory's own words for a hook a debug build reads and a release build compiles out (the row test the
# release check's suite uses: scripts/release/test_grep_no_test_hook.py, Inventory).
DEBUG_ONLY_HOOK = "test hook compiled into debug builds only"
DEBUG_ONLY_CFG = "#[cfg(debug_assertions)]"


def debug_only_errors(doc_text: str, table_body: str) -> list[str]:
    """Each debug-only hook entry has the debug-assertions cfg line directly above it, and no other entry has one,
    so an entry is in a build exactly when the hook it names is (scripts/release/grep_no_test_hook.sh)."""
    hooks = {r.id for r in parse_doc(doc_text)
             if r.surface == "env" and r.cls == "INTERNAL" and r.reason.startswith(DEBUG_ONLY_HOOK)}
    # Code only: a trailing `//` comment is dropped and a comment line skipped, since a Rust attribute applies to the
    # next item across comments. The names hold no `//`, so the split cannot cut one.
    lines = [code for code in (line.split("//", 1)[0].strip() for line in table_body.split("\n")) if code]
    out = []
    for i, line in enumerate(lines):
        # A line holds one or more entries; a cfg line above it gates only the first, as a Rust attribute applies to
        # the next element.
        if not re.fullmatch(r'(?:"[^"]+"\s*,?\s*)+', line):
            if '"' in line:
                out.append(f"variable table: cannot read the entry line {line!r}; write plain quoted entries")
            continue
        gated = i > 0 and lines[i - 1] == DEBUG_ONLY_CFG
        for j, name in enumerate(re.findall(r'"([^"]+)"', line)):
            this_gated = gated and j == 0
            if name in hooks and not this_gated:
                out.append(f"variable table: {name!r} is a debug-only test hook; put {DEBUG_ONLY_CFG} directly above it")
            elif this_gated and name not in hooks:
                out.append(f"variable table: {name!r} is not a debug-only test hook; drop the {DEBUG_ONLY_CFG} above it")
    return out


def remap_citations(doc_text: str, base_lines, root: Path = ROOT) -> tuple[str, list[str]]:
    """Move each cli row's cited line to where a diff from `base_lines(path)` to the file now puts it.

    Only the line number changes. A row whose old line was deleted or changed is left as written
    and listed, so a person decides it; a row whose file did not shift stays byte for byte.
    The mapping is from the base ref to the working file, so run it once per code change: a
    second run against the same base moves the rows again."""
    maps: dict[str, dict[int, int] | None] = {}
    text, listed = doc_text.split("\n"), []
    for r in parse_doc(doc_text):
        if r.surface != "cli":
            continue
        path, _, n = r.defined.partition(":")
        if path not in maps:
            old, new_file = base_lines(path), root / path
            new = new_file.read_text(encoding="utf-8").split("\n") if new_file.is_file() else None
            ops = difflib.SequenceMatcher(None, old, new, autojunk=False).get_opcodes() if old and new else []
            maps[path] = None if old is None or new is None else {
                i1 + k + 1: j1 + k + 1 for tag, i1, i2, j1, _ in ops if tag == "equal" for k in range(i2 - i1)
            }
        moved = maps[path].get(int(n)) if maps[path] is not None and n.isdigit() else None
        if moved is None:
            listed.append(f"line {r.lineno}: cli item {r.id!r} cites {r.defined!r}, whose line is gone or changed")
        elif moved != int(n):
            # Only inside the row's `Defined at` cell, found by its table header.
            parts = re.split(r"(?<!\\)\|", text[r.lineno - 1])
            parts[r.cell + 1] = parts[r.cell + 1].replace(f"{path}:{n}", f"{path}:{moved}", 1)
            text[r.lineno - 1] = "|".join(parts)
    return "\n".join(text), listed


def git_base_lines(ref: str):
    """`path -> that file's lines at git ref `ref``, `None` when the ref has no such file."""

    def lines(path: str) -> list[str] | None:
        shown = subprocess.run(["git", "-C", str(ROOT), "show", f"{ref}:{path}"], capture_output=True, text=True)
        return shown.stdout.split("\n") if shown.returncode == 0 else None

    return lines


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--list", choices=sorted(EXTRACTORS), help="print one surface's extracted items")
    ap.add_argument("--doc", type=Path, default=DOC)
    ap.add_argument("--summary", action="store_true", help="print class counts per surface from the doc")
    ap.add_argument("--write-public-api", action="store_true", help=f"rewrite {rel(PUBLIC_API)} from the code")
    ap.add_argument(
        "--fix-citations", metavar="BASE", help="move each cli row's cited line to where the diff from git ref BASE puts it"
    )
    args = ap.parse_args(argv)
    if args.fix_citations:
        text, listed = remap_citations(args.doc.read_text(encoding="utf-8"), git_base_lines(args.fix_citations))
        args.doc.write_text(text, encoding="utf-8")
        for line in listed:
            print(line, file=sys.stderr)
        return 1 if listed else 0
    if args.write_public_api:
        write_public_api()
        return 0
    if args.summary:
        table: dict[str, dict[str, int]] = {}
        for r in parse_doc(args.doc.read_text(encoding="utf-8")):
            table.setdefault(r.surface, {}).setdefault(r.cls, 0)
            table[r.surface][r.cls] += 1
        print("surface  " + "  ".join(f"{c:>8}" for c in sorted(CLASSES)) + "     total")
        for surface in SURFACES:
            row = table.get(surface, {})
            print(f"{surface:<8} " + "  ".join(f"{row.get(c, 0):>8}" for c in sorted(CLASSES)) + f"  {sum(row.values()):>8}")
        return 0
    if args.list:
        for e in EXTRACTORS[args.list]():
            print(f"{e.id}\t{e.file}:{e.line}\t{e.note}")
        return 0
    extracted = extract_all()
    errors = check(args.doc.read_text(encoding="utf-8"), extracted)
    errors += lib_documented()
    errors += public_api_errors()
    errors += cli_cite_errors(args.doc.read_text(encoding="utf-8"))
    errors += check_hidden_table(args.doc.read_text(encoding="utf-8"), HIDDEN_TABLE.read_text(encoding="utf-8"))
    for line in errors:
        print(line, file=sys.stderr)
    counts = ", ".join(f"{s} {len(v)}" for s, v in extracted.items())
    if errors:
        print(f"surface inventory: {len(errors)} problem(s); extracted {counts}", file=sys.stderr)
        return 1
    elsewhere = ", ".join(sorted(MEMBERSHIP_ELSEWHERE))
    print(f"surface inventory complete: {counts}; {elsewhere} membership is checked by its Rust test")
    return 0


if __name__ == "__main__":
    sys.exit(main())
