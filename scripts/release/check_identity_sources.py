#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Every production construction of a caller identity is one of the allowed
sites (MIK-8286, identity-collapse).

A caller identity that names no one (an empty subject, a certificate with no
SAN URI and no CN) merges every such caller in every key built from it. The
fix refuses such identities where they are MADE, so this check pins where
they may be made: struct literals of `VerifiedIdentity`, `GrantSubject` and
`CertIdentity`, and calls of `GrantSubject::new`, in production code, each
inside an allowed function. Anything else fails, so a new source must either
go through `VerifiedIdentity::checked` / `GrantSubject::checked` or be added
here with a reason a reviewer reads.

Test code is found structurally: the module tree is walked from
`src/lib.rs` and `src/main.rs`, `#[path]` modules followed, and `#[cfg(test)]`
carried from a gated declaration to its file. Item-level `#[cfg(test)]` gates
only its own item. File names decide nothing.

Known limit: deserialization whose target type is inferred with no identity
type written on the statement or in the function's return type (a bare
`let x = serde_json::from_str(s)?` used later) is not seen; a lexical check
cannot know that type. The checked constructors and the stored-token
read-back check still refuse a nameless identity wherever it is used.

Known over-reach (the statement-slicing limit, H6 in the identity-guard
review table): a read-back's statement is cut at the next `;`, so a read whose
statement has none before its fn ends (a `match` on the read) runs on into the
next fn and is flagged by a carrier named there. `parse_journal` is flagged
this way: it reads `JournalEntry`, which holds ids and digests and no identity
type. It over-flags and never hides a carrier, so the row stays listed.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from functools import cache
from pathlib import Path

# The one shared test-only judgement (MIK-9387.TCFG.2).
_READER = Path(__file__).resolve().parents[2] / "scripts/dev/check-orphan-test-modules.py"
_spec = importlib.util.spec_from_file_location("check_orphan_test_modules", _READER)
_orphan = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_orphan)

# `GrantSubject::new` is the fallible constructor (names_someone), so each
# production call is checked; each site stays listed until this rule is
# retired.
NEW_IS_CHECKED = "new is the checked constructor (names_someone)"

# (file, enclosing fn, construct) -> why it may build an identity directly.
ALLOWED = {
    ("src/key_server/oidc/verified.rs", "checked", "VerifiedIdentity {"): "the checked constructor",
    ("src/identity_grants/subject.rs", "new", "GrantSubject {"): "the one literal, in the checked constructor",
    ("src/mtls/identity/cert.rs", "parse", "CertIdentity {"): "the production parser; `from_verified_peer` refuses what it builds when it names no one",
    ("src/decisions/mod.rs", "access_key", "GrantSubject::new("): NEW_IS_CHECKED,
    ("src/decisions/mod.rs", "covered", "GrantSubject::new("): NEW_IS_CHECKED,
    ("src/decisions/mod.rs", "denial_from_record", "GrantSubject::new("): NEW_IS_CHECKED,
    ("src/gateway/meta_mcp/invoke/budget.rs", "grant_subject_from_api_key", "GrantSubject::new("): NEW_IS_CHECKED,
    ("src/gateway/router/identity.rs", "grant_subject_from_cert_identity", "GrantSubject::new("): NEW_IS_CHECKED,
    ("src/gateway/router/identity.rs", "grant_subject_from_oauth_agent", "GrantSubject::new("): NEW_IS_CHECKED,
    ("src/gateway/router/identity.rs", "grant_subject_from_verified_identity", "GrantSubject::new("): NEW_IS_CHECKED,
    ("src/gateway/router/identity.rs", "trusted_proxy_identity", "GrantSubject::new("): NEW_IS_CHECKED,
    ("src/gateway/ui/admin_audit.rs", "caller_who", "GrantSubject::new("): NEW_IS_CHECKED,
    ("src/gateway/ui/admin_audit.rs", "recorded", "GrantSubject::new("): NEW_IS_CHECKED,
    ("src/gateway/ui/events.rs", "admitted", "GrantSubject::new("): NEW_IS_CHECKED,
    ("src/gateway/ui/tool_call.rs", "via_label", "GrantSubject::new("): NEW_IS_CHECKED,
    ("src/identity_grants/subject.rs", "try_from", "GrantSubject::new("): NEW_IS_CHECKED,
}
# Grant-file RULE targets (operator input, not a caller identity): the CLI is
# the binary crate and cannot see the crate-internal `checked`.
RULE_SITES = {"src/commands/identity.rs"}
CONSTRUCTS = ("VerifiedIdentity {", "GrantSubject {", "CertIdentity {", "GrantSubject::new(")
DEFINITION = re.compile(r"\b(struct|enum|impl(<[^>]*>)?|for|trait)\s+$")


RAW_STRING = re.compile(r'b?r(#*)"')
CHAR = re.compile(r"'(\\.|[^\\'])'")


@cache  # by text, so a changed file is masked again; the module walk and the scan both ask for every file
def mask(text: str) -> str:
    """`text` with comments, strings and char literals blanked (newlines kept)."""
    # Matched in place: a slice from each position on would copy the rest of the file once per character.
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(re.sub(r"[^\n]", " ", text[i:j]))
            i = j
        elif (m := RAW_STRING.match(text, i)) and (i == 0 or not text[i - 1].isalnum()):
            end = text.find('"' + m.group(1), i + len(m.group(0)))
            j = n if end < 0 else end + 1 + len(m.group(1))
            out.append(re.sub(r"[^\n]", " ", text[i:j]))
            i = j
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(re.sub(r"[^\n]", " ", text[i : j + 1]))
            i = j + 1
        elif c == "'" and (m := CHAR.match(text, i)):
            out.append(" " * len(m.group(0)))
            i += len(m.group(0))
        else:
            out.append(c)
            i += 1
    return "".join(out)


def block_end(code: str, start: int) -> int:
    """Index just past the item that starts at `start` (`;` or a braced body)."""
    depth = 0
    for j in range(start, len(code)):
        if code[j] == "{":
            depth += 1
        elif code[j] == "}":
            depth -= 1
            if depth == 0:
                return j + 1
        elif code[j] == ";" and depth == 0:
            return j + 1
    return len(code)


MOD_DECL = re.compile(r"(?:pub(?:\([^)]*\))?\s+)?mod\s+(?:r#)?(\w+)\s*;")
# The attribute block written directly above an item.
ATTR_BLOCK = re.compile(r"(?:#\[[^\]]*\]\s*)+$")


def gated_spans(code: str) -> list[tuple[int, int]]:
    """Spans of items whose `#[cfg(..)]` compiles only under test (the shared
    reader: `all(test, ..)` yes, `any(test, unix)` no)."""
    spans = []
    for m in re.finditer(r"#\[cfg\(([^\]]*)\)\]", code):
        if not _orphan.cfg_is_test(m.group(1)):
            continue
        k = m.end()
        while (a := re.match(r"\s*#\[[^\]]*\]", code[k:])):
            k += a.end()
        spans.append((m.start(), block_end(code, k)))
    return spans


def module_files(root: Path) -> dict[Path, bool]:
    """Every module file reachable from the crate roots -> whether it is test-only."""
    seen: dict[Path, bool] = {}
    todo = [(root / "src/lib.rs", False), (root / "src/main.rs", False)]
    todo += [(p, False) for p in sorted((root / "src/bin").glob("*.rs"))]
    while todo:
        path, test = todo.pop()
        # Skip a revisit unless it upgrades a test-only file to production:
        # production reachability wins, whatever order the walk finds it in.
        if not path.exists() or (path in seen and (test or not seen[path])):
            continue
        # A file whose leading inner attributes make it test-only, and so its
        # children (the shared reader's rule).
        test = test or _orphan.file_is_test(path)
        if path in seen and (test or not seen[path]):
            continue
        seen[path] = test
        code = mask(path.read_text(encoding="utf-8"))
        gated = gated_spans(code)
        inline = [
            (im.group(1), im.end() - 1, block_end(code, im.end() - 1))
            for im in re.finditer(r"\bmod\s+(\w+)\s*\{", code)
        ]
        for m in MOD_DECL.finditer(code):
            child_test = test or any(s <= m.start() < e for s, e in gated)
            nest = [n for n, s, e in inline if s < m.start() < e]
            # The `#[path]` attribute directly above THIS declaration (the raw
            # text: masking blanks the string). Two `cfg` alternatives may
            # declare one name with different paths.
            raw = path.read_text(encoding="utf-8")
            block = ATTR_BLOCK.search(raw[: m.start()].rstrip())
            pm = re.search(r'#\[path\s*=\s*"([^"]+)"\]', block.group(0)) if block else None
            name = m.group(1)
            base = path.parent if path.name in ("lib.rs", "main.rs", "mod.rs") else path.with_suffix("")
            for inner in nest:
                base = base / inner
            if pm:
                child = (path.parent if not nest else base) / pm.group(1)
            else:
                child = base / f"{name}.rs"
                if not child.exists():
                    child = base / name / "mod.rs"
            todo.append((child.resolve(), child_test))
    return seen


FN = re.compile(r"\bfn\s+(\w+)")


def enclosing_fn(code: str, at: int) -> str:
    """The name of the innermost `fn` whose body contains `at`, else ''."""
    best, best_start = "", -1
    for m in FN.finditer(code, 0, at):
        brace = code.find("{", m.end())
        if brace < 0 or brace > at:
            continue
        if block_end(code, m.start()) > at and m.start() > best_start:
            best, best_start = m.group(1), m.start()
    return best


IMPL = re.compile(r"\bimpl(?:<[^>{]*>)?\s+(?:[\w:<>]+\s+for\s+)?(?:[\w:]+::)?(VerifiedIdentity|GrantSubject|CertIdentity)\b[^{;]*\{")


def self_literals(code: str) -> list[tuple[int, str]]:
    """`Self {` literals inside an impl block of an identity type."""
    out = []
    for im in IMPL.finditer(code):
        start = im.end() - 1
        end = block_end(code, start)
        for m in re.finditer(r"(?<!->)(?<!-> )\bSelf\s*\{", code[start:end]):
            out.append((start + m.start(), f"{im.group(1)} {{"))
        if im.group(1) == "GrantSubject":
            for m in re.finditer(r"\bSelf\s*::\s*new\s*\(", code[start:end]):
                out.append((start + m.start(), "GrantSubject::new("))
    return out


TYPES = ("VerifiedIdentity", "GrantSubject", "CertIdentity")
RENAMED = re.compile(r"\b(" + "|".join(("VerifiedIdentity", "GrantSubject", "CertIdentity")) + r")\s+as\s+(\w+)")
ALIAS = re.compile(r"\btype\s+\w+(?:<[^>]*>)?\s*=\s*(?:[\w:]+::)?(" + "|".join(TYPES) + r")\b")
# Deserialization from untrusted bytes into a caller identity, or a struct
# carrying one: each must be a listed read-back with its check site.
READ_BACK = re.compile(
    r"\b(?:serde_json|serde_yaml|toml|serde_yml)::from_(?:str|slice|value|reader)\b"
    # MIK-8425: the crate's YAML adapter, so routing a read through it does
    # not hide it from this check. `my_yaml::` and `serde_yaml::` do not
    # match this branch (no word boundary before `yaml`).
    r"|\b(?:crate::)?yaml::(?:from_str_loose|from_str|from_value|documents)\b"
)
READ_BACKS = {
    # RULE data: operator input naming who a grant or a capability is for,
    # never a request's identity. A rule may name anyone; checking happens
    # where a request's identity is made (MIK-8286 design 2.5).
    ("src/capability/parser.rs", "parse_capability"): "rule: a definition's identity_owner",
    ("src/capability/file_writer_headers.rs", "check"): "rule: the editor judges a submitted definition's credential headers; its identity_owner is rule data, never a request's identity",
    ("src/identity_grants.rs", "read_identity_grants_file_with_bytes"): "rule: the grant file, with the bytes its config revision digests",
    ("src/identity_grants/journal.rs", "parse_journal"): "reads JournalEntry (ids and digests, no identity); flagged by statement slicing past the fn end, see the module docstring",
    ("src/identity_grants_matching.rs", "parse_refusal"): "rule: grant-file error report; reads RawGrantFile, whose raw subjects become GrantSubject only through GrantSubject::new in TryFrom",
    ("src/identity_grants_matching.rs", "remainder_error"): "rule: grant-file error report; reads RawGrantFile after the bare rows are set to any, whose raw subjects become GrantSubject only through GrantSubject::new in TryFrom",
}


def carriers(texts: dict[str, str]) -> set[str]:
    """Every name that may denote a caller identity, to a fixed point: the
    identity types; a struct, enum or union serde can build (a derive or a
    manual `impl Deserialize`) whose item, header and generic defaults
    included, names one; a `use ... X as N` of one; a `type N = ...` whose
    item names one. Names, never resolved paths: two types sharing a name
    both count, so a namesake can only add a flag, never hide one. A site
    that is flagged without reading an identity is listed in READ_BACKS."""
    found = set(TYPES)
    manual = {
        m.group(1)
        for code in texts.values()
        for m in re.finditer(r"\bimpl\b[^{;]*\bDeserialize\b[^{;]*\bfor\s+(?:[\w:]+::)?(?:r#)?(\w+)", code)
    }
    while True:
        grown = set(found)
        word = re.compile(r"\b(?:" + "|".join(map(re.escape, sorted(found))) + r")\b")
        for code in texts.values():
            for sm in re.finditer(r"\b(?:struct|enum|union)\s+(?:r#)?(\w+)", code):
                before = re.sub(r"pub(\([^)]*\))?\s*$", "", code[: sm.start()].rstrip()).rstrip()
                derives = ATTR_BLOCK.search(before)
                if not (derives and "Deserialize" in derives.group(0)) and sm.group(1) not in manual:
                    continue
                if word.search(code[sm.end() : block_end(code, sm.end())]):
                    grown.add(sm.group(1))
            for um in re.finditer(r"\buse\b[^;]*;", code):
                for am in re.finditer(r"\b(?:r#)?(\w+)\s+as\s+(?:r#)?(\w+)\b", um.group(0)):
                    if am.group(1) in found:
                        grown.add(am.group(2))
            for tm in re.finditer(r"\btype\s+(?:r#)?(\w+)", code):
                if word.search(code[tm.end() : block_end(code, tm.end())]):
                    grown.add(tm.group(1))
        # A raw type that converts into a carrier is identity data too.
        grown |= raw_identities(texts, found)
        if grown == found:
            return found
        found = grown


# `impl From<X> for Y` / `impl TryFrom<X> for Y`, X and Y by their last path
# segment: the conversion that turns raw input X into Y. X may be borrowed
# (`&X`, `&'a X`, `&mut X`) and may carry a lifetime or type arguments
# (`X<'a>`, `X<String>`); the crate type's own name is what is captured.
CONVERSION = re.compile(
    r"\bimpl\b[^{;]*?\b(?:Try)?From\s*<\s*(?:&\s*(?:'\w+\s+)?(?:mut\s+)?)?(?:[\w:]+::)?(?:r#)?(\w+)\s*(?:<[^>]*>)?\s*>\s*for\s+(?:[\w:]+::)?(?:r#)?(\w+)"
)


def raw_identities(texts: dict[str, str], found: set[str]) -> set[str]:
    """RAW_IDENTITY, derived: every type this crate defines that converts by
    `From`/`TryFrom` into a carrier in `found`. Such a type is identity data
    before its check (a grant file's raw subject is one), so reading bytes
    into it, or into anything holding it, is a read-back like any other.
    Crate-defined only: a conversion from `String` or `&str` would otherwise
    make every string a carrier. A `type` alias or a `use .. as` rename of a
    crate type counts as crate-defined, to a fixed point, so a conversion
    written through either is still seen.

    Limit, stated: only `From`/`TryFrom` impls are read. A free function that
    turns a raw type into a carrier does not make that type identity data
    here; such a function is a review question."""
    defined = {
        m.group(1)
        for code in texts.values()
        for m in re.finditer(r"\b(?:struct|enum|union)\s+(?:r#)?(\w+)", code)
    }
    # alias -> the crate type it names, so a raw alias marks its type too.
    target: dict[str, str] = {}
    while True:
        grown = set(defined)
        for code in texts.values():
            for m in re.finditer(r"\btype\s+(?:r#)?(\w+)(?:<[^>]*>)?\s*=\s*(?:[\w:]+::)?(?:r#)?(\w+)", code):
                if m.group(2) in defined:
                    grown.add(m.group(1))
                    target[m.group(1)] = m.group(2)
            for um in re.finditer(r"\buse\b[^;]*;", code):
                for am in re.finditer(r"\b(?:r#)?(\w+)\s+as\s+(?:r#)?(\w+)\b", um.group(0)):
                    if am.group(1) in defined:
                        grown.add(am.group(2))
                        target[am.group(2)] = am.group(1)
        if grown == defined:
            break
        defined = grown
    raw = {
        m.group(1)
        for code in texts.values()
        for m in CONVERSION.finditer(code)
        if m.group(2) in found and m.group(1) in defined
    }
    # A raw alias's own type holds the same data under its first name.
    pending = list(raw)
    while pending:
        name = target.get(pending.pop())
        if name is not None and name not in raw:
            raw.add(name)
            pending.append(name)
    return raw


def unreached(root: Path, files: dict[Path, bool]) -> list[str]:
    """Rust files under src/ the module walk never reached: fail closed."""
    return sorted(
        p.relative_to(root).as_posix()
        for p in (root / "src").rglob("*.rs")
        if p.resolve() not in files
    )


def scan(root: Path) -> tuple[list[str], set[tuple[str, str]]]:
    """The violations in the tree at `root`, and every read-back site it flags."""
    root = root.resolve()
    files = module_files(root)
    found = [f"{rel}: not reached from any crate root; cannot tell production from test" for rel in unreached(root, files)]
    texts = {
        path.relative_to(root).as_posix(): mask(path.read_text(encoding="utf-8"))
        for path, test in files.items()
        if not test
    }
    carrier = carriers(texts)
    names = re.compile(r"\b(" + "|".join(sorted(carrier)) + r")\b")
    flagged: set[tuple[str, str]] = set()
    for rel, code in sorted(texts.items()):
        gated = gated_spans(code)
        for m in RENAMED.finditer(code):
            if not any(s <= m.start() < e for s, e in gated):
                line = code.count("\n", 0, m.start()) + 1
                found.append(f"{rel}:{line}: `{m.group(1)}` imported as `{m.group(2)}` hides its constructions from this check")
        for m in ALIAS.finditer(code):
            if not any(s <= m.start() < e for s, e in gated):
                line = code.count("\n", 0, m.start()) + 1
                found.append(f"{rel}:{line}: a type alias of `{m.group(1)}` hides its constructions from this check")
        for m in READ_BACK.finditer(code):
            if any(s <= m.start() < e for s, e in gated):
                continue
            fn = enclosing_fn(code, m.start())
            fm = [f for f in FN.finditer(code, 0, m.start()) if f.group(1) == fn]
            # The statement holding the call, plus the fn's signature (a call
            # in tail position takes its type from the return type).
            stmt_start = max(code.rfind(";", 0, m.start()), code.rfind("{", 0, m.start())) + 1
            stmt_end = code.find(";", m.end())
            header = code[fm[-1].start() : code.find("{", fm[-1].end())] if fm else ""
            signature = header.split("->", 1)[1] if "->" in header else ""
            scope = code[stmt_start : stmt_end if stmt_end > 0 else len(code)] + signature
            if names.search(scope):
                flagged.add((rel, fn))
                if (rel, fn) not in READ_BACKS:
                    line = code.count("\n", 0, m.start()) + 1
                    found.append(f"{rel}:{line}: fn `{fn or '<module>'}` deserializes a caller identity (or a struct carrying one) and is not a listed read-back")
        hits = []
        for construct in CONSTRUCTS:
            if construct.endswith("{"):
                pattern = r"\b" + re.escape(construct[:-2]) + r"\s*\{"
            else:
                pattern = r"\bGrantSubject\s*::\s*new\s*\("
            for m in re.finditer(pattern, code):
                before = code[max(0, m.start() - 40) : m.start()]
                if construct.endswith("{") and (
                    DEFINITION.search(before) or before.rstrip().endswith("->")
                ):
                    continue
                hits.append((m.start(), construct))
        hits += self_literals(code)
        for at, construct in sorted(hits):
            if any(s <= at < e for s, e in gated):
                continue
            fn = enclosing_fn(code, at)
            if (rel, fn, construct) in ALLOWED or (construct == "GrantSubject::new(" and rel in RULE_SITES):
                continue
            line = code.count("\n", 0, at) + 1
            found.append(f"{rel}:{line}: `{construct}` in fn `{fn or '<module>'}` builds an identity outside its checked constructor")
    return found, flagged


def violations(root: Path) -> list[str]:
    return scan(root)[0]


def stale_read_backs(flagged: set[tuple[str, str]]) -> list[str]:
    """READ_BACKS rows the repository scan no longer flags. A stale row left in
    place would silently admit whatever that fn deserializes next."""
    return [
        f"{rel}: listed read-back `{fn}` is no longer a flagged site; remove its READ_BACKS row"
        for rel, fn in sorted(set(READ_BACKS) - flagged)
    ]


def main(argv: list[str]) -> int:
    root = Path(argv[1]) if len(argv) > 1 else Path(__file__).resolve().parents[2]
    found, flagged = scan(root)
    bad = found + stale_read_backs(flagged)
    for line in bad:
        print(line)
    if bad:
        print(f"{len(bad)} identity construction(s) outside the allowed sites (MIK-8286). Build caller identities through VerifiedIdentity::checked / GrantSubject::checked.")
        return 1
    print("every identity construction is an allowed site")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
