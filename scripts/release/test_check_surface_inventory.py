#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Plain-assert checks for check_surface_inventory.py (MIK-8044).

Runs the real check over the repository, so CI fails while any surface item
is unclassified, and proves the check fails on each kind of gap.
"""

from __future__ import annotations

import re
import sys
import tempfile
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_surface_inventory as inv  # noqa: E402

DOC = """# x
## Surface: env
| Item | Class | Reason | Migration | Defined at |
|---|---|---|---|---|
| `A` | KEEP | needed | - | src/a.rs:1 |
| `B` | INTERNAL | test hook | test-only | src/b.rs:2 |
## Notes
| `C` | BOGUS | outside any surface table, ignored | - | x |
"""
EXTRACTED = {"env": [inv.Entry("A", "src/a.rs", 1), inv.Entry("B", "src/b.rs", 9)]}


# cli has no extractor here (its membership is tests/cli_surface_inventory.rs):
# its filler row is extracted by nothing and must sit under src/cli/.
FILLER = {s: [inv.Entry(f"x-{s}", "src/x.rs", 1)] for s in inv.EXTRACTORS if s != "env"}
FILLER_ROWS = "".join(
    f"## Surface: {s}\n| Item | Class | Reason | Migration | Defined at |\n|---|---|---|---|---|\n"
    f"| `x-{s}` | KEEP | filler | - | {'src/cli/x.rs:1' if s == 'cli' else 'src/x.rs:1'} |\n"
    for s in inv.SURFACES
    if s != "env"
)


def check(doc: str, extracted=None) -> list[str]:
    full = dict(FILLER)
    full.update(extracted if extracted is not None else EXTRACTED)
    return inv.check(doc + FILLER_ROWS, full)


def test_complete_doc_passes() -> None:
    assert check(DOC) == [], check(DOC)


def test_blank_or_missing_reason_fails() -> None:
    for placeholder in ("", "-", "—", "n/a", "N/A", "none", "?", "  "):
        doc = DOC.replace("| `A` | KEEP | needed |", f"| `A` | KEEP | {placeholder} |")
        assert any("'A' has no reason" in e for e in check(doc)), (placeholder, check(doc))
    no_col = DOC.replace("| Item | Class | Reason | Migration |", "| Item | Class | Migration |").replace(" needed |", "").replace(" test hook |", "")
    assert {"line 5: 'A' has no reason", "line 6: 'B' has no reason"} <= set(check(no_col)), check(no_col)


def test_missing_row_fails() -> None:
    errors = check(DOC, {"env": EXTRACTED["env"] + [inv.Entry("D", "src/d.rs", 4)]})
    assert any("unclassified 'D'" in e for e in errors), errors


def test_stale_row_fails() -> None:
    errors = check(DOC, {"env": EXTRACTED["env"][:1]})
    assert any("'B' no longer exists" in e for e in errors), errors


def test_bad_class_fails() -> None:
    errors = check(DOC.replace("| KEEP |", "| MAYBE |"))
    assert any("class 'MAYBE'" in e for e in errors), errors


def test_non_keep_without_migration_fails() -> None:
    errors = check(DOC.replace("| test-only |", "| - |"))
    assert any("no migration story" in e for e in errors), errors


def test_wrong_file_fails() -> None:
    errors = check(DOC.replace("src/b.rs:2", "src/z.rs:2"))
    assert any("is defined in src/b.rs" in e for e in errors), errors


def test_route_row_cites_its_constant() -> None:
    doc = """## Surface: routes
| Item | Class | Reason | Migration | Defined at |
|---|---|---|---|---|
| `/h` | KEEP | probes | - | src/gateway/routes.rs:HEALTH |
| `/hook` | KEEP | webhooks | - | src/gateway/webhooks/mod.rs:3 |
"""
    # `/hook` is a listener outside routes.rs: it keeps its file:line cite.
    routes = {
        "routes": [
            inv.Entry("/h", inv.ROUTES_FILE, 7, "HEALTH"),
            inv.Entry("/r", inv.ROUTES_FILE, 8, "READY"),
            inv.Entry("/hook", "src/gateway/webhooks/mod.rs", 3, "path from config"),
        ]
    }
    doc = doc.replace("| `/hook` |", "| `/r` | KEEP | probes | - | src/gateway/routes.rs:READY |\n| `/hook` |")
    filler = {k: v for k, v in FILLER.items() if k != "routes"}
    filler_routes = "## Surface: routes\n| Item | Class | Reason | Migration | Defined at |\n|---|---|---|---|---|\n| `x-routes` | KEEP | filler | - | src/x.rs:1 |\n"
    assert filler_routes in FILLER_ROWS
    rows = FILLER_ROWS.replace(filler_routes, "")
    run = lambda d: inv.check(DOC + d + rows, {**filler, **EXTRACTED, **routes})
    assert run(doc) == [], run(doc)
    # A line number, a missing name, a bare file, and another route's constant.
    for cite in ("src/gateway/routes.rs:7", "src/gateway/routes.rs:NOT_A_ROUTE", "src/gateway/routes.rs", "src/gateway/routes.rs:READY"):
        errors = run(doc.replace("src/gateway/routes.rs:HEALTH", cite))
        assert any(f"'/h' cites {cite!r}, want src/gateway/routes.rs:HEALTH" in e for e in errors), (cite, errors)


def test_duplicate_row_fails() -> None:
    dup = DOC.replace("| `B` |", "| `A` | KEEP | x | - | src/a.rs:1 |\n| `B` |")
    assert any("listed twice" in e for e in check(dup)), check(dup)


def test_empty_surface_fails() -> None:
    errors = inv.check(DOC + FILLER_ROWS, {**FILLER, "env": []})
    assert any("env: extractor returned no items" in e for e in errors), errors
    errors = inv.check(DOC + FILLER_ROWS, {k: v for k, v in FILLER.items()} | {"env": EXTRACTED["env"]} | {"lib": []})
    assert any("lib: extractor returned no items" in e for e in errors), errors


def test_route_with_named_handler_is_extracted() -> None:
    """A literal path is an item whatever its handler expression looks like."""
    import tempfile

    with tempfile.TemporaryDirectory(dir=inv.ROOT / "src") as tmp:
        f = Path(tmp) / "planted.rs"
        f.write_text(
            'fn r(h: H, s: S, n: Router) -> Router {\n'
            '    Router::new().route("/planted", h).route_service("/svc", s).nest("/nested", n)\n}\n',
            encoding="utf-8",
        )
        ids = {e.id for e in inv.extract_routes()}
    for path in ('"/planted"', '"/svc"', '"/nested"'):
        assert any(path in i for i in ids), (path, sorted(ids))


def test_route_expression_over_a_constant_is_an_item() -> None:
    import tempfile

    with tempfile.TemporaryDirectory(dir=inv.ROOT / "src") as tmp:
        (Path(tmp) / "planted.rs").write_text(
            'fn r() { x.route(routes::HEALTH.trim_end_matches("h"), h) . route ("/spaced", h); }\n',
            encoding="utf-8",
        )
        ids = {e.id for e in inv.extract_routes()}
    assert any("trim_end_matches" in i for i in ids), sorted(ids)
    assert any('"/spaced"' in i for i in ids), sorted(ids)


def test_lib_extractor_sees_async_const_fn_and_macros() -> None:
    import tempfile

    with tempfile.TemporaryDirectory(dir=inv.ROOT / "src") as tmp:
        f = Path(tmp) / "planted_lib.rs"
        f.write_text(
            "pub async fn planted_async() {}\npub const fn planted_const() {}\n"
            "#[macro_export]\nmacro_rules! planted_macro { () => {} }\n",
            encoding="utf-8",
        )
        ids = {e.id for e in inv.extract_lib(f)}
    assert {"mcp_gateway::planted_async", "mcp_gateway::planted_const", "mcp_gateway::planted_macro!"} <= ids, ids


def test_serde_tag_key_is_a_config_item() -> None:
    import tempfile

    with tempfile.TemporaryDirectory(dir=inv.ROOT / "src") as tmp:
        f = Path(tmp) / "planted_cfg.rs"
        f.write_text(
            "#[derive(Deserialize)]\n#[serde(tag = \"kind\")]\nenum PlantedMode { A { x: u8 } }\n",
            encoding="utf-8",
        )
        g = Path(tmp) / "planted_adj.rs"
        g.write_text(
            "#[derive(Deserialize)]\n#[serde(tag = \"t\", content = \"c\")]\nenum PlantedAdj { A { y: u8 } }\n",
            encoding="utf-8",
        )
        w = inv.ConfigWalker()
        w.walk_item(inv.parse_items(f)[0], "planted", "", ())
        w.walk_item(inv.parse_items(g)[0], "adj", "", ())
    assert {"planted.kind", "planted.x", "adj.t", "adj.c", "adj.c.y"} <= set(w.out), sorted(w.out)
    assert "adj.y" not in w.out, sorted(w.out)


def test_ufcs_route_and_extern_crate_are_items() -> None:
    import tempfile

    with tempfile.TemporaryDirectory(dir=inv.ROOT / "src") as tmp:
        (Path(tmp) / "planted.rs").write_text(
            'fn r() { Router::route(app, "/ufcs", h); Router::<()>::route(app, "/generic", h); }\n', encoding="utf-8"
        )
        lib = Path(tmp) / "planted_lib.rs"
        lib.write_text(
            "pub extern crate planted_dep;\npub extern crate planted_raw as planted_alias;\n"
            "pub const unsafe fn planted_cu() {}\n#[macro_export(local_inner_macros)]\nmacro_rules! planted_lim { () => {} }\n",
            encoding="utf-8",
        )
        lib.write_text(lib.read_text(encoding="utf-8") + "mod planted_mac;\npub mod r#planted_raw;\n#[path = \"planted_lib/elsewhere.rs\"]\nmod planted_pathed;\n#[cfg(test)]\nmod planted_t;\n", encoding="utf-8")
        (Path(tmp) / "planted_lib").mkdir()
        mac = "#[macro_export]\nmacro_rules! {} {{ () => {{}} }}\n"
        (Path(tmp) / "planted_lib" / "planted_mac.rs").write_text(mac.format("planted_nested"), encoding="utf-8")
        (Path(tmp) / "planted_lib" / "planted_raw.rs").write_text(mac.format("planted_rawmac"), encoding="utf-8")
        (Path(tmp) / "planted_lib" / "elsewhere.rs").write_text(mac.format("planted_pathmac"), encoding="utf-8")
        (Path(tmp) / "planted_lib" / "planted_t.rs").write_text(mac.format("planted_testonly"), encoding="utf-8")
        (Path(tmp) / "planted_orphan.rs").write_text(mac.format("planted_orphan"), encoding="utf-8")
        ids = {e.id for e in inv.extract_routes()}
        libs = {e.id for e in inv.extract_lib(lib)}
    assert any('"/ufcs"' in i for i in ids), sorted(ids)
    assert any('"/generic"' in i for i in ids), sorted(ids)
    assert {"mcp_gateway::planted_nested!", "mcp_gateway::planted_rawmac!", "mcp_gateway::planted_pathmac!"} <= libs, sorted(libs)
    assert not {"mcp_gateway::planted_testonly!", "mcp_gateway::planted_orphan!"} & libs, sorted(libs)
    assert {"mcp_gateway::planted_dep", "mcp_gateway::planted_alias", "mcp_gateway::planted_cu", "mcp_gateway::planted_lim!"} <= libs, libs


def test_versioned_route_constant_is_read() -> None:
    names = [n for n, _, _ in inv.route_constants('owned_routes! {\n    HEALTH_V2 = "/v2/health",\n}')]
    assert names == ["HEALTH_V2"], names


def test_unresolved_route_constant_is_an_item() -> None:
    import tempfile

    with tempfile.TemporaryDirectory(dir=inv.ROOT / "src") as tmp:
        (Path(tmp) / "planted.rs").write_text("fn r() { x.route(routes::NOT_DECLARED_V9, h); }\n", encoding="utf-8")
        ids = {e.id for e in inv.extract_routes()}
    assert any(i.startswith("unresolved routes::NOT_DECLARED_V9") for i in ids), sorted(ids)


def test_not_http_route_allowlist_is_live() -> None:
    """Every allowlisted non-HTTP `.route(` call still exists, so the list cannot rot."""
    for file, arg in inv.NOT_HTTP_ROUTES:
        code, _ = inv.prod_scan(inv.ROOT / file)
        assert re.search(rf"\.route\(\s*{re.escape(arg)}\s*,", code), (file, arg)


def test_backend_keys_match_strict_keys_oracle() -> None:
    """Direct `backends.<name>` children equal the hand list in strict_keys.rs."""
    code = (inv.SRC / "config/strict_keys.rs").read_text(encoding="utf-8")
    want = set()
    for const in ("KNOWN_BACKEND_KEYS", "A2A_BACKEND_KEYS"):
        body = re.search(rf"const {const}: &\[&str\] = &\[(.*?)\];", code, re.S).group(1)
        want |= set(re.findall(r'"([^"]+)"', re.sub(r"//[^\n]*", "", body)))
    retired = {"idle_timeout", "circuit_breaker", "transport"}
    got = {
        e.id.split(".")[2]
        for e in inv.extract_config()
        if e.id.startswith("backends.<name>.") and e.id.count(".") == 2
    }
    assert got - retired == want, (sorted(got - retired - want), sorted(want - got))


def test_placeholder_reasons_fail() -> None:
    # MIK-8077.1/.2: every listed placeholder, plus the spellings reviewers found.
    words = set(inv.PLACEHOLDER_REASONS) | {"TODO", "TBD", "FIXME", "XXX", "later", "pending"}
    for word in sorted(words) + ["Todo", "tbd.", "FIXME!", "Pending"]:
        doc = DOC.replace("| `A` | KEEP | needed |", f"| `A` | KEEP | {word} |")
        assert any("'A' has no reason" in e for e in check(doc)), (word, check(doc))


def test_real_reasons_with_punctuation_pass() -> None:
    # MIK-8077.3: acronyms and punctuation are not placeholders.
    for reason in ("A2A transport (MIK-8063)", "TLS cert path", "later-stage hook, kept for tests"):
        doc = DOC.replace("| `A` | KEEP | needed |", f"| `A` | KEEP | {reason} |")
        assert check(doc) == [], (reason, check(doc))


def test_annotation_keys_are_config_rows() -> None:
    # MIK-8077.7: `_` and `x-` keys load at any level; tightening that must fail the gate.
    config = {e.id for e in inv.extract_config()}
    assert {"_*", "x-*"} <= config, sorted(i for i in config if "*" in i)
    rows = getattr(inv, "annotation_rows", None)
    assert rows is not None, "no annotation-key extractor"
    code = (inv.SRC / "config/strict_keys.rs").read_text(encoding="utf-8")
    narrowed = code.replace(' || key.starts_with("x-")', "")
    assert {e.id for e in rows(code, inv.SRC / "config/strict_keys.rs")} == {"_*", "x-*"}
    assert {e.id for e in rows(narrowed, inv.SRC / "config/strict_keys.rs")} == {"_*"}
    # Fails closed on a body it cannot read and on a removed call site (review r1).
    both = code.replace(' || key.starts_with("x-")', ' && key.starts_with("x-")')
    assert [e.id for e in rows(both, inv.SRC / "config/strict_keys.rs")][0].startswith("is_annotation: unrecognised"), both
    one_site = code.replace("} else if is_annotation(key) {", "} else if false {", 1)
    assert one_site != code
    sk = inv.SRC / "config/strict_keys.rs"
    # Review d2: a removed, negated, narrowed or literal-substituted branch all fail closed.
    for mutated in (
        one_site,
        code.replace("} else if is_annotation(key) {", "} else if !is_annotation(key) {", 1),
        code.replace("} else if is_annotation(key) {", "} else if is_annotation(key) && key.len() > 9 {", 1),
        code.replace("} else if is_annotation(key) {", '} else if "is_annotation(key) {".is_empty() {', 1),
        code.replace("            && is_annotation(leaf)\n", "            && is_annotation(leaf)\n            && leaf.len() > 9\n", 1),
        # Review d3: a narrowing predicate before the call, in either loader.
        code.replace("            && is_annotation(leaf)\n", "            && leaf.len() > 9\n            && is_annotation(leaf)\n", 1),
        code.replace("} else if is_annotation(key) {", "} else if key.len() > 9 && is_annotation(key) {", 1),
        # Review d4: a rejection added after the insert, in either loader.
        code.replace("ignored.insert(path, Ignored::Annotation);\n        } else if", "ignored.insert(path, Ignored::Annotation);\n            return;\n        } else if", 1),
        code.replace("ignored.insert(path, Ignored::Annotation);\n                } else {", "ignored.insert(path, Ignored::Annotation);\n                    found.insert(path, None);\n                } else {", 1),
    ):
        assert mutated != code
        got = [e.id for e in rows(mutated, sk)]
        assert got == ["is_annotation: accepting branches changed, re-read the annotation rows"], got


def test_cli_membership_is_the_rust_tests_and_row_format_stays() -> None:
    # Membership: tests/cli_surface_inventory.rs only; there is no cli extractor
    # here. Row format (class, reason, migration, one row per item, defined under
    # src/cli/) is checked as for every table.
    head = "## Surface: cli\n| Item | Class | Reason | Migration | Defined at |\n|---|---|---|---|---|\n"
    full = {s: [inv.Entry(f"x-{s}", "src/x.rs", 1)] for s in inv.EXTRACTORS}
    rows = "".join(f"## Surface: {s}\n| Item | Class | Reason | Migration | Defined at |\n|---|---|---|---|---|\n| `x-{s}` | KEEP | filler | - | src/x.rs:1 |\n" for s in full)
    good = head + "| `x --config` | KEEP | path | - | src/cli/mod.rs:1 |\n| `x --help` | KEEP | clap-generated | - | src/cli/mod.rs:1 |\n"
    assert inv.check(good + rows, full) == [], inv.check(good + rows, full)
    assert "cli" not in inv.EXTRACTORS, "no second cli extractor"
    for gone in ("extract_cli", "CliWalker", "cli_root_rows"):
        assert not hasattr(inv, gone), f"{gone} is back: cli membership is the Rust test's"
    try:
        inv.main(["--list", "cli"])
    except SystemExit as exc:
        assert exc.code == 2, f"--list cli exits {exc.code}, want argparse's 2"
    else:
        raise AssertionError("--list cli must be refused by argparse")
    no_rows = head
    assert inv.check(no_rows + rows, full) == [], "a missing cli row is the Rust test's to report, and no 'no items' error"
    elsewhere = good.replace("src/cli/mod.rs:1 |\n| `x --help`", "src/other.rs:1 |\n| `x --help`")
    assert any("want src/cli/" in e for e in inv.check(elsewhere + rows, full)), inv.check(elsewhere + rows, full)
    no_reason = good.replace("| clap-generated |", "| - |")
    assert any("has no reason" in e for e in inv.check(no_reason + rows, full))
    bad_class = good.replace("| `x --config` | KEEP |", "| `x --config` | BOGUS |")
    assert any("has class 'BOGUS'" in e for e in inv.check(bad_class + rows, full))
    no_migration = good.replace("| `x --config` | KEEP | path | - |", "| `x --config` | INTERNAL | path | - |")
    assert any("has no migration story" in e for e in inv.check(no_migration + rows, full))
    twice = good + "| `x --help` | KEEP | clap-generated | - | src/cli/mod.rs:1 |\n"
    assert any("listed twice" in e for e in inv.check(twice + rows, full))

CITE_SRC = """pub struct Cli {
    /// The config file
    #[arg(short, long, global = true)]
    pub config: Option<PathBuf>,
}

pub enum Command {
    /// Add a backend
    Add {
        /// Where to send it
        #[arg(
            long = "gateway",
            short_alias = 'u',
        )]
        url: Option<String>,
        #[arg(short, long)]
        quiet: bool,
    },
}
"""


def test_a_cli_cite_must_still_declare_its_item() -> None:
    import tempfile

    tmp = tempfile.TemporaryDirectory()
    tmp_path = Path(tmp.name)
    (tmp_path / "src" / "cli").mkdir(parents=True)
    (tmp_path / "src" / "cli" / "mod.rs").write_text(CITE_SRC)
    head = "## Surface: cli\n| Item | Class | Reason | Migration | Defined at |\n|---|---|---|---|---|\n"

    def errors(*rows: tuple[str, int]) -> list[str]:
        body = "".join(f"| `{item}` | KEEP | why | - | src/cli/mod.rs:{n} |\n" for item, n in rows)
        return inv.cli_cite_errors(head + body, tmp_path)

    good = [
        ("mcp-gateway", 1),  # the root's struct
        ("mcp-gateway --config", 4),  # the field
        ("mcp-gateway -c", 4),  # a bare `short`: the field's first letter
        ("mcp-gateway add", 9),  # the command's variant
        ("mcp-gateway add --help", 9),  # clap's help flag cites its command
        ("mcp-gateway add --gateway", 15),  # a renamed long, in a multi-line attribute above the field
        ("mcp-gateway add -u", 15),  # a short alias in that attribute
        ("mcp-gateway add -q", 17),  # a bare `short` on the next field
    ]
    assert errors(*good) == [], errors(*good)
    stale = errors(("mcp-gateway --config", 9), ("mcp-gateway add --gateway", 17), ("mcp-gateway add -c", 17))
    assert len(stale) == 3 and all("does not declare it" in e for e in stale), stale
    gone = errors(("mcp-gateway add", 99))
    assert len(gone) == 1 and "no line of a file" in gone[0], gone


def test_repository_inventory_is_complete() -> None:
    assert inv.main([]) == 0, "docs/design/surface-4.0.md misses surface items; see stderr"


HIDDEN_DOC = """## Surface: config
| Item | Class | Reason | Migration | Defined at |
|---|---|---|---|---|
| `a.kept` | KEEP | needed | - | src/a.rs:1 |
| `a.hidden` | INTERNAL | tuning | hidden key | src/a.rs:2 |
| `a.auto` | AUTO | derived | hidden key | src/a.rs:3 |
"""


def table(*keys: str, env: tuple[str, ...] = ()) -> str:
    config = "pub(super) const HIDDEN_CONFIG_KEYS: &[&str] = &[" + ", ".join(f'"{k}"' for k in keys) + "];"
    return config + "\npub(super) const HIDDEN_ENV_VARS: &[&str] = &[" + ", ".join(f'"{n}"' for n in env) + "];"


HIDDEN_ENV_DOC = (
    HIDDEN_DOC
    + """## Surface: env
| Item | Class | Reason | Migration | Defined at |
|---|---|---|---|---|
| `GW_SHOWN` | KEEP | needed | - | src/a.rs:4 |
| `GW_HIDDEN` | INTERNAL | tuning | hidden variable | src/a.rs:5 |
| `GW_AUTO` | AUTO | derived | hidden variable | src/a.rs:6 |
"""
)


def test_hidden_env_table_must_match_the_inventory() -> None:
    both = ("GW_HIDDEN", "GW_AUTO")
    assert inv.check_hidden_table(HIDDEN_ENV_DOC, table("a.hidden", "a.auto", env=both)) == []
    lacks = inv.check_hidden_table(HIDDEN_ENV_DOC, table("a.hidden", "a.auto", env=("GW_HIDDEN",)))
    assert any("lacks 'GW_AUTO'" in e for e in lacks), lacks
    holds = inv.check_hidden_table(HIDDEN_ENV_DOC, table("a.hidden", "a.auto", env=(*both, "GW_SHOWN")))
    assert any("holds 'GW_SHOWN'" in e for e in holds), holds
    repeats = inv.check_hidden_table(HIDDEN_ENV_DOC, table("a.hidden", "a.auto", env=(*both, "GW_AUTO")))
    assert any("repeats 'GW_AUTO'" in e for e in repeats), repeats
    no_table = inv.check_hidden_table(HIDDEN_ENV_DOC, table("a.hidden", "a.auto").split("\n")[0])
    assert any("no HIDDEN_ENV_VARS table" in e for e in no_table), no_table


# One more hidden env row: a test hook a debug build reads and a release build compiles out.
HOOK_DOC = HIDDEN_ENV_DOC + (
    "| `GW_TEST_HOOK` | INTERNAL | test hook compiled into debug builds only; absent from release binaries"
    " | hidden variable | src/a.rs:7 |\n"
)
DEBUG_ONLY = "#[cfg(debug_assertions)]"


def gated_table(*entries: tuple[str, bool]) -> str:
    """The variable table one entry per line, each (name, True) with the debug-only cfg line directly above it."""
    body = "".join((f"    {DEBUG_ONLY}\n" if gated else "") + f'    "{name}",\n' for name, gated in entries)
    return table("a.hidden", "a.auto").split("\n")[0] + "\npub(super) const HIDDEN_ENV_VARS: &[&str] = &[\n" + body + "];"


def test_a_debug_only_hook_entry_is_compiled_out_of_release_builds() -> None:
    def errors(*entries: tuple[str, bool]) -> list[str]:
        return [e for e in inv.check_hidden_table(HOOK_DOC, gated_table(*entries)) if DEBUG_ONLY in e]

    right = errors(("GW_AUTO", False), ("GW_HIDDEN", False), ("GW_TEST_HOOK", True))
    assert right == [], right
    ungated = errors(("GW_AUTO", False), ("GW_HIDDEN", False), ("GW_TEST_HOOK", False))
    assert len(ungated) == 1 and "'GW_TEST_HOOK'" in ungated[0], ungated
    # The cfg line belongs directly above the hook: one above the entry before it gates that entry, not the hook.
    misplaced = errors(("GW_AUTO", False), ("GW_HIDDEN", True), ("GW_TEST_HOOK", False))
    assert sorted(m.split("'")[1] for m in misplaced) == ["GW_HIDDEN", "GW_TEST_HOOK"], misplaced


def test_a_commented_entry_is_still_checked() -> None:
    """An entry with a trailing comment is read like a bare one, a comment line between the cfg line and its entry
    does not ungate it (a Rust attribute applies to the next item), and an entry line that cannot be read is named."""
    head = table("a.hidden", "a.auto").split("\n")[0] + "\npub(super) const HIDDEN_ENV_VARS: &[&str] = &[\n"

    def errors(body: str) -> list[str]:
        return [e for e in inv.check_hidden_table(HOOK_DOC, head + body + "];") if "variable table:" in e]

    ungated = errors('    "GW_AUTO",\n    "GW_HIDDEN",\n    "GW_TEST_HOOK", // the clock hook\n')
    assert len(ungated) == 1 and "'GW_TEST_HOOK'" in ungated[0], ungated
    wrongly = errors(f'    {DEBUG_ONLY}\n    "GW_AUTO", // a plain entry\n    "GW_HIDDEN",\n    {DEBUG_ONLY}\n    "GW_TEST_HOOK",\n')
    assert len(wrongly) == 1 and "'GW_AUTO'" in wrongly[0], wrongly
    across = errors(f'    "GW_AUTO",\n    "GW_HIDDEN",\n    {DEBUG_ONLY}\n    // read by the clock seam\n    "GW_TEST_HOOK",\n')
    assert across == [], across
    unread = errors(f'    "GW_AUTO",\n    concat!("GW_", "HIDDEN"),\n    {DEBUG_ONLY}\n    "GW_TEST_HOOK",\n')
    assert len(unread) == 1 and "cannot read" in unread[0], unread
    # Several entries on one line are read one by one; a cfg line gates only the first of them.
    shared = errors(f'    "GW_AUTO", "GW_HIDDEN",\n    {DEBUG_ONLY}\n    "GW_TEST_HOOK", "GW_AUTO",\n')
    assert shared == [], shared
    hidden_behind = errors(f'    {DEBUG_ONLY}\n    "GW_AUTO", "GW_TEST_HOOK",\n')
    assert sorted(m.split("'")[1] for m in hidden_behind) == ["GW_AUTO", "GW_TEST_HOOK"], hidden_behind


def test_hidden_table_matches_internal_and_auto_rows() -> None:
    assert inv.check_hidden_table(HIDDEN_DOC, table("a.hidden", "a.auto")) == []
    missing = inv.check_hidden_table(HIDDEN_DOC, table("a.hidden"))
    assert any("misses 'a.auto'" in e for e in missing), missing
    extra = inv.check_hidden_table(HIDDEN_DOC, table("a.hidden", "a.auto", "a.kept"))
    assert any("lists 'a.kept'" in e for e in extra), extra
    twice = inv.check_hidden_table(HIDDEN_DOC, table("a.hidden", "a.auto", "a.auto"))
    assert any("twice" in e for e in twice), twice
    assert inv.check_hidden_table(HIDDEN_DOC, "no table here") != []


def _lib_api(text: str, keep: frozenset[str] = frozenset()) -> list[str]:
    import tempfile

    with tempfile.TemporaryDirectory(dir=inv.ROOT / "src") as tmp:
        f = Path(tmp) / "planted_api.rs"
        f.write_text(text, encoding="utf-8")
        return inv.lib_documented(f, keep)


def test_surf5_hidden_crate_root_items_pass() -> None:
    assert _lib_api("#[doc(hidden)]\npub mod planted_h;\n#[doc(hidden)]\npub use crate::x::{A, B};\n#[doc(hidden)]\npub fn planted_f() {}\n") == []


def test_surf5_documented_crate_root_items_fail() -> None:
    found = _lib_api("pub mod planted_m;\npub use crate::x::{A, B};\npub fn planted_f() {}\n")
    for name in ("planted_m", "A", "B", "planted_f"):
        assert any(f"mcp_gateway::{name}" in p for p in found), (name, found)


def test_surf5_a_macro_export_anywhere_is_refused() -> None:
    found = _lib_api("mod inner {\n    #[macro_export]\n    macro_rules! planted { () => {} }\n}\n")
    assert any("macro_export" in p for p in found), found


def test_surf5_a_root_extern_block_is_refused() -> None:
    found = _lib_api('extern "C" {\n    pub fn planted_ext();\n}\n')
    assert any("extern" in p for p in found), found


def test_surf5_a_root_inline_module_is_refused() -> None:
    found = _lib_api("#[doc(hidden)]\npub mod planted_inline {\n    pub fn x() {}\n}\n")
    assert any("inline" in p for p in found), found


def test_surf5_a_pub_extern_block_is_refused() -> None:
    found = _lib_api('pub extern "C" {\n    pub fn planted_ext();\n}\n')
    assert any("extern" in p for p in found), found


def test_surf5_hidden_inside_another_attribute_is_not_hidden() -> None:
    found = _lib_api('#[deprecated(note = "#[doc(hidden)]")]\npub fn planted_f() {}\n')
    assert any("mcp_gateway::planted_f" in p for p in found), found


def test_surf5_a_root_include_is_refused() -> None:
    found = _lib_api('include!("planted_exports.rs");\n')
    assert any("include!" in p for p in found), found

def test_surf5_a_conditional_macro_export_is_refused() -> None:
    found = _lib_api("#[cfg_attr(windows, macro_export)]\nmacro_rules! planted { () => {} }\n")
    assert any("macro_export" in p for p in found), found


def test_surf5_a_conditional_module_path_is_refused() -> None:
    found = _lib_api('#[doc(hidden)]\n#[cfg_attr(windows, path = "planted_win.rs")]\npub mod planted_m;\n')
    assert any("path" in p for p in found), found


def test_surf5_hidden_text_in_a_raw_string_is_not_hidden() -> None:
    found = _lib_api('#[deprecated(note = r#"x "#[doc(hidden)]" y"#)]\npub fn planted_r() {}\n')
    assert any("mcp_gateway::planted_r" in p for p in found), found


def test_surf5_extern_fns_without_or_with_an_unusual_abi_are_seen() -> None:
    found = _lib_api('pub extern fn planted_e1() {}\npub extern "C-unwind" fn planted_e2() {}\n')
    for name in ("planted_e1", "planted_e2"):
        assert any(f"mcp_gateway::{name}" in p for p in found), (name, found)

def test_surf5_a_keep_listed_item_passes() -> None:
    assert _lib_api("pub fn planted_kept() {}\n", frozenset({"mcp_gateway::planted_kept"})) == []


def test_surf5_the_crate_root_documents_no_export() -> None:
    assert inv.lib_documented() == [], inv.lib_documented()


# py/redos (code scanning 531, 533, 573): a line of many attributes followed by
# text that does not complete the match once took seconds per regex, because
# every split of the attribute run was retried. The shared atomic ATTR_RUN
# matches each attribute once. Shapes are codex's measured witnesses.
ATTRS = "#[allow(dead_code)]" * 24


def _bounded(what: str, run) -> None:
    import time

    started = time.perf_counter()
    run()
    took = time.perf_counter() - started
    assert took < 0.25, f"{what} took {took:.3f}s on a pathological input"


def test_redos_outer_attrs_is_linear_on_a_line_of_attributes() -> None:
    text = ATTRS * 4 + "// gap\n"
    _bounded("OUTER_ATTRS_RE", lambda: inv.OUTER_ATTRS_RE.search(text))


def test_redos_lib_item_rejects_a_private_item_promptly() -> None:
    text = ATTRS * 4 + "struct Private;"
    _bounded("LIB_ITEM_RE", lambda: list(inv.LIB_ITEM_RE.finditer(text)))
    assert list(inv.LIB_ITEM_RE.finditer(text)) == [], "a private item is not public surface"


def test_redos_macro_export_is_linear_on_a_line_of_attributes() -> None:
    text = "#[macro_export]\n" + "#[allow(unused_macros)]" * 96 + "// gap\nmacro_rules! sample { () => {} }"
    _bounded("MACRO_EXPORT_RE", lambda: list(inv.MACRO_EXPORT_RE.finditer(text)))


def test_redos_fix_keeps_what_the_attribute_run_captures() -> None:
    same_line = '#[doc(hidden)] #[cfg(feature = "x")] pub fn f() {}'
    m = inv.LIB_ITEM_RE.search(same_line)
    assert m is not None and m.group(2) == "fn", same_line
    assert m.group(1) == '#[doc(hidden)] #[cfg(feature = "x")] ', repr(m.group(1))
    stacked = "#[doc(hidden)]\n#[cfg(test)]\npub mod m;"
    m = inv.LIB_ITEM_RE.search(stacked)
    assert m is not None and m.group(1) == "#[doc(hidden)]\n#[cfg(test)]\n", repr(m and m.group(1))
    exported = "#[macro_export]\n#[doc(hidden)]\nmacro_rules! sample { () => {} }"
    assert [m.group(1) for m in inv.MACRO_EXPORT_RE.finditer(exported)] == ["sample"]
    assert inv.OUTER_ATTRS_RE.search("x\n#[derive(Debug)]\n#[repr(C)]\n").group(1) == "#[derive(Debug)]\n#[repr(C)]\n"


# MIK-9387.TCFG.2: test-only code is judged by the shared reader, wherever `test` sits.
def test_an_inline_module_under_any_test_only_cfg_is_left_out() -> None:
    for gate, kept in (("all(x, test)", False), ("all(test, x)", False), ("any(test, x)", True), ("test_mode", True)):
        code, _ = inv.prod_scan_text(f"#[cfg({gate})]\nmod t {{ fn h() {{}} }}\nfn e() {{}}\n")
        assert ("fn h" in code) == kept, (gate, code)
        assert "fn e" in code, (gate, code)


def test_module_files_skip_test_only_declarations_and_inner_test_files() -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp)
        (src / "lib.rs").write_text(
            "mod plain;\n#[cfg(all(x, test))]\nmod gated;\n#[cfg(any(test, x))]\nmod either;\nmod inner;\n",
            encoding="utf-8",
        )
        for name in ("plain", "gated", "either"):
            (src / f"{name}.rs").write_text("", encoding="utf-8")
        (src / "inner.rs").write_text("#![cfg(test)]\nmod child;\n", encoding="utf-8")
        (src / "inner").mkdir()
        (src / "inner" / "child.rs").write_text("", encoding="utf-8")
        found = {p.relative_to(src).as_posix() for p in inv.module_files(src / "lib.rs")}
    assert found == {"lib.rs", "plain.rs", "either.rs"}, sorted(found)

def test_a_part_tag_beside_the_test_cfg_keeps_the_run_test_gated() -> None:
    # The lib test split adds a separate `#[cfg(tpK)]` line above `#[cfg(test)]`.
    assert inv.test_gated("#[cfg(tp3)]\n#[cfg(test)]\n")
    assert inv.test_gated("#[cfg(test)]\n#[cfg(tp3)]\n")
    assert not inv.test_gated("#[cfg(tp3)]\n")


def _planted_crate(tmp: Path) -> Path:
    files = {
        "lib.rs": (
            "pub mod a;\nmod hidden;\npub use hidden::{Re, Two as Alias};\nmod g;\npub use g::*;\n"
            "pub mod inl {\n    pub fn inner() {}\n    fn private() {}\n}\npub(crate) mod c;\n"
            "#[cfg(test)]\npub mod t;\npub struct X;\nimpl X {\n    pub fn method() {}\n}\n"
            'const S: &str = "\npub fn in_string() {}";\n'
        ),
        "a.rs": "pub struct S;\npub(crate) fn no() {}\npub enum E { V }\npub static mut M: u8 = 0;\n",
        "hidden.rs": "pub struct Re;\npub struct Two;\npub struct NotExported;\n",
        "g.rs": "pub fn globbed() {}\n",
        "c.rs": "pub fn unseen() {}\n",
        "t.rs": "pub fn test_only() {}\n",
    }
    for name, text in files.items():
        (tmp / name).write_text(text, encoding="utf-8")
    return tmp / "lib.rs"


def test_public_api_lists_reachable_items_only() -> None:
    import tempfile

    with tempfile.TemporaryDirectory(dir=inv.ROOT / "src") as tmp:
        found = inv.public_api(_planted_crate(Path(tmp)))
    assert found == [
        "mcp_gateway::Alias use",
        "mcp_gateway::Re use",
        "mcp_gateway::X struct",
        "mcp_gateway::a mod",
        "mcp_gateway::a::E enum",
        "mcp_gateway::a::M static",
        "mcp_gateway::a::S struct",
        "mcp_gateway::globbed fn",
        "mcp_gateway::inl mod",
        "mcp_gateway::inl::inner fn",
    ], found


def test_public_api_snapshot_reports_both_directions() -> None:
    import tempfile

    with tempfile.TemporaryDirectory(dir=inv.ROOT / "src") as tmp:
        lib = _planted_crate(Path(tmp))
        snap = Path(tmp) / "public-api.txt"
        have = inv.public_api(lib)
        inv.write_public_api(snap, lib)
        assert snap.read_text(encoding="utf-8").startswith(inv.PUBLIC_API_HEADER)
        assert inv.public_api_errors(snap, lib) == []
        (Path(tmp) / "a.rs").write_text("pub struct S;\npub enum E { V }\npub static mut M: u8 = 0;\npub fn planted_new() {}\n", encoding="utf-8")
        snap.write_text("\n".join(x for x in have if "globbed" not in x) + "\nmcp_gateway::gone fn\n", encoding="utf-8")
        errors = inv.public_api_errors(snap, lib)
    assert any("new public item" in e and "a::planted_new fn" in e for e in errors), errors
    assert any("new public item" in e and "globbed fn" in e for e in errors), errors
    assert any("no longer has" in e and "mcp_gateway::gone fn" in e for e in errors), errors
    assert len(errors) == 3, errors


def test_public_api_snapshot_matches_the_repository() -> None:
    assert inv.public_api_errors() == [], inv.public_api_errors()[:20]


def _api_of(files: dict[str, str]) -> list[str]:
    import tempfile

    with tempfile.TemporaryDirectory(dir=inv.ROOT / "src") as tmp:
        for name, text in files.items():
            (Path(tmp) / name).parent.mkdir(parents=True, exist_ok=True)
            (Path(tmp) / name).write_text(text, encoding="utf-8")
        return inv.public_api(Path(tmp) / "lib.rs")


def test_public_api_follows_a_raw_identifier_module_file() -> None:
    found = _api_of({"lib.rs": "pub mod r#override;\n", "override.rs": "pub struct Hook;\n"})
    assert "mcp_gateway::r#override::Hook struct" in found, found


def test_public_api_resolves_a_glob_of_an_inline_or_qualified_module() -> None:
    found = _api_of({"lib.rs": "mod hidden {\n    pub mod child {\n        pub fn a() {}\n    }\n}\npub use hidden::child::*;\n"})
    assert "mcp_gateway::a fn" in found, found
    assert not any("glob" in x for x in found), found
    found = _api_of({"lib.rs": "mod hidden;\npub use hidden::child::*;\n", "hidden.rs": "pub mod child {\n    pub fn b() {}\n}\n"})
    assert "mcp_gateway::b fn" in found, found


def test_public_api_walks_under_a_module_alias() -> None:
    found = _api_of({"lib.rs": "mod hidden;\npub use hidden::inner as alias;\n", "hidden.rs": "pub mod inner {\n    pub fn deep() {}\n}\n"})
    assert "mcp_gateway::alias use" in found and "mcp_gateway::alias::deep fn" in found, found


def test_public_api_ignores_formatting() -> None:
    found = _api_of({"lib.rs": "mod hidden;\npub use {hidden::Thing};\npub struct A; pub struct B;\n", "hidden.rs": "pub struct Thing;\n"})
    assert {"mcp_gateway::Thing use", "mcp_gateway::A struct", "mcp_gateway::B struct"} <= set(found), found


def test_public_api_mismatch_names_the_full_regeneration_command() -> None:
    import tempfile

    cmd = "python3 scripts/release/check_surface_inventory.py --write-public-api"
    with tempfile.TemporaryDirectory(dir=inv.ROOT / "src") as tmp:
        lib = Path(tmp) / "lib.rs"
        lib.write_text("pub fn f() {}\n", encoding="utf-8")
        snap = Path(tmp) / "api.txt"
        snap.write_text("", encoding="utf-8")
        errors = inv.public_api_errors(snap, lib)
        missing = inv.public_api_errors(Path(tmp) / "absent.txt", lib)
    assert errors and all(cmd in e for e in errors), errors
    assert missing and cmd in missing[0], missing


class _CountingRe:
    """Stands in for PUB_ITEM_RE and records every scope scan, cut short or not, by scope: (file text id, start)."""

    def __init__(self, real) -> None:
        self.real, self.scans = real, []

    def finditer(self, code, start, end):
        self.scans.append((id(code), start))  # each file's text is read once per public_api(), so its id names the file
        return self.real.finditer(code, start, end)


def _scan_converging_chain(levels: int, back_edge: bool, alias_cut_above: bool = False) -> tuple[list[str], list[tuple[int, int]]]:
    """public_api() of a chain where each level globs two modules that both glob the next level, with every scope scan.
    With `alias_cut_above`, the chain hangs below `h`, which first aliases `k`, and `k` globs `h` back: an alias cut
    of `h` that lies outside the chain."""
    files = {"lib.rs": "".join(f"mod l{i};\n" for i in range(levels + 1)) + "pub use l0::*;\n"}
    if alias_cut_above:
        files["lib.rs"] = files["lib.rs"].replace("pub use l0::*;\n", "mod h;\nmod hid;\npub use h::*;\n")
        files["h.rs"] = "pub use crate::hid::k as ak;\npub use crate::l0::*;\n"
        files["hid.rs"] = "pub mod k;\n"  # public inside a private module: re-exportable, walked only as `ak`
        files["hid/k.rs"] = "pub use crate::h::*;\n"
    for i in range(levels):
        files[f"l{i}.rs"] = "mod p;\nmod q;\npub use p::*;\npub use q::*;\n"
        for side in ("p", "q"):
            files[f"l{i}/{side}.rs"] = f"pub use crate::l{i + 1}::*;\n"
    files[f"l{levels}.rs"] = "pub fn leaf() {}\n" + ("pub use crate::l0::*;\n" if back_edge else "")
    counter = _CountingRe(inv.PUB_ITEM_RE)
    inv.PUB_ITEM_RE = counter
    try:
        found = _api_of(files)
    finally:
        inv.PUB_ITEM_RE = counter.real
    return found, counter.scans


def _assert_each_scope_scanned_once(levels: int, scans: list[tuple[int, int]], extra: int = 0) -> None:
    scopes = 1 + (levels + 1) + 2 * levels + extra  # lib.rs, l0..lN, each p/q, and `extra` other scopes
    repeats = [n for n in Counter(scans).values() if n > 1]
    assert len(scans) == scopes and not repeats, f"{len(scans)} scope scans for {scopes} scopes; rescans {repeats[:5]}"


def test_public_api_walks_converging_globs_once() -> None:
    found, scans = _scan_converging_chain(17, back_edge=False)
    assert "mcp_gateway::leaf fn" in found, found
    _assert_each_scope_scanned_once(17, scans)


def test_public_api_scans_a_converging_glob_cycle_linearly() -> None:
    # With a glob back edge from the leaf to the top, every branch meets an ancestor still being
    # walked, so no walk below the top completes; each scope must still be scanned once, not once
    # per route through the chain.
    found, scans = _scan_converging_chain(12, back_edge=True)
    assert "mcp_gateway::leaf fn" in found, found
    _assert_each_scope_scanned_once(12, scans)


def test_public_api_cycle_pruned_walk_is_not_cached() -> None:
    # `s` globs `a`, and `a` aliases `s`: reached through `a`, the walk of `s` under `alias` is cut by the
    # ancestor `a`, so it must not hide `alias::a_own` from the direct `pub use s as alias` route. `s` is a
    # hidden public module (a private one cannot be re-exported publicly, E0365), declared after the two
    # `use` lines so each order reaches `s` through the route under test first.
    files = {"a.rs": "pub fn a_own() {}\npub use crate::s as alias;\n", "s.rs": "pub use crate::a::*;\n"}
    for order in ("pub use a::*;\npub use s as alias;\n", "pub use s as alias;\npub use a::*;\n"):
        found = _api_of({"lib.rs": order + "mod a;\n#[doc(hidden)]\npub mod s;\n", **files})
        assert "mcp_gateway::alias::a_own fn" in found, (order, found)


def test_public_api_alias_cut_does_not_hide_a_pending_glob_walk() -> None:
    # `y` globs its ancestor `x` (a same-path cut, so `y` waits on `x`); `x` then globs `r`, which is above
    # it under another path (an alias cut). `y`'s walk is not final, so the later `pub use y as alias` must
    # walk it again and reach `alias::r_own` through `x` and `r`. This crate type-checks with rustc.
    found = _api_of(
        {
            "lib.rs": "pub use r::*;\npub use y as alias;\n#[doc(hidden)]\npub mod r;\n#[doc(hidden)]\npub mod x;\n#[doc(hidden)]\npub mod y;\n",
            "r.rs": "pub fn r_own() {}\npub use crate::x as alias;\n",
            "x.rs": "pub fn x_own() {}\npub use crate::y::*;\npub use crate::r::*;\n",
            "y.rs": "pub fn y_own() {}\npub use crate::x::*;\n",
        }
    )
    assert "mcp_gateway::alias::r_own fn" in found, found


def test_public_api_alias_cut_elsewhere_keeps_a_cycle_linear() -> None:
    # An alias cut of `h` outside the chain must not stop the chain's same-path cycle walks from being reused.
    found, scans = _scan_converging_chain(12, back_edge=True, alias_cut_above=True)
    assert "mcp_gateway::leaf fn" in found, found
    _assert_each_scope_scanned_once(12, scans, extra=2)  # h, k


def test_public_api_leading_colons_name_an_external_path() -> None:
    found = _api_of({"lib.rs": "mod core {\n    pub mod fmt {\n        pub fn local() {}\n    }\n}\npub use ::core::fmt as external;\n"})
    assert "mcp_gateway::external use" in found, found
    assert not any(x.startswith("mcp_gateway::external::") for x in found), found


def test_public_api_group_self_and_anonymous_imports() -> None:
    mods = "mod hidden {\n    pub mod inner {\n        pub fn x() {}\n    }\n}\n"
    found = _api_of({"lib.rs": mods + "pub use hidden::inner::{self};\n"})
    assert "mcp_gateway::inner use" in found and "mcp_gateway::inner::x fn" in found, found
    assert "mcp_gateway::self use" not in found, found
    found = _api_of({"lib.rs": mods + "pub use hidden::inner as _;\n"})
    assert not any("::_" in x for x in found), found


CITE_DOC = """## Surface: cli
| Item | Class | Reason | Migration | Defined at |
|---|---|---|---|---|
| `mcp-gateway a` | KEEP | x | - | src/cli/f.rs:3 |
| `mcp-gateway b` | KEEP | x | - | src/cli/f.rs:5 |
| `mcp-gateway c` | KEEP | x | - | src/cli/g.rs:2 |
"""


def _remap(base: dict[str, list[str]], new: dict[str, list[str]]) -> tuple[str, list[str]]:
    with tempfile.TemporaryDirectory() as tmp:
        for name, lines in new.items():
            path = Path(tmp) / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("\n".join(lines), encoding="utf-8")
        return inv.remap_citations(CITE_DOC, base.get, Path(tmp))


def test_remap_moves_a_cited_line_the_diff_shifted() -> None:
    base = {"src/cli/f.rs": ["l1", "l2", "a", "l4", "b", "l6"], "src/cli/g.rs": ["g1", "g2"]}
    new = {"src/cli/f.rs": ["l1", "n1", "n2", "l2", "a", "l4", "b", "l6"], "src/cli/g.rs": ["g1", "g2"]}
    text, listed = _remap(base, new)
    assert "src/cli/f.rs:5 |" in text and "src/cli/f.rs:7 |" in text, text
    assert listed == [], listed


def test_remap_lists_and_leaves_a_row_whose_line_was_changed() -> None:
    base = {"src/cli/f.rs": ["l1", "l2", "a", "l4", "b", "l6"], "src/cli/g.rs": ["g1", "g2"]}
    new = {"src/cli/f.rs": ["l1", "l2", "A-CHANGED", "l4", "n", "b", "l6"], "src/cli/g.rs": ["g1", "g2"]}
    text, listed = _remap(base, new)
    assert "src/cli/f.rs:3 |" in text, text  # the changed row keeps its old number
    assert "src/cli/f.rs:6 |" in text, text  # the row that only shifted moves
    assert len(listed) == 1 and "mcp-gateway a" in listed[0], listed


def test_remap_leaves_an_unshifted_row_byte_identical() -> None:
    base = {"src/cli/f.rs": ["l1", "l2", "a", "l4", "b", "l6"], "src/cli/g.rs": ["g1", "g2"]}
    new = {"src/cli/f.rs": ["x", "l1", "l2", "a", "l4", "b", "l6"], "src/cli/g.rs": ["g1", "g2"]}
    text, listed = _remap(base, new)
    assert text.splitlines()[5] == CITE_DOC.splitlines()[5], text
    assert listed == [], listed


def test_remap_edits_the_cell_the_header_names_whatever_its_place() -> None:
    doc = (
        "## Surface: cli\n"
        "| Item | Defined at | Class | Reason | Migration |\n"
        "|---|---|---|---|---|\n"
        "| `mcp-gateway a` | src/cli/f.rs:3 | KEEP | see src/cli/f.rs:3 | - |\n"
    )
    base = {"src/cli/f.rs": ["l1", "l2", "a", "l4"]}
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "src/cli/f.rs"
        path.parent.mkdir(parents=True)
        path.write_text("\n".join(["n1", "l1", "l2", "a", "l4"]), encoding="utf-8")
        text, listed = inv.remap_citations(doc, base.get, Path(tmp))
    assert "| src/cli/f.rs:4 | KEEP | see src/cli/f.rs:3 |" in text, text
    assert listed == [], listed


def test_remap_edits_the_defined_at_cell_not_a_mention_in_the_reason() -> None:
    doc = CITE_DOC.replace("| x | - | src/cli/f.rs:3 |", "| see src/cli/f.rs:3 | - | src/cli/f.rs:3 |")
    base = {"src/cli/f.rs": ["l1", "l2", "a", "l4", "b", "l6"], "src/cli/g.rs": ["g1", "g2"]}
    with tempfile.TemporaryDirectory() as tmp:
        for name, lines in {"src/cli/f.rs": ["n1", "l1", "l2", "a", "l4", "b", "l6"], "src/cli/g.rs": ["g1", "g2"]}.items():
            path = Path(tmp) / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("\n".join(lines), encoding="utf-8")
        text, _ = inv.remap_citations(doc, base.get, Path(tmp))
    assert "| see src/cli/f.rs:3 | - | src/cli/f.rs:4 |" in text, text


if __name__ == "__main__":
    failed = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print(f"ok   {name}")
            except AssertionError as exc:
                failed += 1
                print(f"FAIL {name}: {exc}")
    sys.exit(1 if failed else 0)
