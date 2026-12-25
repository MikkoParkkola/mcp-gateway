#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Turns a leaf module of the library into a workspace crate, in place, and can be run again on newer code.

The files stay where they are: `src/<module>/` gets a Cargo.toml whose library root is its own `mod.rs`, so every scan
of `src/`, every table keyed by path and every open branch still finds them. (Only a module written as
`src/<module>.rs` moves, to `src/<module>/mod.rs`.) The library re-exports the crate under the old name, so
`crate::<module>::..` and the public path `mcp_gateway::<module>::..` keep working with no caller edited.

    extract_crate.py yaml kubernetes semantic_search     extract these, in this order
    extract_crate.py --check                             fail when a crate's manifest and the root's disagree
    extract_crate.py --sync                              after a version, dependency or lint change in the root manifest

It refuses a module that still names the rest of the library: `crate_graph.py leaves` lists the ones that do not.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PREFIX = "mcp-gateway-"
# What each crate says about itself on its Cargo.toml.
ABOUT = {
    "yaml": "The YAML reader and writer of mcp-gateway",
    "kubernetes": "The Kubernetes manifest planner of mcp-gateway",
    "semantic_search": "The TF-IDF tool search of mcp-gateway",
}
# Lines that only held while the module was inside the library: (file, text now, text after). The YAML crate's work
# counter is read by integration tests, which build this crate without `cfg(test)`; and those tests, which each compiled
# the module's files again through a `#[path]`, use the crate instead.
EDITS = {
    "yaml": [
        ("src/yaml/mod.rs", "#[cfg(test)]\npub use guard::guard_work;", "#[doc(hidden)]\npub use guard::guard_work;"),
        ("src/yaml/guard.rs", "/// Test-only work counter behind the linearity bar; absent from production builds.\n#[cfg(test)]\n",
         "/// The work counter behind the linearity bar. Only tests read it.\n"),
        ("src/yaml/mod.rs", "//! These files name nothing under `crate::`. Integration tests compile it\n//! directly (`tests/common/yaml.rs`), "
         "so tests and the gateway always share\n//! one implementation.\n",
         "//! It is a crate of its own, which the library re-exports as `crate::yaml` and\n//! the integration tests use through "
         "`tests/common/yaml.rs`, so tests and the\n//! gateway always share one implementation.\n"),
        ("src/yaml/mod.rs", "    dead_code,\n    unused_imports,\n    reason = \"integration-test crates compile their own copy through "
         "tests/common/yaml.rs \\\n              and never call all of it, and the tree keeps the replaced backend's whole \\\n"
         "              accessor surface, which the gateway does not use in full\"\n",
         "    dead_code,\n    reason = \"the tree keeps the replaced backend's whole accessor surface, which nothing uses in full\"\n"),
        ("src/yaml/value.rs", "    pub fn untag(self) -> Self {", "    #[must_use]\n    pub fn untag(self) -> Self {"),
        ("tests/common/yaml.rs", "//! This compiles `src/yaml.rs` itself rather than a second copy, so tests\n//! and the gateway always share one "
         "implementation and one backend. That\n//! only works while `src/yaml.rs` names nothing under `crate::`; compiling\n"
         "//! this helper is what proves it.\n#![allow(dead_code)]\n\n#[path = \"../../src/yaml/mod.rs\"]\nmod adapter;\n\n"
         "pub(crate) use adapter::*;\n",
         "//! This is the crate the gateway itself uses, so tests and the gateway always\n//! share one implementation and one backend.\n"
         "#![allow(unused_imports, reason = \"a test crate may include this and use only part of it\")]\n\n"
         "pub(crate) use mcp_gateway_yaml::*;\n"),
    ],
}
TAG = re.compile(r"^[ \t]*#\[cfg\(tp\d+\)\]\n", re.M)
CRATE_VISIBLE = re.compile(r"\bpub\(crate\)")


class Refusal(Exception):
    """The module cannot be a crate as the code stands."""


def package(module: str) -> str:
    return PREFIX + module.replace("_", "-")


def ident(module: str) -> str:
    return package(module).replace("-", "_")


def dependency_table(manifest: str) -> dict[str, str]:
    """name -> its value on the root manifest's [dependencies], as written on one line."""
    body = manifest.split("\n[dependencies]\n", 1)[1]
    body = re.split(r"^\[", body, maxsplit=1, flags=re.M)[0]
    return dict(re.findall(r"^([\w-]+)\s*=\s*(.+?)\s*$", body, re.M))


def lint_tables(manifest: str) -> str:
    """The root's [lints] tables: the crate is held to the same ones."""
    parts = re.split(r"(?m)^(?=\[)", manifest)
    return "\n".join(p.rstrip() + "\n" for p in parts if p.startswith("[lints."))


def sources(folder: Path) -> list[Path]:
    return sorted(folder.rglob("*.rs"))


def crate_text(text: str, module: str, done: list[str]) -> str:
    """One file of the module as a file of its own crate."""
    text = TAG.sub("", text)
    text = CRATE_VISIBLE.sub("pub", text)
    text = re.sub(rf"\bcrate::{module}::", "crate::", text)
    # A doc example is built against the crate it stands in.
    text = re.sub(rf"\bmcp_gateway::{module}\b", ident(module), text)
    for other in done:
        text = re.sub(rf"\bcrate::{other}\b", ident(other), text)
    return text


def foreign(text: str, tops: set[str]) -> set[str]:
    """The library modules `text` still names."""
    code = re.sub(r"//[^\n]*", "", text)
    return set(re.findall(r"\bcrate::(\w+)", code)) & tops


def top_modules(lib: str) -> set[str]:
    return set(re.findall(r"^(?:pub(?:\(crate\))?\s+)?mod\s+(\w+)\s*;", lib, re.M))


def extracted(root: Path) -> list[str]:
    """Modules already a crate, in the order the workspace lists them."""
    listed = re.findall(r'^\s*"src/(\w+)",$', (root / "Cargo.toml").read_text(encoding="utf-8"), re.M)
    return [m for m in listed if (root / "src" / m / "Cargo.toml").exists()]


def one_level_down(text: str) -> str:
    """Relative include paths of a file that moves from `src/` into a folder below it."""
    return re.sub(r'(include(?:_str|_bytes)?!\(\s*")(?=\.)', r"\1../", text)


def fold_file_module(root: Path, module: str) -> None:
    """`src/m.rs` to `src/m/mod.rs`, and the test file it names beside itself to `src/m/tests.rs`."""
    single = root / "src" / f"{module}.rs"
    if not single.exists():
        return
    folder = root / "src" / module
    folder.mkdir(exist_ok=True)
    text = single.read_text(encoding="utf-8")
    beside = re.search(rf'^#\[path = "({module}_tests\.rs)"\]\n', text, re.M)
    subprocess.run(["git", "-C", str(root), "mv", str(single), str(folder / "mod.rs")], check=True)
    text = text.replace(beside[0], "") if beside else text
    (folder / "mod.rs").write_text(one_level_down(text), encoding="utf-8")
    if beside:
        moved = folder / "tests.rs"
        subprocess.run(["git", "-C", str(root), "mv", str(root / "src" / beside[1]), str(moved)], check=True)
        moved.write_text(one_level_down(moved.read_text(encoding="utf-8")), encoding="utf-8")


def manifest_of(root: Path, module: str, uses: list[str], done: list[str], docs: bool) -> str:
    base = (root / "Cargo.toml").read_text(encoding="utf-8")
    table = dependency_table(base)
    field = lambda key: re.search(rf"^{key}\s*=\s*(.+)$", base, re.M)[1]  # noqa: E731
    text = "\n".join(sources_text(root, module))
    deps = [f"{name} = {table[name]}" for name in uses if not name.startswith(PREFIX)]
    deps += [f'{package(o)} = {{ path = "../{o}", version = {field("version")} }}'
             for o in sorted(done) if re.search(rf"\b{ident(o)}\b", text)]
    lints = lint_tables(base)
    if docs:
        lints = lints.replace("[lints.rust]\n", '[lints.rust]\nmissing_docs = "warn"\n', 1)
    lints = lints.replace("[lints.clippy]\n", '[lints.clippy]\nprint_stdout = "deny"\n', 1)
    return (
        f'# Written by scripts/dev/extract_crate.py. The files here are also read as part of `src/` by the source scans.\n'
        f'[package]\nname = "{package(module)}"\nversion = {field("version")}\nedition = {field("edition")}\n'
        f'rust-version = {field("rust-version")}\nauthors = {field("authors")}\n'
        f'description = "{ABOUT[module]}; an internal part with no stable API"\nlicense = {field("license")}\n'
        f'repository = {field("repository")}\n\n[lib]\npath = "mod.rs"\n\n'
        f'[dependencies]\n' + "\n".join(sorted(deps)) + f"\n\n{lints}")


def sources_text(root: Path, module: str) -> list[str]:
    return [p.read_text(encoding="utf-8") for p in sources(root / "src" / module)]


def crates_used(texts: list[str], table: dict[str, str]) -> list[str]:
    code = "\n".join(re.sub(r"//[^\n]*", "", t) for t in texts)
    return sorted(n for n in table if re.search(rf"(?<![\w:]){n.replace('-', '_')}::", code))


def rewire(root: Path, module: str) -> None:
    """The library's side: the module line becomes a re-export, the manifest lists the crate."""
    lib = root / "src/lib.rs"
    text = lib.read_text(encoding="utf-8")
    line = re.search(rf"^(pub(?:\(crate\))?\s+)?mod {module};$", text, re.M)
    if line is None:
        raise Refusal(f"src/lib.rs declares no `mod {module};`")
    before = text[: line.start()].rstrip("\n").splitlines()
    gate = next((m[1] for x in reversed(before[-4:]) if (m := re.fullmatch(r'#\[cfg\(feature = "([\w-]+)"\)\]', x))), None)
    lib.write_text(text.replace(line[0], f"{line[1] or 'pub(crate) '}use {ident(module)} as {module};"), encoding="utf-8")
    path = root / "Cargo.toml"
    base = path.read_text(encoding="utf-8")
    version = re.search(r"^version\s*=\s*(.+)$", base, re.M)[1]
    base = re.sub(r"(^members = \[\n(?:.*,\n)*)", rf'\g<1>    "src/{module}",\n', base, count=1, flags=re.M)
    optional = ", optional = true" if gate else ""
    dep = f'{package(module)} = {{ path = "src/{module}", version = {version}{optional} }}\n'
    base = base.replace("\n[dependencies]\n", f"\n[dependencies]\n{dep}", 1)
    if gate:
        row = re.search(rf"^{gate} = \[(.*)\]$", base, re.M)
        listed = [x for x in (row[1], f'"dep:{package(module)}"') if x]
        base = base.replace(row[0], f"{gate} = [{', '.join(listed)}]")
    path.write_text(base, encoding="utf-8")


def copy_in_docker(root: Path, module: str) -> None:
    """The image's dependency layer builds from the manifests alone; a path dependency has to be there too."""
    path = root / "Dockerfile"
    if not path.exists():
        return
    text = path.read_text(encoding="utf-8")
    now = "COPY crates ./crates\n"
    if text.count(now) != 1:
        raise Refusal("the Dockerfile no longer copies crates/ on one line")
    text = text.replace(now, f"{now}COPY src/{module} ./src/{module}\n").replace("RUN mkdir src &&", "RUN mkdir -p src &&")
    path.write_text(text, encoding="utf-8")


def edit(root: Path, module: str) -> None:
    for name, now, after in EDITS.get(module, ()):
        path = root / name
        text = path.read_text(encoding="utf-8")
        if text.count(now) != 1:
            raise Refusal(f"{name} no longer reads as EDITS expects: {now[:60]!r}")
        path.write_text(text.replace(now, after), encoding="utf-8")


def drop_part_rows(root: Path, module: str) -> None:
    """The module's tests leave the lib, so the split's table no longer places them."""
    table = root / "scripts/dev/test-parts.tsv"
    rows = table.read_text(encoding="utf-8").splitlines(keepends=True)
    kept = [r for r in rows if not re.match(rf"src/{module}[/\t]", r)]
    table.write_text("".join(kept), encoding="utf-8")


def extract(root: Path, module: str) -> str:
    done = extracted(root)
    if module in done:
        return f"{module}: already a crate"
    lib = (root / "src/lib.rs").read_text(encoding="utf-8")
    tops = top_modules(lib) - {module}
    folder = root / "src" / module
    files = [*sources(folder), *(p for p in [root / "src" / f"{module}.rs", root / "src" / f"{module}_tests.rs"] if p.exists())]
    if not files:
        raise Refusal(f"no files for `{module}`")
    left = {p.name: f for p in files if (f := foreign(crate_text(p.read_text(encoding="utf-8"), module, done), tops))}
    if left:
        raise Refusal(f"`{module}` still names the library: {left}")
    public = not any("pub(crate)" in p.read_text(encoding="utf-8") for p in files)
    fold_file_module(root, module)
    # A crate-visible item becomes public, so clippy's rules for a public item start to apply to it: EDITS answers them.
    for p in sources(folder):
        p.write_text(crate_text(p.read_text(encoding="utf-8"), module, done), encoding="utf-8")
    edit(root, module)
    table = dependency_table((root / "Cargo.toml").read_text(encoding="utf-8"))
    uses = crates_used(sources_text(root, module), table)
    (folder / "Cargo.toml").write_text(manifest_of(root, module, uses, done, public), encoding="utf-8")
    rewire(root, module)
    copy_in_docker(root, module)
    drop_part_rows(root, module)
    return f"{module}: now {package(module)}, using {', '.join(uses)}"


def expected(root: Path, module: str) -> str:
    """The member's manifest as the root's manifest and the member's sources make it now."""
    listed = extracted(root)
    text = (root / "src" / module / "Cargo.toml").read_text(encoding="utf-8")
    table = dependency_table((root / "Cargo.toml").read_text(encoding="utf-8"))
    uses = crates_used(sources_text(root, module), table)
    return manifest_of(root, module, uses, listed[: listed.index(module)], "missing_docs" in text)


def root_expected(root: Path) -> str:
    """The root manifest with every member named at the root's own version."""
    base = (root / "Cargo.toml").read_text(encoding="utf-8")
    version = re.search(r"^version\s*=\s*(.+)$", base, re.M)[1]
    return re.sub(rf'^({PREFIX}[\w-]+ = \{{ path = "src/\w+", version = )"[^"]*"', rf"\g<1>{version}", base, flags=re.M)


def problems(root: Path) -> list[str]:
    """Where an extracted crate and the library have drifted apart."""
    out = []
    if root_expected(root) != (root / "Cargo.toml").read_text(encoding="utf-8"):
        out.append("Cargo.toml names a member at another version than its own; run extract_crate.py --sync")
    for module in extracted(root):
        name = f"src/{module}/Cargo.toml"
        if expected(root, module) != (root / name).read_text(encoding="utf-8"):
            out.append(f"{name} is not what the root manifest makes of it; run extract_crate.py --sync")
        for p in sources(root / "src" / module):
            if TAG.search(p.read_text(encoding="utf-8")):
                out.append(f"{p.relative_to(root)}: a lib test part tag; this crate has no parts")
    return out


def sync(root: Path) -> None:
    """Bring every member's manifest up to the root's version, dependency versions and lints."""
    (root / "Cargo.toml").write_text(root_expected(root), encoding="utf-8")
    for module in extracted(root):
        text = expected(root, module)
        (root / "src" / module / "Cargo.toml").write_text(text, encoding="utf-8")


def main(argv: list[str]) -> int:
    if argv[1:] == ["--sync"]:
        sync(ROOT)
        return 0
    if argv[1:] == ["--check"]:
        found = problems(ROOT)
        print("\n".join(found) or f"extracted crates agree with the library: {', '.join(extracted(ROOT)) or 'none yet'}")
        return 1 if found else 0
    if not argv[1:] or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    try:
        for module in argv[1:]:
            if module not in ABOUT:
                raise Refusal(f"`{module}` has no line in ABOUT")
            print(extract(ROOT, module))
        subprocess.run(["cargo", "fmt", "--all"], cwd=ROOT, check=True)
    except Refusal as error:
        print(f"extract_crate: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
