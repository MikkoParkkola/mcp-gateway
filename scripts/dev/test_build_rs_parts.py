#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""R-BUILDRS: the build script (scripts/dev/test-parts-build.rs) emits exactly the lib test split's cfgs
for every value of MCP_GATEWAY_TEST_PART, and lists the web UI's asset files.

Compiles the build script alone with rustc (it uses std only) and runs it with the variable unset, 0, each of 1..=N, N+1,
empty and `abc`, against a staged asset folder. Valid values print exactly the expected `cargo::` lines (the asset
folder's rerun line, then official-build.rs's two lines: the release marker's rerun line and its check-cfg) and write the staged tree's list (sorted, '/' joined, index.html left out); the others fail
naming the variable. A run with no asset folder writes an empty list. Then the same check runs on four seeded broken
copies (an empty value read as unset; a value above N accepted; the folder's rerun line dropped; every extension
listed) and must refuse each, so the check cannot pass vacuously. N is read from its `const N`.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VAR = "MCP_GATEWAY_TEST_PART"
OFFICIAL = "MCP_GATEWAY_OFFICIAL_RELEASE"


def expected(n: int, value: str | None) -> list[str]:
    head = [f"cargo::rerun-if-env-changed={VAR}"] + [f"cargo::rustc-check-cfg=cfg(tp{k})" for k in range(1, n + 1)]
    head.append("cargo::rustc-check-cfg=cfg(tp_partial)")
    # official-build.rs's lines follow; the marker is stripped from the run's env, so the build is unofficial.
    tail = ["cargo::rerun-if-changed=src/gateway/ui/shell", f"cargo::rerun-if-env-changed={OFFICIAL}",
            "cargo::rustc-check-cfg=cfg(mcp_gateway_official)"]
    if value is None:
        return head + [f"cargo::rustc-cfg=tp{k}" for k in range(1, n + 1)] + tail
    k = int(value)
    return head + ([f"cargo::rustc-cfg=tp{k}"] if k > 0 else []) + ["cargo::rustc-cfg=tp_partial"] + tail


# The asset index and blob for the staged tree: sorted by the path under shell/, joined with '/', index.html left
# out. Each staged file has its own bytes and length, so a wrong order or a wrong length shows in the index or blob.
CONTENT = {"a.js": "aa", "fonts/b.woff2": "bbb", "index.html": "x"}
STAGED = ["a.js", "fonts/b.woff2"]
INDEX = "".join(f"{r}\t{len(CONTENT[r])}\n" for r in STAGED)
BLOB = "".join(CONTENT[r] for r in STAGED).encode()


def written(env: dict[str, str]) -> tuple[str | None, bytes | None]:
    """The index and blob one run wrote, or None for a file it did not write."""
    idx, blob = Path(env["OUT_DIR"], "ui_assets.idx"), Path(env["OUT_DIR"], "ui_assets.bin")
    return (idx.read_text(encoding="utf-8") if idx.exists() else None,
            blob.read_bytes() if blob.exists() else None)


def stage(workdir: Path, with_folder: bool) -> dict[str, str]:
    """A manifest dir (with or without the asset folder) and an OUT_DIR for one run."""
    manifest, out = workdir / ("manifest" if with_folder else "bare"), workdir / "out"
    shell = manifest / "src/gateway/ui/shell"
    if with_folder:
        (shell / "fonts").mkdir(parents=True, exist_ok=True)
        for rel, text in CONTENT.items():
            (shell / rel).write_text(text, encoding="utf-8")
    else:
        manifest.mkdir(parents=True, exist_ok=True)
    out.mkdir(exist_ok=True)
    for stale in ("ui_assets.idx", "ui_assets.bin"):
        (out / stale).unlink(missing_ok=True)
    return {"CARGO_MANIFEST_DIR": str(manifest), "OUT_DIR": str(out)}


def problems(source: str, workdir: Path) -> list[str]:
    n = int(re.search(r"\bconst\s+N\s*:\s*u32\s*=\s*([0-9]+)\s*;", source).group(1))
    src, exe = workdir / "build.rs", workdir / "build-script"
    src.write_text(source, encoding="utf-8")
    # The build script pulls in its sibling module by `#[path]`, so it is copied next to the build script.
    official = ROOT / "scripts/dev/official-build.rs"
    (workdir / official.name).write_text(official.read_text(encoding="utf-8"), encoding="utf-8")
    built = subprocess.run(["rustc", "--edition", "2024", "-O", str(src), "-o", str(exe)], capture_output=True, text=True)
    if built.returncode != 0:
        return [f"build.rs does not compile: {built.stderr.strip()[:400]}"]
    out = []
    valid = [None, *[str(k) for k in range(0, n + 1)]]
    for value in valid + [str(n + 1), "", "abc"]:
        env = {k: v for k, v in os.environ.items() if k not in (VAR, OFFICIAL)}
        env.update(stage(workdir, True))
        if value is not None:
            env[VAR] = value
        run = subprocess.run([str(exe)], env=env, capture_output=True, text=True)
        if value in valid:
            got = run.stdout.splitlines()
            if run.returncode != 0 or got != expected(n, value):
                out.append(f"{VAR}={value!r}: rc {run.returncode}, printed {got}, expected {expected(n, value)}")
            if written(env) != (INDEX, BLOB):
                out.append(f"{VAR}={value!r}: wrote {written(env)!r}, expected {(INDEX, BLOB)!r}")
        elif run.returncode == 0 or VAR not in run.stderr:
            out.append(f"{VAR}={value!r}: rc {run.returncode}; expected a panic naming {VAR}")
    # No asset folder (the Dockerfile's dependency-cache build): an empty list, not a failure.
    env = {k: v for k, v in os.environ.items() if k not in (VAR, OFFICIAL)}
    env.update(stage(workdir, False))
    run = subprocess.run([str(exe)], env=env, capture_output=True, text=True)
    if run.returncode != 0 or written(env) != ("", b""):
        out.append(f"no asset folder: rc {run.returncode}, wrote {written(env)!r}, expected an empty index and blob")
    return out


def main() -> int:
    source = (ROOT / "scripts/dev/test-parts-build.rs").read_text(encoding="utf-8")
    seeded = {
        "an empty value read as unset": source.replace(
            'match std::env::var("MCP_GATEWAY_TEST_PART") {',
            'match std::env::var("MCP_GATEWAY_TEST_PART")'
            ".ok().filter(|v| !v.is_empty()).ok_or(std::env::VarError::NotPresent) {",
        ),
        "a value above N accepted": source.replace(".filter(|k| *k <= N)", ""),
        "the asset folder's rerun line dropped": source.replace(
            '    println!("cargo::rerun-if-changed=src/gateway/ui/shell");\n', ""
        ),
        "every extension listed": source.replace(".is_some_and(|(_, ext)| SERVED.contains(&ext))", ".is_some()"),
    }
    with tempfile.TemporaryDirectory() as tmp:
        real = problems(source, Path(tmp))
        for problem in real:
            print(f"build.rs: {problem}", file=sys.stderr)
        caught = []
        for name, broken in seeded.items():
            if broken == source:
                print(f"seeded copy '{name}' did not change build.rs: update the seed", file=sys.stderr)
                return 1
            found = problems(broken, Path(tmp))
            # A seed counts only when it compiles and then fails on a value; a compile error proves nothing.
            caught.append(bool(found) and not found[0].startswith("build.rs does not compile"))
            if not caught[-1]:
                print(f"seeded copy '{name}' was not refused on a value: {found}", file=sys.stderr)
    if real or not all(caught):
        return 1
    print(f"build.rs: every value of {VAR} emits exactly its cfgs and the asset list; every seeded copy refused")
    return 0


if __name__ == "__main__":
    sys.exit(main())
