#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""The packed lane: ci.yml's Linux checks on eleven machines instead of one machine per check.

Most of a pull request's time in CI is waiting for a machine, and a job that `needs` another waits twice. So the lane
runs the same steps, packed: no pack needs another, nothing is handed over between machines, and a lib test part is
built and run in one place. It chooses no tests: a pack runs everything its jobs run. It is what a pull request into
main or the release line runs before the merge; ci.yml's `Merge gate` reports it. What it leaves to the full run after
the merge is LEFT, each with its reason.

It holds no copy of a check. A pack names jobs of .github/workflows/ci.yml, and their `run:` steps are read from
there at run time, so a changed check changes here too. `check` fails when ci.yml has a job that neither PACKS nor
LEFT names, or a packed job uses an action the lane does not provide.

    packed_lane.py check
    packed_lane.py list
    packed_lane.py run PACK --record FILE      run a pack here; FILE gets one JSON record; exit 1 on a red check
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import shard_tests  # noqa: E402
from test_throwaway_routing import evaluate  # noqa: E402  (the repository's evaluator of `if:` expressions)

ROOT = Path(__file__).resolve().parents[2]
CI = ROOT / ".github/workflows/ci.yml"
LANE = ROOT / ".github/workflows/packed-lane.yml"

# pack -> the ci.yml jobs it runs, in order: a job id, `id:matrix-value`, or `lib-part:K` (a lib test part, built and
# run in place through shard_tests.run_built_parts, the way the macOS legs do it).
PACKS: dict[str, tuple[str, ...]] = {
    "checks": ("fmt", "file-size-ceiling", "secret-leak-lint", "doc-backticks", "registry-packages", "event-source-scope",
               "control-drift-probes", "unlocked-install-checker", "release-signing-checks", "release-criteria", "audit",
               "timing-asserts", "request-panics", "orphan-test-modules", "capability-pins", "public-repo-hygiene",
               "public-claims"),
    "release-tooling": ("release-script-tests",),
    "clippy-parts": ("check",),
    "clippy-rest": ("check-registry", "check-probes"),
    "lib-1": ("lib-part:1",),
    "lib-2": ("lib-part:2",),
    "lib-3": ("lib-part:3",),
    "lib-4": ("lib-part:4",),
    "lib-5": ("lib-part:5",),
    "int-a": ("test-shards:int-a", "service-template-smoke", "usability-smoke"),
    "int-b": ("test-shards:int-b",),
}
# Every other job of ci.yml, with why the lane does not run it. All of these run after the merge, in the full run.
_FOLD = "folds other jobs' results; runs no check"
_OS = "needs a Windows or macOS machine"
_PUBLISH = "runs outside pull requests, or publishes"
_HELM = "charts: rarely red; main requires two of them by name, and there ci.yml still runs those two"
LEFT: dict[str, str] = {
    "os-int-label": "asks for the label that starts a macOS run on a pull request, which only the off switch does",
    "packed-lane": "the lane itself", "merge-gate": _FOLD,
    "scope": "decides about docs-only changes; the lane does not narrow",
    "clippy-pedantic": _FOLD, "windows-check": _FOLD, "heavy-gate": _FOLD, "macos-check": _FOLD, "test": _FOLD,
    "windows-shards": _OS, "windows-clippy": _OS, "windows-lib-build": _OS, "windows-lib-shards": _OS,
    "macos-shards": _OS, "macos-lib-union": _OS, "macos-int-lane": _OS,
    "linux-lib-build": "builds for other machines; each lib pack builds its own part",
    "linux-lib-union": "compares the lists of all five parts, which no one machine of the lane holds",
    "linux-gateway-bin": "builds for other machines; the pack that needs the binary builds it",
    "test-shards-lib": "its tests are the lib packs; its assembled-guide and refusal rows run after the merge",
    "test-throwaway-hosted": _PUBLISH, "test-trusted": _PUBLISH, "binary-signing-rehearsal": _PUBLISH,
    "binary-sbom-rehearsal": _PUBLISH, "packaged-suite-rehearsal": _PUBLISH, "docker-manifest": _PUBLISH,
    "helm-chart-publish": _PUBLISH,
    "upgrade-rehearsal": "builds two gateways; rarely red", "docker-build": "needs every other job; an image build",
    "helm-chart-smoke": _HELM, "helm-oci-roundtrip": _HELM, "helm-supply-chain": _HELM, "helm-airgap": _HELM,
    "k8s-kind-rollback": _HELM,
    "feature-combos-pr": "thirteen machines of cargo check over feature sets",
    "gws-dry-run": "needs a part another machine built", "linux-keychain": "needs a part another machine built",
    "task-sdk-recovery": "a reusable workflow", "kani": "its own action and its own machine image",
    "package-tests": "26 minutes, and never the only red check in 390 red runs",
    "secrets-scan": "an action with no `run:` step",
}
# Actions a packed job may use: the lane's workflow has already done them (packed-lane.yml).
PROVIDED = ("actions/checkout@", "dtolnay/rust-toolchain@", "Swatinem/rust-cache@", "astral-sh/setup-uv@",
            "./.github/actions/add-swap")
# Steps of a packed job the lane leaves out, by the start of their name: the shadow record of test selection, and a
# look back at memory that belongs to a machine of its own.
SKIPPED_STEPS = ("Affected tests", "Upload the affected tests record", "Memory tripwire")
# The lib part whose sandbox rows need a built gateway (PREVIEW_SANDBOX_GATEWAY_BIN), from where those rows sit.
SANDBOX_ROWS = "src/preview_sandbox"


def jobs() -> dict:
    return yaml.safe_load(CI.read_text(encoding="utf-8"))["jobs"]


def sandbox_parts() -> set[int]:
    """The parts that hold a row under SANDBOX_ROWS, read from the part tags themselves."""
    text = "".join(p.read_text(encoding="utf-8") for p in (ROOT / SANDBOX_ROWS).rglob("*.rs"))
    beside = (ROOT / f"{SANDBOX_ROWS}.rs")
    text += beside.read_text(encoding="utf-8") if beside.exists() else ""
    return {int(k) for k in re.findall(r"#\[cfg\(tp(\d+)\)\]", text)}


class Context:
    """The values `${{ .. }}` can name in a packed job. Unknown names are an error, never an empty string."""

    def __init__(self, temp: Path, matrix: dict[str, str]) -> None:
        event = os.environ.get("GITHUB_EVENT_PATH")
        payload = json.loads(Path(event).read_text(encoding="utf-8")) if event and Path(event).exists() else {}
        env = os.environ.get
        self.values = {
            "github": {"event_name": env("GITHUB_EVENT_NAME", ""), "base_ref": env("GITHUB_BASE_REF", ""),
                       "head_ref": env("GITHUB_HEAD_REF", ""), "ref": env("GITHUB_REF", ""), "sha": env("GITHUB_SHA", ""),
                       "repository": env("GITHUB_REPOSITORY", ""), "server_url": env("GITHUB_SERVER_URL", ""),
                       "workspace": str(ROOT), "run_attempt": env("GITHUB_RUN_ATTEMPT", ""), "event": payload},
            "runner": {"temp": str(temp), "os": env("RUNNER_OS", "Linux")}, "matrix": matrix, "steps": {}, "inputs": {},
        }

    def fill(self, text: str) -> str:
        return re.sub(r"\$\{\{(.*?)\}\}", lambda m: self.lookup(m[1].strip()), str(text))

    def lookup(self, name: str) -> str:
        if re.fullmatch(r"toJSON\(github\.event\.pull_request\.labels\.\*\.name\)", name):
            event = self.values["github"]["event"]
            return json.dumps([x["name"] for x in event.get("pull_request", {}).get("labels", [])])
        if not re.fullmatch(r"[\w.-]+", name) or name.split(".")[0] not in self.values:
            raise ValueError(f"the lane cannot fill in ${{{{ {name} }}}}")
        cur = self.values
        for part in name.split("."):
            cur = cur.get(part) if isinstance(cur, dict) else None
        return "" if cur is None else str(cur).lower() if isinstance(cur, bool) else str(cur)

    def wants(self, condition: object, failed: bool) -> bool:
        if condition is None:
            return not failed
        expr = str(condition)
        ctx = {**self.values, "_status": {"success": not failed, "failure": failed, "cancelled": False}}
        plain = not re.search(r"\b(?:always|cancelled|failure|success)\(\)", expr)
        return evaluate(expr, ctx) and not (failed and plain)


def read_pairs(path: Path) -> dict[str, str]:
    """GITHUB_ENV and GITHUB_OUTPUT files: `name=value` and `name<<END` blocks."""
    out: dict[str, str] = {}
    lines = iter(path.read_text(encoding="utf-8").splitlines() if path.exists() else [])
    for line in lines:
        if m := re.match(r"^([\w-]+)<<(\S+)$", line):
            body = []
            for inner in lines:
                if inner == m[2]:
                    break
                body.append(inner)
            out[m[1]] = "\n".join(body)
        elif "=" in line:
            key, _, value = line.partition("=")
            out[key] = value
    return out


def expand(steps: list[dict]) -> list[dict]:
    """The steps the lane runs: `run:` steps, and those of a local composite action in the action's place."""
    out = []
    for step in steps:
        uses = step.get("uses", "")
        if str(step.get("name", "")).startswith(SKIPPED_STEPS) or uses.startswith(PROVIDED):
            continue
        if uses.startswith("./"):
            action = yaml.safe_load((ROOT / uses / "action.yml").read_text(encoding="utf-8"))
            for inner in action["runs"]["steps"]:
                out.append({**inner, "if": step.get("if"), "inputs": step.get("with", {})})
        elif "run" in step:
            out.append(step)
        else:
            raise ValueError(f"the lane does not provide `{uses}`")
    return out


def run_job(name: str, temp: Path) -> tuple[bool, str]:
    """Run ci.yml's job `name` (or `id:matrix-value`) here. (green, the first red step)."""
    job_id, _, value = name.partition(":")
    workflow = yaml.safe_load(CI.read_text(encoding="utf-8"))
    job = workflow["jobs"][job_id]
    axis = next(iter(job.get("strategy", {}).get("matrix", {"": ""})))
    context = Context(temp, {axis: value} if value else {})
    carried: dict[str, str] = {}
    red = ""
    for n, step in enumerate(expand(job["steps"])):
        if not context.wants(step.get("if"), bool(red)):
            continue
        context.values["inputs"] = {k: context.fill(v) for k, v in step.get("inputs", {}).items()}
        env = {**os.environ, "RUNNER_TEMP": str(temp), "GITHUB_WORKSPACE": str(ROOT), **carried}
        for source in (workflow.get("env"), job.get("env"), step.get("env")):
            env |= {k: context.fill(v) for k, v in (source or {}).items()}
        files = {k: temp / f"{k.lower()}-{n}" for k in ("GITHUB_ENV", "GITHUB_OUTPUT", "GITHUB_PATH")}
        for path in files.values():
            path.touch()
        script = temp / f"step-{n}.sh"
        script.write_text(context.fill(step["run"]), encoding="utf-8")
        shell = ["bash", "--noprofile", "--norc", "-eo", "pipefail"] if step.get("shell") == "bash" else ["bash", "-e"]
        title = str(step.get("name") or step["run"].strip().splitlines()[0])
        print(f"::group::{name}: {title}", flush=True)
        code = subprocess.run([*shell, str(script)], cwd=ROOT / step.get("working-directory", "."),
                              env={**env, **{k: str(v) for k, v in files.items()}}, check=False).returncode
        print("::endgroup::", flush=True)
        carried |= read_pairs(files["GITHUB_ENV"])
        added = files["GITHUB_PATH"].read_text(encoding="utf-8").split()
        if added:
            carried["PATH"] = os.pathsep.join([*reversed(added), carried.get("PATH", os.environ["PATH"])])
        if step.get("id"):
            context.values["steps"][step["id"]] = {"outcome": "failure" if code else "success",
                                                   "outputs": read_pairs(files["GITHUB_OUTPUT"])}
        if code and not step.get("continue-on-error"):
            print(f"::error::{name}: {title} exited {code}", flush=True)
            red = red or title
    return not red, red


def run_lib_part(part: int, temp: Path) -> tuple[bool, str]:
    """Build and run lib test part `part` with every guard the full run's lib legs have."""
    leg = f"part-{part}"
    shard_tests.PARTS.setdefault("linux", {})[leg] = (part,)
    # The guard that matters is run_built_parts' own: the tests that ran are exactly the part's list. A floor would
    # only repeat it, and the union over the parts is test_parts.py's check.
    shard_tests.SHARDS["linux"][leg] = [("parts", ["--lib"], [], 1)]
    os.environ["PREVIEW_SANDBOX_REQUIRED"] = "1"
    if part in sandbox_parts():
        build = ["cargo", "build", "--all-features", "--bin", "mcp-gateway"]
        if subprocess.run(build, cwd=ROOT, check=False).returncode:
            return False, "the gateway binary for the sandbox rows"
        target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
        os.environ["PREVIEW_SANDBOX_GATEWAY_BIN"] = str(target / "debug/mcp-gateway")
    code = shard_tests.run_built_parts("linux", leg, str(temp))
    return code == 0, "" if code == 0 else f"lib test part {part}"


def tidy() -> None:
    """On a runner, each job starts from the committed files, as it does on a machine of its own."""
    if os.environ.get("GITHUB_ACTIONS") == "true":
        subprocess.run(["git", "checkout", "-q", "--", "."], cwd=ROOT, check=True)
        subprocess.run(["git", "clean", "-fdq"], cwd=ROOT, check=True)


def run(pack: str, record: str | None) -> int:
    base = Path(os.environ.get("RUNNER_TEMP") or os.environ.get("TMPDIR") or "/tmp") / f"packed-lane-{pack}"
    rows = []
    for n, name in enumerate(PACKS[pack]):
        temp = base / str(n)
        temp.mkdir(parents=True, exist_ok=True)
        start = time.monotonic()
        try:
            green, where = run_lib_part(int(name[9:]), temp) if name.startswith("lib-part:") else run_job(name, temp)
        except (ValueError, OSError) as error:
            green, where = False, f"the lane itself: {error}"
        rows.append({"job": name, "green": green, "step": where, "seconds": round(time.monotonic() - start, 1)})
        tidy()
    result = {"pack": pack, "sha": os.environ.get("GITHUB_SHA", ""), "green": all(r["green"] for r in rows), "jobs": rows}
    if record:
        Path(record).write_text(json.dumps(result) + "\n", encoding="utf-8")
    lines = [f"| {r['job']} | {'pass' if r['green'] else 'FAIL: ' + r['step']} | {r['seconds'] / 60:.1f} |" for r in rows]
    table = "\n".join([f"### Packed lane: {pack}", "", "| job | result | minutes |", "| --- | --- | --- |", *lines, ""])
    print(table)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as out:
            out.write(table)
    return 0 if result["green"] else 1


def problems(all_jobs: dict, packs: dict[str, tuple[str, ...]], left: dict[str, str], parts: int) -> list[str]:
    """Where the lane and ci.yml disagree."""
    packed = [name for pack in packs.values() for name in pack]
    ids = {name.partition(":")[0] for name in packed} - {"lib-part"}
    out = [f"ci.yml has a job `{j}` that the lane neither runs nor leaves out by name" for j in all_jobs if j not in ids | set(left)]
    out += [f"ci.yml has no job `{j}`" for j in sorted((ids | set(left)) - set(all_jobs))]
    out += [f"`{j}` is both packed and left out" for j in sorted(ids & set(left))]
    out += [f"`{n}` is in two packs" for n in sorted({n for n in packed if packed.count(n) > 1})]
    if (have := sorted(int(n[9:]) for n in packed if n.startswith("lib-part:"))) != list(range(1, parts + 1)):
        out.append(f"the lib packs hold parts {have}, the build script declares {parts}")
    for name in packed:
        job_id, _, value = name.partition(":")
        if job_id not in all_jobs:
            continue
        matrix = all_jobs[job_id].get("strategy", {}).get("matrix", {})
        for axis, values in matrix.items():
            if missing := [v for v in values if f"{job_id}:{v}" not in packed]:
                out.append(f"`{job_id}` has {axis} {missing} in no pack")
        try:
            steps = expand(all_jobs[job_id]["steps"])
        except ValueError as error:
            out.append(f"`{name}`: {error}")
            continue
        blank = Context(Path("/tmp"), {axis: value for axis in matrix})
        for step in steps:
            blank.values["inputs"] = dict.fromkeys(step.get("inputs", {}), "")
            try:
                for text in (step["run"], *(step.get("env") or {}).values()):
                    blank.fill(text)
                blank.wants(step.get("if"), False)
            except (ValueError, AssertionError) as error:
                out.append(f"`{name}`: {error}")
    return out


# What the lane's own workflow sets up, so a packed job may ask for no more than this.
SETUP = {"actions/checkout": {"fetch-depth", "persist-credentials"}, "dtolnay/rust-toolchain": {"toolchain", "components"},
         "Swatinem/rust-cache": {"save-if", "shared-key", "key"}, "astral-sh/setup-uv": {"version", "save-cache"}}
COMPONENTS = {"clippy", "rustfmt"}


def setup_problems(name: str, job: dict, lane: dict) -> list[str]:
    """Set-up a packed job has on its own machine that the lane's machine would lack."""
    out = [f"`{name}` uses `{key}:`, which the lane does not model" for key in ("container", "services", "defaults") if key in job]
    ours = {s["uses"].partition("@")[0]: s for s in lane["steps"] if "uses" in s}
    for step in job["steps"]:
        action = step.get("uses", "").partition("@")[0]
        if action not in SETUP:
            continue
        given = step.get("with") or {}
        out += [f"`{name}` gives {action} `{key}`, which the lane does not" for key in given if key not in SETUP[action]]
        if action not in ours or step["uses"] != ours[action]["uses"]:
            out.append(f"`{name}` pins another {action} than the lane")
        for key in ("toolchain", "version"):
            if key in given and str(given[key]) != str(ours[action]["with"].get(key)):
                out.append(f"`{name}` asks for {action} {key} {given[key]}, the lane has {ours[action]['with'].get(key)}")
        if extra := {c.strip() for c in str(given.get("components", "")).split(",") if c.strip()} - COMPONENTS:
            out.append(f"`{name}` asks for toolchain components {sorted(extra)}")
    return out


def lane_problems(text: str) -> list[str]:
    """The workflow runs every pack, once, whenever ci.yml calls it, and nothing in it can pass without running."""
    doc = yaml.safe_load(text)
    job = next(iter(doc["jobs"].values()))
    listed = job["strategy"]["matrix"]["pack"]
    out = [f"packed-lane.yml lists packs {listed}, packed_lane.py has {list(PACKS)}"] * (listed != list(PACKS))
    if list(doc.get(True) or doc.get("on") or {}) != ["workflow_call"]:  # PyYAML reads `on` as True
        out.append("packed-lane.yml must start only when ci.yml calls it, or a pull request gets two lanes")
    # A pack that is skipped, allowed to fail or cut short would leave the lane green with a check not run.
    for key in ("if", "continue-on-error", "needs"):
        out += [f"packed-lane.yml: the pack job has `{key}:`"] * (key in job)
    ran = [s for s in job["steps"] if "packed_lane.py run" in str(s.get("run", ""))]
    if len(ran) != 1 or {"if", "continue-on-error"} & set(ran[0]):
        out.append("packed-lane.yml: exactly one step runs the pack, with no condition and no allowance")
    return out


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)
    sub.add_parser("check")
    sub.add_parser("list")
    runner = sub.add_parser("run")
    runner.add_argument("pack", choices=PACKS)
    runner.add_argument("--record")
    args = ap.parse_args(argv[1:])
    if args.command == "run":
        return run(args.pack, args.record)
    if args.command == "list":
        print("\n".join(f"{pack}: {' '.join(names)}" for pack, names in PACKS.items()))
        return 0
    all_jobs, text = jobs(), LANE.read_text(encoding="utf-8")
    lane = next(iter(yaml.safe_load(text)["jobs"].values()))
    found = problems(all_jobs, PACKS, LEFT, shard_tests.part_count()) + lane_problems(text)
    found += [p for pack in PACKS.values() for n in pack if (j := all_jobs.get(n.partition(":")[0]))
              for p in setup_problems(n, j, lane)]
    print("\n".join(f"packed-lane: {f}" for f in found) or f"packed-lane: {len(PACKS)} packs, every ci.yml job placed")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
