#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Each workflow step that runs an apt update calls scripts/ci/apt-drop-microsoft.sh before it.

apt-get update fails as a whole when any single source fails, and the runner image carries a Microsoft source
that began answering 403 on 2026-12-14. The shell script deletes it; this check keeps a newly added apt step
from forgetting to call the script.

  check_apt_update_sites.py              read .github/workflows
  check_apt_update_sites.py --self-test  run the script and the check on small stubs
"""
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
DROP = "apt-drop-microsoft.sh"
# An apt update: `apt-get update`, with options before it (`-o A=1`, `-c file`), or Playwright's install-deps and
# --with-deps, which run one themselves.
UPDATE = re.compile(
    r"\bapt(?:-get)?\b(?:\s+-\S+(?:\s+[^\s-]\S*)?)*\s+update(?![\w-])"
    r"|\bplaywright\s+install-deps\b|--with-deps\b"
)
# The drop counts only as a command of its own on a line, in a step that always runs.
CALL = re.compile(r"^[ \t]*bash[ \t]+\S*" + re.escape(DROP) + r"[ \t]*$", re.M)


def update_steps(text):
    """(job, step name) of each step whose script updates apt without the drop script called earlier."""
    bad = []
    doc = yaml.safe_load(text) or {}
    for job_id, job in (doc.get("jobs") or {}).items():
        dropped = False  # an earlier step of the job always runs the script
        for i, step in enumerate((job or {}).get("steps") or []):
            run = step.get("run")
            if not isinstance(run, str):
                continue
            # Comments may name the command; only live lines count.
            code = "\n".join(l for l in run.splitlines() if not l.lstrip().startswith("#"))
            # A backslash continuation joins the options and `update` into one command.
            code = code.replace("\\\n", " ")
            call = CALL.search(code)
            m = UPDATE.search(code)
            if m and not dropped and not (call and call.start() < m.start()):
                bad.append((job_id, step.get("name") or f"step {i + 1}"))
            # Only a step that always runs covers the steps after it; its own update it covers either way.
            dropped = dropped or (call is not None and step.get("if") is None)
    return bad


def check(workflows):
    problems = []
    for path in sorted([*workflows.glob("*.yml"), *workflows.glob("*.yaml")]):
        for job, name in update_steps(path.read_text()):
            problems.append(f"{path.name}: job {job}, step {name!r} updates apt without calling {DROP} first")
    return problems


def wf(run):
    return "jobs:\n  a:\n    steps:\n      - name: s\n        run: |\n" + "".join(f"          {l}\n" for l in run)


def self_test():
    drop = f"bash scripts/ci/{DROP}"
    assert not update_steps(wf([drop, "sudo apt-get update"])), "a step that calls the script first is clean"
    assert update_steps(wf(["sudo apt-get update"])) == [("a", "s")], "a step without the script is found"
    assert update_steps(wf(["sudo apt-get update", drop])), "the script after the update is too late"
    assert update_steps(wf(["sudo apt-get update && sudo apt-get install -y x"])), "a one-line update is found"
    two = wf([drop]) + "      - run: sudo apt-get update\n"
    assert not update_steps(two), "the script in an earlier step of the job covers a later update"
    assert update_steps("jobs:\n  a:\n    steps:\n      - run: sudo apt-get update\n" + wf([drop])[len("jobs:\n  a:\n    steps:\n"):]), "later step too late"
    assert update_steps(wf(["sudo timeout 9 apt-get -o A=1 -o B=2 update \\", "  || true"])), "options do not hide it"
    assert not update_steps(wf(["# apt-get update is why", "apt-get install -y x"])), "a comment or install is not one"
    assert update_steps(wf(["sudo apt-get update  # " + drop])), "the script named in a trailing comment is no call"
    assert update_steps(wf([f"echo {drop}", "sudo apt-get update"])), "the script named in another command is no call"
    assert update_steps(wf([f"false && {drop}", "sudo apt-get update"])), "a chained call may not run"
    assert update_steps(wf(["sudo apt-get -c /etc/apt/apt.conf update"])), "an option with a value does not hide it"
    assert update_steps(wf(["npx playwright install-deps chromium"])), "Playwright's install-deps updates apt"
    assert update_steps(wf(["npx playwright install --with-deps chromium"])), "--with-deps updates apt"
    assert not update_steps(wf(["sudo apt-get install -y update-notifier"])), "a package named update-x is no update"
    skipped = "jobs:\n  a:\n    steps:\n      - if: false\n        run: " + drop + "\n      - run: sudo apt-get update\n"
    assert update_steps(skipped), "a call in a step that may be skipped covers nothing"
    assert update_steps(wf(["sudo apt-get -y \\", "  update"])), "a continuation before update is joined"
    assert update_steps(wf(["sudo apt update"])), "`apt update` is an update"
    two_jobs = "jobs:\n  a:\n    steps:\n      - run: " + drop + "\n  b:\n    steps:\n      - run: sudo apt-get update\n"
    assert update_steps(two_jobs) == [("b", "step 1")], "a drop in one job covers nothing in another"
    cond = "jobs:\n  a:\n    steps:\n      - if: false\n        run: " + drop + "\n      - run: sudo apt-get update\n"
    assert update_steps(cond), "a conditional drop step covers no later step"
    own = "jobs:\n  a:\n    steps:\n      - if: true\n        run: |\n          " + drop + "\n          sudo apt-get update\n"
    assert not update_steps(own), "a conditional step covers its own update"

    # The script, on a stub sources directory: only files that name Microsoft go.
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "ubuntu.sources").write_text("URIs: http://archive.example/ubuntu\n")
        (d / "one.list").write_text("deb [arch=amd64] https://packages.microsoft.com/repos/x stable main\n")
        (d / "odd-name.sources").write_text("URIs: https://packages.microsoft.com/repos/azure-cli/\n")
        env = {"APT_SOURCES_DIR": str(d), "APT_SUDO": "", "PATH": "/usr/bin:/bin"}
        script = str(ROOT / "scripts/ci" / DROP)
        subprocess.run(["bash", script], env=env, check=True, capture_output=True)
        left = sorted(p.name for p in d.iterdir())
        assert left == ["ubuntu.sources"], f"only the Ubuntu source stays, got {left}"
        subprocess.run(["bash", script], env=env, check=True, capture_output=True)  # nothing left: still ok
        (d / "ubuntu.sources").unlink()
        subprocess.run(["bash", script], env=env, check=True, capture_output=True)  # empty directory: still ok
    print("check_apt_update_sites self-test: ok")


def main():
    if "--self-test" in sys.argv:
        self_test()
        return 0
    problems = check(ROOT / ".github/workflows")
    for p in problems:
        print(f"::error::{p}")
    if problems:
        return 1
    print(f"every apt update step has the Microsoft source dropped before it ({DROP})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
