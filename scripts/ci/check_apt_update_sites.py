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
UPDATE = re.compile(r"\bapt(?:-get)?\b(?:\s+-\S+(?:\s+\S+=\S+)?)*\s+update\b")


def update_steps(text):
    """(job, step name) of each step whose script updates apt without calling the drop script earlier."""
    bad = []
    doc = yaml.safe_load(text) or {}
    for job_id, job in (doc.get("jobs") or {}).items():
        dropped = False  # an earlier step of the job already called the script
        for i, step in enumerate((job or {}).get("steps") or []):
            run = step.get("run")
            if not isinstance(run, str):
                continue
            # Comments may name the command; only live lines count.
            code = "\n".join(l for l in run.splitlines() if not l.lstrip().startswith("#"))
            # A backslash continuation joins the options and `update` into one command.
            code = code.replace("\\\n", " ")
            d = code.find(DROP)
            m = UPDATE.search(code)
            if m and not dropped and (d < 0 or d > m.start()):
                bad.append((job_id, step.get("name") or f"step {i + 1}"))
            dropped = dropped or d >= 0
    return bad


def check(workflows):
    problems = []
    sites = 0
    for path in sorted(workflows.glob("*.yml")):
        text = path.read_text()
        for job, name in update_steps(text):
            problems.append(f"{path.name}: job {job}, step {name!r} updates apt without calling {DROP} first")
        sites += len(UPDATE.findall(text))
    return problems, sites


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
    print("check_apt_update_sites self-test: ok")


def main():
    if "--self-test" in sys.argv:
        self_test()
        return 0
    problems, sites = check(ROOT / ".github/workflows")
    for p in problems:
        print(f"::error::{p}")
    if problems:
        return 1
    print(f"every apt update step has the Microsoft source dropped before it ({DROP})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
