# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Mutation evidence for the workflow-wiring assertions in the gate's test suite.

An assertion over workflow text can pass for the wrong reason — a presence
check satisfied by a comment, a prefix match satisfied by a longer subcommand —
and nothing about a green suite says which. Each case below breaks one wiring
rule, or rewrites one in an equivalent spelling, and states the verdict the
suite has to return. A detection gap found once cannot return silently.

The suite reads the copied workflows, not the ones in the working tree: a
harness that edited them in place would leave a mutation behind on a crash.
A case counts as caught only when an assertion failed — an exception exits
non-zero too, and reading that as a detection would report a gap as covered.


Scope: this corpus covers drift and refactors — a gate moved, a condition
rewritten, a flag dropped. It does not cover deliberate obfuscation by someone
with write access to the workflow files, who could equally delete this suite.
A static read of shell inside YAML cannot bound that, and the meta-protection
cannot exceed the review that guards it.
"""

import contextlib
import io
import os
import re
import pathlib
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

HERE = pathlib.Path(__file__).resolve()
WORKFLOWS = HERE.parents[2] / ".github" / "workflows"
SUITE = HERE.with_name("test_check_tag_manifest.py")

CAUGHT, TOLERATED, BROKEN = "caught", "tolerated", "broken"

# A case whose anchor cannot be derived gets this text, which no workflow holds, so
# the runner reports it STALE exactly as it does a typed anchor that went out of date.
STALE = "\0 workflow span not found \0"


def _indent(line):
    return len(line) - len(line.lstrip(" "))


def _span(text, job, first=None, last=None):
    """The text of job `job`, from the start of step `first` through the end of step `last` (default: `first`).

    `first=None` starts at the job's id line; with `last=None` too, the span is the job's head alone, up to its
    first step. A step is named by its `name:`, or, when it has none, by `uses:` and its action without the
    `@ref` (`uses:actions/checkout`). A job runs from its `  <id>:` line under the top-level `jobs:` key up to the
    next line at indent 2 or less; a step from its `      - ` line up to the next line at indent 6 or less, so a
    comment above the next step and the blank lines before it belong to neither. A missing job or step, a name
    two steps of the job share, or `last` before `first` gives STALE: a case built on it then reports stale.
    """
    lines = text.splitlines(keepends=True)
    if "jobs:\n" not in lines:
        return STALE
    top = lines.index("jobs:\n")
    ids = [i for i in range(top + 1, len(lines)) if lines[i] == f"  {job}:\n"]
    if len(ids) != 1:
        return STALE
    start = end = ids[0]
    end += 1
    while end < len(lines) and (not lines[end].strip() or _indent(lines[end]) > 2):
        end += 1
    heads = [i for i in range(start, end) if lines[i].startswith("      - ")]
    steps = {}  # selector -> list of (first line, end line)
    for n, head in enumerate(heads):
        stop = heads[n + 1] if n + 1 < len(heads) else end
        tail = head + 1
        while tail < stop and (not lines[tail].strip() or _indent(lines[tail]) > 6):
            tail += 1
        while not lines[tail - 1].strip():
            tail -= 1
        # Step keys start at column 8 (the `- ` line's or the next lines'); a deeper line,
        # such as a `with:` input called `name`, keeps its extra indent and matches no key.
        keys = [line[8:] for line in lines[head:tail]]
        names = [k[len("name: "):].rstrip("\n") for k in keys if k.startswith("name: ")]
        uses = [k[len("uses: "):].split("@", 1)[0].strip() for k in keys if k.startswith("uses: ")]
        selector = names[0] if names else (f"uses:{uses[0]}" if uses else None)
        steps.setdefault(selector, []).append((head, tail))

    def pick(name):
        found = steps.get(name, [])
        return found[0] if len(found) == 1 else None

    if first is None:
        lo = start
        if last is None:
            hi = heads[0] if heads else end
        else:
            step = pick(last)
            if step is None:
                return STALE
            hi = step[1]
    else:
        a, b = pick(first), pick(first if last is None else last)
        if a is None or b is None or b[0] < a[0]:
            return STALE
        lo, hi = a[0], b[1]
    return "".join(lines[lo:hi])


def _mutate(span, *edits):
    """(span, the span with each (old, new) edit applied in order), or (STALE, STALE) when the span is STALE or an
    `old` is empty or does not occur exactly once in the span as edited so far: a missed edit must make the case
    stale, never leave a valid anchor with a wrong mutation."""
    if span == STALE:
        return STALE, STALE
    out = span
    for old, new in edits:
        # An empty `old` is refused by name: in an empty span it occurs exactly once.
        if not old or out.count(old) != 1:
            return STALE, STALE
        out = out.replace(old, new, 1)
    return span, out


def _mutate_step(span, step, *edits):
    """_mutate over `span`, for a step whose own text is not unique in the file, so the span starts at the job's
    id line and ends with `step`. Every edit must also apply inside `step`: a line that moved into an earlier step
    of the job would otherwise be rewritten there and the case would still report on the step it names."""
    if not span.endswith(step) or _mutate(step, *edits)[0] == STALE:
        return STALE, STALE
    return _mutate(span, *edits)


def _wf_span(workflow, job, first=None, last=None):
    """_span over the workflow file as checked in; the runner mutates a copy of the same bytes."""
    return _span((WORKFLOWS / workflow).read_text(encoding="utf-8"), job, first, last)


# The helpers' own rows. A small workflow: an `on:` key that shares a job's id, a
# nameless step, a step named on its second line, a comment above a step, a step
# input called `name`, a name used in both jobs and one used twice in one job.
_SELF_TEST_WORKFLOW = (
    "on:\n"
    "  push:\n"
    "    branches: [main]\n"
    "jobs:\n"
    "  build:\n"
    "    runs-on: ubuntu-24.04\n"
    "    steps:\n"
    "      - uses: actions/checkout@abc # v1\n"
    "        with:\n"
    "          fetch-depth: 1\n"
    "      - name: Compile\n"
    "        run: make\n"
    "\n"
    "      # Runs the suite.\n"
    "      - if: always()\n"
    "        name: Test\n"
    "        run: make test\n"
    "\n"
    "  push:\n"
    "    needs: build\n"
    "    steps:\n"
    "      - name: Compile\n"
    "        run: make release\n"
    "      - uses: actions/upload-artifact@def # v2\n"
    "        with:\n"
    "          name: artifact\n"
    "      - name: Publish\n"
    "        run: ./publish a\n"
    "      - name: Publish\n"
    "        run: ./publish b\n"
)


def _self_test():
    """Each row: (id, got, want), want a literal. Returns one line per row that disagrees."""
    w = _SELF_TEST_WORKFLOW
    rows = [
        # A comment above the next step and the blank line before it are not part of a step.
        ("S1", _span(w, "build", "Compile"), "      - name: Compile\n        run: make\n"),
        # The job decides: the same step name in the other job is a different step.
        ("S1b", _span(w, "push", "Compile"), "      - name: Compile\n        run: make release\n"),
        ("S2", _span(w, "build", "Compile", "Test"),
         "      - name: Compile\n        run: make\n\n      # Runs the suite.\n"
         "      - if: always()\n        name: Test\n        run: make test\n"),
        ("S3", _span(w, "build", None, "Compile"),
         "  build:\n    runs-on: ubuntu-24.04\n    steps:\n"
         "      - uses: actions/checkout@abc # v1\n        with:\n          fetch-depth: 1\n"
         "      - name: Compile\n        run: make\n"),
        ("S4", _span(w, "build"), "  build:\n    runs-on: ubuntu-24.04\n    steps:\n"),
        ("S5", _span(w, "build", "uses:actions/checkout"),
         "      - uses: actions/checkout@abc # v1\n        with:\n          fetch-depth: 1\n"),
        ("S5b", _span(w, "build", "uses:actions/checkout@abc"), STALE),
        ("S6", _span(w, "build", "Test"), "      - if: always()\n        name: Test\n        run: make test\n"),
        # A nameless step's `with:` input called `name` does not name the step.
        ("S6b", _span(w, "push", "artifact"), STALE),
        ("S6c", _span(w, "push", "uses:actions/upload-artifact"),
         "      - uses: actions/upload-artifact@def # v2\n        with:\n          name: artifact\n"),
        ("S7", _span(w, "deploy", "Compile"), STALE),
        ("S8", _span(w, "build", "Missing"), STALE),
        ("S9", _span(w, "push", "Test"), STALE),
        ("S10", _span(w, "push", "Publish"), STALE),
        ("S11", _span(w, "build", "Test", "Compile"), STALE),
        ("S12", _span(w, "push"), "  push:\n    needs: build\n    steps:\n"),
        # The second edit's text exists only once the first has been applied.
        ("M1", _mutate("a\nb\nc\n", ("b\n", "x\n"), ("a\nx\n", "y\n")), ("a\nb\nc\n", "y\nc\n")),
        ("M2", _mutate("a\nb\nc\n", ("z\n", "")), (STALE, STALE)),
        ("M3", _mutate("a\na\n", ("a\n", "")), (STALE, STALE)),
        ("M4", _mutate(STALE, ("span", "spun")), (STALE, STALE)),
        ("M5", _mutate("a\nb\n", ("", "x\n")), (STALE, STALE)),
        # An empty span holds the empty string exactly once; the edit is still refused.
        ("M6", _mutate("", ("", "x\n")), (STALE, STALE)),
        # The edit must land in the named step, the span's last part, not earlier in the job.
        ("T1", _mutate_step("a\nb\nc\n", "c\n", ("c\n", "C\n")), ("a\nb\nc\n", "a\nb\nC\n")),
        ("T2", _mutate_step("a\nb\nc\n", "c\n", ("b\n", "B\n")), (STALE, STALE)),
        # The edit applies inside the step, but the step does not end the span.
        ("T3", _mutate_step("c\nd\n", "c\n", ("c\n", "C\n")), (STALE, STALE)),
        # The step check applies the edits in order, as _mutate does: the second edits the first's text.
        ("T4", _mutate_step("a\nb\n", "b\n", ("b\n", "x\n"), ("x\n", "y\n")), ("a\nb\n", "a\ny\n")),
        # The swap keeps a comment between the two steps with the moved step.
        ("W1", _recheck_moved_before_publish("A\n", "C\n", "A\n\n      # c\nC\n"),
         ("A\n\n      # c\nC\n", "      # c\nC\n\nA\n")),
        # A step between the two would move too, so the case goes stale instead.
        ("W2", _recheck_moved_before_publish("A\n", "C\n", "A\n      - name: B\n        run: b\nC\n"),
         (STALE, STALE)),
    ]
    out = [f"{name}: got {got!r}, want {want!r}" for name, got, want in rows if got != want]
    # The marker is what makes a case stale, so it must occur in no workflow.
    for text in [w] + [p.read_text(encoding="utf-8") for p in sorted(WORKFLOWS.glob("*.y*ml"))]:
        if STALE in text:
            out.append("STALE marker occurs in a workflow text")
    # A replacement derived from a span that went stale makes the case stale; the marker
    # is never written into a workflow copy. The file is left as it was.
    with tempfile.TemporaryDirectory() as directory:
        probe = pathlib.Path(directory) / "w.yml"
        probe.write_text("a\n", encoding="utf-8")
        got = verdict(pathlib.Path(directory), "w.yml", "a\n", "b\n" + STALE)
        if got != (None, "") or probe.read_text(encoding="utf-8") != "a\n":
            out.append(f"V1: got {got[0]!r}, want None and the file unchanged")
    return out + _parallel_rows()


def _parallel_rows():
    """P1-P4, the parallel runner on a stub corpus whose stub verdict is each case's `after`: every label is reported
    once, in case order; a wrong expected verdict exits 1; a worker's exception reaches the caller with no hang; and
    no two running cases ever hold the same copy, while some do run at once."""
    out = []
    lock = threading.Lock()
    held, clashes, peak = set(), [], [0]

    def stub(copy, _workflow, _before, after):
        with lock:
            clashes.extend([copy] * (copy in held))
            held.add(copy)
            peak[0] = max(peak[0], len(held))
        # Later cases finish first, so a result reported against the wrong case shows as a mismatch.
        time.sleep(0.004 * (20 - int(after[1:])) if after.startswith("v") else 0.02)
        with lock:
            held.discard(copy)
        if after == "raise":
            raise RuntimeError("stub worker failed")
        return after, ""

    cases = [(f"c{i}", "w.yml", "x", f"v{i}", f"v{i}") for i in range(16)]

    def run(corpus):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = report(corpus, judged(corpus, stub, 4))
        said = [line.split()[1].rstrip(":") for line in buf.getvalue().splitlines()
                if line.startswith(("ok ", "FAIL ", "STALE "))]
        return rc, said

    rc, said = run(cases)
    if (rc, said) != (0, [c[0] for c in cases]):
        out.append(f"P1: got exit {rc} and labels {said}, want 0 and each label once in case order")
    wrong = [*cases[:5], ("c-wrong", "w.yml", "x", "v5", "v6"), *cases[5:]]
    if run(wrong)[0] != 1:
        out.append("P2: a case whose expected verdict is wrong did not exit 1")
    raised = []

    def raising():
        try:
            judged([*cases, ("c-raise", "w.yml", "x", "raise", CAUGHT), *cases], stub, 4)
        except RuntimeError as error:
            raised.append(str(error))

    worker = threading.Thread(target=raising, daemon=True)
    worker.start()
    worker.join(60)
    if worker.is_alive() or raised != ["stub worker failed"]:
        out.append(f"P3: a worker's exception gave {raised} (still running: {worker.is_alive()})")
    if clashes or peak[0] < 2:
        out.append(f"P4: copies held twice {clashes}, at most {peak[0]} cases at once (want 2 or more)")
    return out
# docker.yml's smoke step and the push step it guards, verbatim. Held apart so
# the reordering case can swap them whole: deleting the gate and moving it
# below the push are different regressions, and only the second one leaves a
# workflow that still names the gate, still blocks on it, and still proves the
# image starts -- about bytes already pushed.
SMOKE_STEP = (
    "      - name: Smoke test the image (it must start and report healthy)\n"
    "        run: scripts/ci/smoke-image.sh"
    ' "${REGISTRY}/mikkoparkkola/mcp-gateway:scan"\n'
)
PUSH_STEP = (
    "      - name: Upload the digest\n"
    "        if: github.event_name != 'pull_request'"
    " && !startsWith(github.ref, 'refs/tags/v')\n"
    "        uses: actions/upload-artifact"
    "@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2\n"
    "        with:\n"
    "          name: image-digest-${{ matrix.arch }}\n"
    "          path: digests/${{ matrix.arch }}\n"
    "          # Read by the manifest job. Kept for the repository's 90-day retention\n"
    "          # cap so a failed manifest job can be retried without rebuilding the\n"
    "          # legs (RELEASING.md rule 4).\n"
    "          retention-days: 90\n"
    "          if-no-files-found: error\n"
)

# (label, workflow, before, after, expected) — `before` must occur verbatim.
# Steps the first cases mutate, read from the workflows (each case's edit must
# occur once inside its step, or the case reports stale).
_SIGN_STEP = _wf_span("ci.yml", "docker-manifest", "Cosign keyless-sign the list and both children")
_SBOM_STEP = _wf_span("ci.yml", "docker-manifest", "Generate + attest an SBOM (SPDX JSON) per published digest")
_HOMEBREW_HEAD = _wf_span("release.yml", "homebrew-update", None, "Download checksums for the verified tag")

CASES = [
    # Regressions. Each is a rewiring that publishes wrongly or verifies
    # nothing, and each was reachable while the suite stayed green.
    (
        "verify-step-deleted",
        "ci.yml",
        '              cosign verify --timeout 2m \\\n'
        '                --certificate-identity "${IDENTITY}" \\\n'
        "                --certificate-oidc-issuer "
        "'https://token.actions.githubusercontent.com' \\\n"
        '                "${IMAGE}@${d}" > /dev/null \\\n'
        "                && cosign verify-attestation",
        "              cosign verify-attestation",
        CAUGHT,
    ),
    (
        "verify-attestation-stdout-back-in-the-log",
        "ci.yml",
        '                "${IMAGE}@${d}" > /dev/null \\\n'
        "                && break\n",
        '                "${IMAGE}@${d}" \\\n'
        "                && break\n",
        CAUGHT,
    ),
    (
        "verify-step-timeout-deleted",
        "ci.yml",
        "        timeout-minutes: 15\n        env:\n          LIST: ${{ steps.list.outputs.list }}\n          AMD64:",
        "        env:\n          LIST: ${{ steps.list.outputs.list }}\n          AMD64:",
        CAUGHT,
    ),
    (
        "verify-attestation-stdout-repointed-to-stderr",
        "ci.yml",
        '                "${IMAGE}@${d}" > /dev/null \\\n'
        "                && break\n",
        '                "${IMAGE}@${d}" > /dev/null >&2 \\\n'
        "                && break\n",
        CAUGHT,
    ),
    (
        "verify-attestation-both-streams-dropped-by-amp",
        "ci.yml",
        '                "${IMAGE}@${d}" > /dev/null \\\n'
        "                && break\n",
        '                "${IMAGE}@${d}" > /dev/null &> /dev/null \\\n'
        "                && break\n",
        CAUGHT,
    ),
    (
        "verify-step-timeout-too-tight",
        "ci.yml",
        "        timeout-minutes: 15\n        env:\n          LIST: ${{ steps.list.outputs.list }}\n          AMD64:",
        "        timeout-minutes: 1\n        env:\n          LIST: ${{ steps.list.outputs.list }}\n          AMD64:",
        CAUGHT,
    ),
    (
        "verify-step-stderr-dropped-by-exec",
        "ci.yml",
        "          set -euo pipefail\n          IMAGE=ghcr.io/mikkoparkkola/mcp-gateway\n          for d in \"${LIST}\" \"${AMD64}\" \"${ARM64}\" \"${LIST_FULL}\" \"${AMD64_FULL}\" \"${ARM64_FULL}\"; do\n            for attempt in 1 2 3; do\n",
        "          set -euo pipefail\n          exec 2>/dev/null\n          IMAGE=ghcr.io/mikkoparkkola/mcp-gateway\n          for d in \"${LIST}\" \"${AMD64}\" \"${ARM64}\" \"${LIST_FULL}\" \"${AMD64_FULL}\" \"${ARM64_FULL}\"; do\n            for attempt in 1 2 3; do\n",
        CAUGHT,
    ),
    (
        "verify-step-timeout-raised-to-hours",
        "ci.yml",
        "        timeout-minutes: 15\n        env:\n          LIST: ${{ steps.list.outputs.list }}\n          AMD64:",
        "        timeout-minutes: 360\n        env:\n          LIST: ${{ steps.list.outputs.list }}\n          AMD64:",
        CAUGHT,
    ),
    (
        "verify-attestation-stderr-dropped-too",
        "ci.yml",
        '                "${IMAGE}@${d}" > /dev/null \\\n'
        "                && break\n",
        '                "${IMAGE}@${d}" > /dev/null 2>&1 \\\n'
        "                && break\n",
        CAUGHT,
    ),
    # The bounded retry. A third failure that falls out of the loop passes
    # the step with nothing verified; a dropped cosign timeout leaves only the
    # step bound, which a wedged runner has been seen to ignore.
    (
        "verify-retry-falls-through-on-the-last-attempt",
        "ci.yml",
        '              if [ "${attempt}" -eq 3 ]; then exit 1; fi\n',
        '              if [ "${attempt}" -eq 3 ]; then break; fi\n',
        CAUGHT,
    ),
    (
        "verify-loses-the-cosign-timeout",
        "ci.yml",
        "                && cosign verify-attestation --type spdxjson --timeout 2m \\\n",
        "                && cosign verify-attestation --type spdxjson \\\n",
        CAUGHT,
    ),
    (
        "gate-behind-an-exit-on-the-line-above",
        "docker.yml",
        "        run: python3 scripts/release/check_tag_manifest.py",
        "        run: |\n          exit 0\n          python3 scripts/release/check_tag_manifest.py",
        CAUGHT,
    ),
    (
        "gate-behind-an-exec",
        "docker.yml",
        "        run: python3 scripts/release/check_tag_manifest.py",
        "        run: |\n          exec true\n          python3 scripts/release/check_tag_manifest.py",
        CAUGHT,
    ),
    (
        "gate-echoed-as-quoted-data",
        "docker.yml",
        "        run: python3 scripts/release/check_tag_manifest.py",
        "        run: |\n          echo '\n          NOTE: |\n"
        "            python3 scripts/release/check_tag_manifest.py\n          '",
        CAUGHT,
    ),
    (
        # Any signer whose certificate identity is a URL satisfies `.*`, so the
        # check passes for a signature this workflow did not produce.
        "identity-relaxed-to-a-regexp",
        "ci.yml",
        '              cosign verify --timeout 2m \\\n                --certificate-identity "${IDENTITY}"',
        '              cosign verify --timeout 2m \\\n                --certificate-identity-regexp ".*"',
        CAUGHT,
    ),
    (
        "sign-step-loses-its-digest-binding",
        "ci.yml",
        *_mutate(
            _SIGN_STEP,
            ("        if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')\n        env:\n          LIST: ${{ steps.list.outputs.list }}\n          AMD64: ${{ steps.list.outputs.amd64 }}\n          ARM64: ${{ steps.list.outputs.arm64 }}\n",
             ''),
        ),
        CAUGHT,
    ),
    (
        # The name still resolves an expression, and the expression still
        # reads a step output. It reads the version, so the signature would
        # cover a tag that moves rather than the bytes that were published.
        "digest-rebound-to-a-tag",
        "ci.yml",
        "      - name: Cosign keyless-sign the list and both children\n"
        "        if: github.event_name == 'push'"
        " && startsWith(github.ref, 'refs/tags/v')\n"
        "        env:\n          LIST: ${{ steps.list.outputs.list }}\n",
        "      - name: Cosign keyless-sign the list and both children\n"
        "        if: github.event_name == 'push'"
        " && startsWith(github.ref, 'refs/tags/v')\n"
        "        env:\n          LIST: ${{ steps.meta.outputs.version }}\n",
        CAUGHT,
    ),
    (
        # The output-name half of the digest binding (#570). The name still
        # reads the `list` step, but its amd64 child: the signature would cover
        # one platform's image instead of the index clients resolve.
        "list-bound-to-the-amd64-output",
        "ci.yml",
        "      - name: Cosign keyless-sign the list and both children\n"
        "        if: github.event_name == 'push'"
        " && startsWith(github.ref, 'refs/tags/v')\n"
        "        env:\n          LIST: ${{ steps.list.outputs.list }}\n",
        "      - name: Cosign keyless-sign the list and both children\n"
        "        if: github.event_name == 'push'"
        " && startsWith(github.ref, 'refs/tags/v')\n"
        "        env:\n          LIST: ${{ steps.list.outputs.amd64 }}\n",
        CAUGHT,
    ),
    (
        # The publisher loses its own gate step while docker-build keeps a
        # byte-identical one; the tags would read an unset version (#570). A
        # presence pin: text attribution catches it too. The attribution
        # witnesses are the echoed and commented-out gate cases above.
        "publisher-gate-step-deleted-builder-twin-kept",
        "ci.yml",
        "      - name: Extract tag\n"
        "        if: github.event_name == 'push'"
        " && startsWith(github.ref, 'refs/tags/v')\n"
        "        id: meta\n"
        "        run: python3 scripts/release/check_tag_manifest.py\n",
        "",
        CAUGHT,
    ),
    (
        # The step still runs the gate, but it is no longer `meta`, so
        # `steps.meta.outputs.version` resolves to the empty string.
        "publisher-gate-step-loses-its-id",
        "ci.yml",
        "        id: meta\n"
        "        run: python3 scripts/release/check_tag_manifest.py\n"
        "\n      - uses: docker/setup-buildx-action",
        "        id: gate\n"
        "        run: python3 scripts/release/check_tag_manifest.py\n"
        "\n      - uses: docker/setup-buildx-action",
        CAUGHT,
    ),
    (
        # The identity names a workflow that no longer signs anything, so the
        # verification can only pass against a signature nothing produces.
        "identity-points-at-the-other-publisher",
        "ci.yml",
        "/.github/workflows/ci.yml@${{ github.ref }}",
        "/.github/workflows/docker.yml@${{ github.ref }}",
        CAUGHT,
    ),
    (
        "gate-invocation-commented-out",
        "docker.yml",
        "        run: python3 scripts/release/check_tag_manifest.py",
        "        run: |\n          # python3 scripts/release/check_tag_manifest.py\n          true",
        CAUGHT,
    ),
    (
        "needs-verify-replaced-by-a-comment",
        "release.yml",
        "build, verify, packaged-suite]",
        "build, packaged-suite] # verify",
        CAUGHT,
    ),
    (
        "prerelease-skip-deleted",
        "release.yml",
        "needs.verify.outputs.is_prerelease != 'true'",
        "true",
        CAUGHT,
    ),
    (
        "dispatch-tag-moved-into-a-run-block",
        "release.yml",
        "        run: cargo fmt --all -- --check",
        "        run: echo ${{ inputs.tag }}",
        CAUGHT,
    ),
    (
        "step-without-a-name-borrows-its-neighbours-digest",
        "ci.yml",
        *_mutate(
            _SBOM_STEP,
            ("      - name: Generate + attest an SBOM (SPDX JSON) per published digest\n        if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')\n        env:\n          LIST: ${{ steps.list.outputs.list }}\n          AMD64: ${{ steps.list.outputs.amd64 }}\n          ARM64: ${{ steps.list.outputs.arm64 }}\n",
             '      - id: attest\n        name: Generate + attest an SBOM (SPDX JSON) per published digest\n'),
        ),
        CAUGHT,
    ),
    (
        "gate-invocation-echoed",
        "ci.yml",
        '        id: meta\n        run: python3 scripts/release/check_tag_manifest.py',
        '        id: meta\n        run: echo python3 scripts/release/check_tag_manifest.py',
        CAUGHT,
    ),
    (
        "gate-invocation-inside-an-echoed-string",
        "ci.yml",
        '        id: meta\n        run: python3 scripts/release/check_tag_manifest.py',
        '        id: meta\n        run: echo "skipped; python3 scripts/release/check_tag_manifest.py"',
        CAUGHT,
    ),
    (
        "gate-invocation-commented-out-in-ci",
        "ci.yml",
        '        id: meta\n        run: python3 scripts/release/check_tag_manifest.py',
        '        id: meta\n        run: |\n          # python3 scripts/release/check_tag_manifest.py\n          true',
        CAUGHT,
    ),
    (
        "gate-invocation-commented-out-in-release",
        "release.yml",
        '        run: python3 scripts/release/check_tag_manifest.py --tag "$INPUT_TAG"',
        "        run: |\n"
        '          # python3 scripts/release/check_tag_manifest.py --tag "$INPUT_TAG"\n'
        "          true",
        CAUGHT,
    ),
    (
        "prerelease-skip-moved-onto-a-step",
        "release.yml",
        *_mutate(
            _HOMEBREW_HEAD,
            (" && needs.verify.outputs.is_prerelease != 'true'\n",
             "\n"),
            ('      - name: Download checksums for the verified tag\n',
             "      - name: Download checksums for the verified tag\n        if: needs.verify.outputs.is_prerelease != 'true'\n"),
        ),
        CAUGHT,
    ),
    (
        "prerelease-skip-made-optional",
        "release.yml",
        "is_prerelease != 'true'",
        "is_prerelease != 'true' || true",
        CAUGHT,
    ),
    (
        "digest-reassigned-in-the-shell",
        "ci.yml",
        '            cosign sign --yes "${IMAGE}@${d}"\n',
        '            LIST="${{ steps.meta.outputs.version }}"\n'
        '            cosign sign --yes "${IMAGE}@${d}"\n',
        CAUGHT,
    ),
    (
        "dispatch-tag-in-a-run-comment",
        "release.yml",
        '        run: python3 scripts/release/check_tag_manifest.py --tag "$INPUT_TAG"',
        "        run: |\n"
        "          # releasing ${{ inputs.tag }}\n"
        '          python3 scripts/release/check_tag_manifest.py --tag "$INPUT_TAG"',
        CAUGHT,
    ),
    (
        "folded-if-hides-the-steps-sibling-run",
        "release.yml",
        "      - name: Check formatting\n        run: cargo fmt --all -- --check",
        "      - if: >-\n          true\n        run: echo ${{ inputs.tag }}",
        CAUGHT,
    ),
    (
        "dispatch-tag-in-index-notation",
        "release.yml",
        "        run: cargo fmt --all -- --check",
        "        run: echo ${{ inputs['tag'] }}",
        CAUGHT,
    ),
    (
        # The loop variable is what cosign expands, so rebinding `d` redirects
        # every signature in the loop while the three digest bindings above it
        # stay untouched.
        "loop-variable-reassigned-in-the-shell",
        "ci.yml",
        '            cosign sign --yes "${IMAGE}@${d}"\n',
        '            d="${{ steps.meta.outputs.version }}"\n'
        '            cosign sign --yes "${IMAGE}@${d}"\n',
        CAUGHT,
    ),
    (
        # Binding a digest is not signing it: a `for` list that lost its
        # platform children signs the index alone, and the job's own verify
        # loop stays green because it checks what was signed.
        "sign-loop-drops-the-platform-children",
        "ci.yml",
        '          for d in "${LIST}" "${AMD64}" "${ARM64}" "${LIST_FULL}" "${AMD64_FULL}" "${ARM64_FULL}"; do\n'
        '            cosign sign',
        '          for d in "${LIST}"; do\n            cosign sign',
        CAUGHT,
    ),
    (
        "digest-reassigned-inline-in-the-shell",
        "ci.yml",
        '            cosign sign --yes "${IMAGE}@${d}"\n',
        '            LIST="${{ steps.meta.outputs.version }}"; '
        'cosign sign --yes "${IMAGE}@${d}"\n',
        CAUGHT,
    ),
    (
        # Single quotes are the shell's: `${d}` never expands and cosign is
        # handed a literal reference no registry resolves.
        "digest-reference-single-quoted",
        "ci.yml",
        '            cosign sign --yes "${IMAGE}@${d}"',
        "            cosign sign --yes '${IMAGE}@${d}'",
        CAUGHT,
    ),
    (
        "prerelease-guard-negated",
        "release.yml",
        "needs.verify.outputs.is_prerelease != 'true'",
        "!(needs.verify.outputs.is_prerelease != 'true')",
        CAUGHT,
    ),
    (
        "prerelease-skip-moved-into-env",
        "release.yml",
        " && needs.verify.outputs.is_prerelease != 'true'\n",
        "\n    env:\n      if: needs.verify.outputs.is_prerelease != 'true'\n",
        CAUGHT,
    ),
    (
        "heredoc-steps-line-hides-a-lost-digest-binding",
        "ci.yml",
        *_mutate(
            _SIGN_STEP,
            ("        if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')\n        env:\n          LIST: ${{ steps.list.outputs.list }}\n          AMD64: ${{ steps.list.outputs.amd64 }}\n          ARM64: ${{ steps.list.outputs.arm64 }}\n          LIST_FULL: ${{ steps.list.outputs.list_full }}\n          AMD64_FULL: ${{ steps.list.outputs.amd64_full }}\n          ARM64_FULL: ${{ steps.list.outputs.arm64_full }}\n",
             ''),
            ('        run: |\n',
             "        run: |\n          cat <<'YAML'\n          steps:\n          YAML\n"),
        ),
        CAUGHT,
    ),
    (
        "signing-step-allowed-to-fail-at-its-name-key",
        "ci.yml",
        "      - name: Cosign keyless-sign the list and both children\n",
        "      - name: Cosign keyless-sign the list and both children\n"
        "        continue-on-error: true\n",
        CAUGHT,
    ),
    (
        "gate-step-allowed-to-fail",
        "docker.yml",
        "        run: python3 scripts/release/check_tag_manifest.py\n",
        "        continue-on-error: true\n"
        "        run: python3 scripts/release/check_tag_manifest.py\n",
        CAUGHT,
    ),
    (
        "steps-key-in-a-heredoc-hides-the-signing-step",
        "ci.yml",
        *_mutate(
            _SIGN_STEP,
            ("      - name: Cosign keyless-sign the list and both children\n        if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')\n        env:\n          LIST: ${{ steps.list.outputs.list }}\n          AMD64: ${{ steps.list.outputs.amd64 }}\n          ARM64: ${{ steps.list.outputs.arm64 }}\n",
             "      - name: Describe the job\n        run: |\n          cat <<'EOF'\n          steps:\n          EOF\n      - name: Cosign keyless-sign the list and both children\n"),
        ),
        CAUGHT,
    ),
    # The classification itself. Every guard above reads it from another job;
    # forcing the producer leaves each guard's text intact and its decision
    # meaningless.
    (
        "verify-output-forced-stable",
        "release.yml",
        "      is_prerelease: ${{ steps.channel.outputs.is_prerelease }}",
        "      is_prerelease: false",
        CAUGHT,
    ),
    (
        "verify-output-bound-to-a-missing-step",
        "release.yml",
        "      is_prerelease: ${{ steps.channel.outputs.is_prerelease }}",
        "      is_prerelease: ${{ steps.missing.outputs.is_prerelease }}",
        CAUGHT,
    ),
    (
        "classifying-job-disabled",
        "release.yml",
        "  verify:\n",
        "  verify:\n    if: false\n",
        CAUGHT,
    ),
    (
        "ci-latest-tag-guard-negated",
        "ci.yml",
        "steps.meta.outputs.is_prerelease != 'true' && 'ghcr.io/mikkoparkkola/mcp-gateway:latest'",
        "!steps.meta.outputs.is_prerelease != 'true' && 'ghcr.io/mikkoparkkola/mcp-gateway:latest'",
        CAUGHT,
    ),
    (
        "npm-dist-tag-forced-latest",
        "release.yml",
        "          DIST_TAG: ${{ needs.verify.outputs.is_prerelease == 'true' && 'next' || 'latest' }}",
        "          DIST_TAG: latest",
        CAUGHT,
    ),
    # Equivalent spellings. A suite that fails these is a suite nobody can
    # reformat a workflow under, which is how textual assertions get deleted.
    (
        "digest-value-quoted",
        "ci.yml",
        "      - name: Cosign keyless-sign the list and both children\n"
        "        if: github.event_name == 'push'"
        " && startsWith(github.ref, 'refs/tags/v')\n"
        "        env:\n          LIST: ${{ steps.list.outputs.list }}\n",
        "      - name: Cosign keyless-sign the list and both children\n"
        "        if: github.event_name == 'push'"
        " && startsWith(github.ref, 'refs/tags/v')\n"
        '        env:\n          LIST: "${{ steps.list.outputs.list }}"\n',
        TOLERATED,
    ),
    (
        # A comment after the command is a comment.
        "trailing-comment-on-the-sign-command",
        "ci.yml",
        '            cosign sign --yes "${IMAGE}@${d}"',
        '            cosign sign --yes "${IMAGE}@${d}" # keyless, OIDC',
        TOLERATED,
    ),
    (
        "prerelease-condition-folded",
        "release.yml",
        "    if: needs.resolve.outputs.publish == '1' && needs.verify.outputs.is_prerelease != 'true'",
        "    if: >-\n      needs.resolve.outputs.publish == '1' &&\n      needs.verify.outputs.is_prerelease != 'true'",
        TOLERATED,
    ),
    (
        "dispatch-tag-in-an-if-condition",
        "release.yml",
        "  verify:\n",
        "  verify:\n    if: ${{ inputs.tag != '' }}\n",
        TOLERATED,
    ),
    (
        "needs-in-block-form",
        "release.yml",
        "    needs: [resolve, build, verify, packaged-suite]",
        "    needs:\n      - resolve\n      - build\n      - verify\n      - packaged-suite",
        TOLERATED,
    ),
    (
        "digest-expression-without-inner-spaces",
        "ci.yml",
        "      - name: Cosign keyless-sign the list and both children\n"
        "        if: github.event_name == 'push'"
        " && startsWith(github.ref, 'refs/tags/v')\n"
        "        env:\n          LIST: ${{ steps.list.outputs.list }}\n",
        "      - name: Cosign keyless-sign the list and both children\n"
        "        if: github.event_name == 'push'"
        " && startsWith(github.ref, 'refs/tags/v')\n"
        "        env:\n          LIST: ${{steps.list.outputs.list}}\n",
        TOLERATED,
    ),
    (
        # A digest has no shell metacharacters, so dropping the quotes changes
        # nothing about what is signed.
        "digest-reference-unquoted",
        "ci.yml",
        '            cosign sign --yes "${IMAGE}@${d}"',
        '            cosign sign --yes ${IMAGE}@${d}',
        TOLERATED,
    ),
    (
        "dispatch-tag-in-a-folded-if",
        "release.yml",
        "  verify:\n",
        "  verify:\n    if: >-\n      ${{ inputs.tag != '' }}\n",
        TOLERATED,
    ),
    (
        "gate-invocation-as-a-quoted-scalar",
        "docker.yml",
        "        run: python3 scripts/release/check_tag_manifest.py",
        "        run: 'python3 scripts/release/check_tag_manifest.py'",
        TOLERATED,
    ),
    (
        "dispatch-input-named-in-a-shell-comment",
        "release.yml",
        "        run: cargo fmt --all -- --check",
        "        run: |\n          # INPUT_TAG comes from inputs.tag\n"
        "          cargo fmt --all -- --check",
        TOLERATED,
    ),
    (
        "gate-invocation-as-an-inline-list-item",
        "docker.yml",
        "        run: python3 scripts/release/check_tag_manifest.py\n",
        "        run: true\n\n      - run: python3 scripts/release/check_tag_manifest.py\n",
        TOLERATED,
    ),
    (
        "unrelated-job-env-expression-with-a-disjunction",
        "release.yml",
        "is_prerelease != 'true'\n",
        "is_prerelease != 'true'\n"
        "    env:\n      DISPLAY: ${{ env.DISPLAY || ':0' }}\n",
        TOLERATED,
    ),
    (
        "gate-invocation-as-a-list-item",
        "docker.yml",
        "        run: python3 scripts/release/check_tag_manifest.py",
        "        run: 'true'\n      - run: python3 scripts/release/check_tag_manifest.py",
        TOLERATED,
    ),
    (
        # A prefix match approves a different file: `.bak` is a copy nobody
        # maintains, and a renamed gate is no gate.
        "gate-invocation-with-a-suffixed-filename",
        "docker.yml",
        '        run: python3 scripts/release/check_tag_manifest.py',
        "        run: python3 scripts/release/check_tag_manifest.py.bak",
        CAUGHT,
    ),
    (
        # A heredoc hands its body to `cat` as data. The text reads as the
        # invocation; nothing in it runs.
        "gate-invocation-printed-from-a-heredoc",
        "docker.yml",
        '        run: python3 scripts/release/check_tag_manifest.py',
        "        run: |\n          cat <<'SH'\n"
        "          python3 scripts/release/check_tag_manifest.py\n          SH",
        CAUGHT,
    ),
    (
        # `echo cosign sign` prints a command line. Nothing is signed.
        "cosign-sign-echoed-instead-of-run",
        "ci.yml",
        '            cosign sign --yes "${IMAGE}@${d}"',
        '            echo cosign sign --yes "${IMAGE}@${d}"',
        CAUGHT,
    ),
    (
        # A condition that is false on every run is a deletion that leaves the
        # step in the file for a reader to find.
        "gate-step-disabled-by-a-false-condition",
        "docker.yml",
        "        if: startsWith(github.ref, 'refs/tags/v')\n        run: python3 scripts/release/check_tag_manifest.py",
        "        if: false\n" + '        run: python3 scripts/release/check_tag_manifest.py',
        CAUGHT,
    ),
    (
        # The step's status is its last command's, so `|| true` reports a
        # successful signature over a failed one.
        "cosign-sign-failure-swallowed",
        "ci.yml",
        '            cosign sign --yes "${IMAGE}@${d}"',
        '            cosign sign --yes "${IMAGE}@${d}"' + " || true",
        CAUGHT,
    ),
    (
        # Inside a block scalar the quotes are the shell's: bash looks for one
        # command whose name is the whole quoted string.
        "gate-invocation-quoted-inside-a-block-scalar",
        "docker.yml",
        '        run: python3 scripts/release/check_tag_manifest.py',
        "        run: |\n          'python3 scripts/release/check_tag_manifest.py'",
        CAUGHT,
    ),
    (
        # Single quotes bash keeps: the trailing space inside them makes the
        # whole thing one literal argument the registry cannot resolve, and
        # `${d}` never expands.
        "digest-reference-single-quoted-with-trailing-space",
        "ci.yml",
        '            cosign sign --yes "${IMAGE}@${d}"',
        "            cosign sign --yes '${IMAGE}@${d} '",
        CAUGHT,
    ),
    (
        # Equivalent spellings. `true && …` runs the gate, and the gate's exit
        # status is still the step's.
        "gate-invocation-after-an-unquoted-separator",
        "docker.yml",
        '        run: python3 scripts/release/check_tag_manifest.py',
        "        run: true && python3 scripts/release/check_tag_manifest.py",
        TOLERATED,
    ),
    (
        # `''` is YAML's escaped apostrophe, not the end of the scalar, so the
        # `#` after it stays inside the command.
        "gate-invocation-with-a-doubled-apostrophe",
        "docker.yml",
        '        run: python3 scripts/release/check_tag_manifest.py',
        "        run: 'python3 scripts/release/check_tag_manifest.py # don''t # log'",
        TOLERATED,
    ),
    (
        # Parentheses around the same comparison guard the same thing.
        "prerelease-guard-parenthesised",
        "release.yml",
        "needs.verify.outputs.is_prerelease != 'true'",
        "(needs.verify.outputs.is_prerelease != 'true')",
        TOLERATED,
    ),
    (
        # A folded scalar is one command once the folding is undone.
        "gate-invocation-in-a-folded-scalar",
        "docker.yml",
        '        run: python3 scripts/release/check_tag_manifest.py',
        "        run: >-\n          python3\n          scripts/release/check_tag_manifest.py",
        TOLERATED,
    ),
    (
        # The list marker is not part of the key: this condition is evaluated
        # by the expression engine, never handed to a shell.
        "dispatch-tag-in-an-inline-list-item-condition",
        "release.yml",
        "          INPUT_TAG: ${{ inputs.tag }}\n"
        '        run: python3 scripts/release/check_scope_acceptance.py --publish-check',
        "          INPUT_TAG: x\n      - if: ${{ inputs.tag != '' }}\n"
        '        run: python3 scripts/release/check_scope_acceptance.py --publish-check',
        TOLERATED,
    ),
    (
        # A step may open with any key. Written `- env:`, the mapping sits two
        # columns right of the item — and a `LIST:` line printed by the run
        # body is not a binding however much it reads like one.
        "digest-binding-printed-by-a-step-opening-with-env",
        "ci.yml",
        *_mutate(
            _SIGN_STEP,
            ("      - name: Cosign keyless-sign the list and both children\n        if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')\n        env:\n",
             '      - env:\n          NOTE: none\n        run: |\n'),
            ('          AMD64: ${{ steps.list.outputs.amd64 }}\n          ARM64: ${{ steps.list.outputs.arm64 }}\n          LIST_FULL: ${{ steps.list.outputs.list_full }}\n          AMD64_FULL: ${{ steps.list.outputs.amd64_full }}\n          ARM64_FULL: ${{ steps.list.outputs.arm64_full }}\n        run: |\n',
             ''),
        ),
        CAUGHT,
    ),
    # Disarmament in place. The step, its name and its text all survive the
    # mutation — only what actually runs changes — so every assertion that
    # searches the file for the wiring still finds it.
    (
        "gate-short-circuited",
        "docker.yml",
        "        run: python3 scripts/release/check_tag_manifest.py\n",
        "        run: python3 scripts/release/check_tag_manifest.py || true\n",
        CAUGHT,
    ),
    (
        "gate-failure-swallowed",
        "docker.yml",
        "        run: python3 scripts/release/check_tag_manifest.py\n",
        "        run: |\n          set +e\n"
        "          python3 scripts/release/check_tag_manifest.py\n",
        CAUGHT,
    ),
    (
        "gate-replaced-by-help",
        "docker.yml",
        "        run: python3 scripts/release/check_tag_manifest.py\n",
        "        run: python3 scripts/release/check_tag_manifest.py --help\n",
        CAUGHT,
    ),
    (
        # The heredoc hazard one level out: the gate text becomes the value of
        # a variable, which reads as a command and runs nothing.
        "gate-run-moved-into-an-env-note",
        "docker.yml",
        "        run: python3 scripts/release/check_tag_manifest.py\n",
        "        env:\n          NOTE: |\n"
        "            python3 scripts/release/check_tag_manifest.py\n"
        "        run: true\n",
        CAUGHT,
    ),
    (
        # `latest` would follow every release candidate, which is the tag the
        # conditional exists to withhold from prereleases.
        "latest-fallback-made-unconditional",
        "ci.yml",
        "          LATEST_TAG: ${{ steps.meta.outputs.is_prerelease != 'true'"
        " && 'ghcr.io/mikkoparkkola/mcp-gateway:latest' || '' }}\n",
        "          LATEST_TAG: ghcr.io/mikkoparkkola/mcp-gateway:latest\n",
        CAUGHT,
    ),
    (
        # Signing a mutable tag signs whatever it points at later; echoing the
        # digest leaves the binding visible to any search for it.
        "sign-the-tag-then-echo-the-digest",
        "ci.yml",
        '            cosign sign --yes "${IMAGE}@${d}"\n',
        '            cosign sign --yes "${IMAGE}:latest"\n'
        '            echo "${d}"\n',
        CAUGHT,
    ),
    (
        # `declare` is an assignment the command-position read has to see: the
        # loop variable still expands, to a tag rather than a published digest.
        "digest-rebound-by-declare",
        "ci.yml",
        '            cosign sign --yes "${IMAGE}@${d}"\n',
        '            declare LIST="latest"\n'
        '            cosign sign --yes "${IMAGE}@${d}"\n',
        CAUGHT,
    ),
    # Disarmament that survives a search AND a command-position read. Each
    # of these leaves the step, its name and a real invocation in place; what
    # changes is whether the command is reached, whether its failure counts,
    # or which value the surviving expression yields.
    (
        # The shell is gone before the gate is reached. A search for the
        # command finds it, and it is genuinely in a command position.
        "gate-behind-an-exit",
        "docker.yml",
        "        run: python3 scripts/release/check_tag_manifest.py",
        "        run: exit 0; python3 scripts/release/check_tag_manifest.py",
        CAUGHT,
    ),
    (
        # A gate that never fires is a gate that passed. `refs/heads/`
        # matches every branch push and no tag.
        "gate-step-rescoped-to-branches",
        "docker.yml",
        "        if: startsWith(github.ref, 'refs/tags/v')\n"
        "        run: python3 scripts/release/check_tag_manifest.py",
        "        if: startsWith(github.ref, 'refs/heads/')\n"
        "        run: python3 scripts/release/check_tag_manifest.py",
        CAUGHT,
    ),
    (
        # The same disarm folded, where a line-scoped read of the condition
        # sees only the block-scalar indicator.
        "gate-step-condition-folded-to-false",
        "docker.yml",
        "        if: startsWith(github.ref, 'refs/tags/v')\n"
        "        run: python3 scripts/release/check_tag_manifest.py",
        "        if: >-\n          false\n"
        "        run: python3 scripts/release/check_tag_manifest.py",
        CAUGHT,
    ),
    (
        # cosign runs, cosign fails, the step stays green and a tag that
        # resolves to unsigned children is already published.
        "signature-failure-swallowed",
        "ci.yml",
        '            cosign sign --yes "${IMAGE}@${d}"',
        '            cosign sign --yes "${IMAGE}@${d}"' + " || echo ignored",
        CAUGHT,
    ),
    (
        # The heredoc hazard with an explicit indentation indicator. `|2` is
        # the same block scalar as `|`, and a filter matching only `|` and
        # `|-` reads the note's body as the command it replaced.
        "gate-moved-into-an-indented-env-note",
        "docker.yml",
        "        run: python3 scripts/release/check_tag_manifest.py",
        "        env:\n          NOTE: |2\n"
        "            python3 scripts/release/check_tag_manifest.py\n"
        "        run: true",
        CAUGHT,
    ),
    (
        # The producer expression is intact and one character longer. A
        # prerelease now emits `truex`, and every `!= 'true'` guard
        # downstream reads that as a stable release.
        "classification-output-given-a-suffix",
        "release.yml",
        "      is_prerelease: ${{ steps.channel.outputs.is_prerelease }}",
        "      is_prerelease: ${{ steps.channel.outputs.is_prerelease }}x",
        CAUGHT,
    ),
    (
        # The guard still reads a step output. It reads one no step produces,
        # so the expression is empty on every run and decides nothing.
        "latest-guard-reading-a-missing-step",
        "ci.yml",
        "          LATEST_TAG: ${{ steps.meta.outputs.is_prerelease != 'true'"
        " && 'ghcr.io/mikkoparkkola/mcp-gateway:latest' || '' }}\n",
        "          LATEST_TAG: ${{ steps.missing.outputs.is_prerelease != 'true'"
        " && 'ghcr.io/mikkoparkkola/mcp-gateway:latest' || '' }}\n",
        CAUGHT,
    ),
    (
        # The guarded tag is untouched; a second, unguarded one joins it in
        # the argument array. Every assertion that reads the guard still
        # finds it, and :latest moves on a release candidate anyway.
        "latest-tagged-again-unconditionally",
        "ci.yml",
        '          TAGS=(--tag "${IMAGE}:${VERSION}")\n',
        '          TAGS=(--tag "${IMAGE}:${VERSION}" --tag "${IMAGE}:latest")\n',
        CAUGHT,
    ),
    (
        # The channel still decides the dist-tag. It decides it backwards,
        # and `npm install mcp-gateway` resolves to a candidate.
        "npm-dist-tag-branches-swapped",
        "release.yml",
        "          DIST_TAG: ${{ needs.verify.outputs.is_prerelease == 'true'"
        " && 'next' || 'latest' }}",
        "          DIST_TAG: ${{ needs.verify.outputs.is_prerelease == 'true'"
        " && 'latest' || 'next' }}",
        CAUGHT,
    ),
    (
        # The other direction, which a scalar filter gets wrong just as
        # easily: shell text that looks like YAML. The gate runs here, so
        # reading the note's body as structure would fail a green workflow.
        "run-body-quoting-a-yaml-key",
        "docker.yml",
        "        run: python3 scripts/release/check_tag_manifest.py",
        "        run: |\n          echo '\n          NOTE: |\n          '\n"
        "          python3 scripts/release/check_tag_manifest.py",
        TOLERATED,
    ),
    (
        # The shape this PR was reviewed for: the release tag created by the
        # first `imagetools create`, before anything is signed. The tag is
        # then pullable and unsigned for the whole signing span, and the
        # verify-by-digest below passes anyway.
        "release-tag-created-before-signing",
        "ci.yml",
        '          docker buildx imagetools create'
        ' --tag "${IMAGE}:sha-${GITHUB_SHA}${REHEARSAL_SUFFIX}" \\\n',
        '          docker buildx imagetools create --tag "${IMAGE}:${VERSION}" \\\n',
        CAUGHT,
    ),
    (
        # The release copy ALSO run before signing, with the late one left in
        # place: every string the suite looks for is still where it was, and
        # only the step order says the tag existed unsigned first.
        "release-tag-copied-before-signing-as-well",
        "ci.yml",
        '          echo "${label} platforms: ${platforms}"\n',
        '          echo "${label} platforms: ${platforms}"\n'
        '          docker buildx imagetools create "${TAGS[@]}" "${IMAGE}@${LIST}"\n',
        CAUGHT,
    ),
    (
        # The stable major.minor pointer dropped, as the first draft of this
        # job dropped it: consumers pinned to :4.0 stop receiving releases.
        "major-minor-pointer-dropped",
        "ci.yml",
        '            MAJOR_MINOR="$(printf \'%s\' "${VERSION}" | cut -d. -f1,2)"\n'
        '            TAGS+=(--tag "${IMAGE}:${MAJOR_MINOR}")\n',
        "",
        CAUGHT,
    ),
    (
        # The pointer kept but moved out of the stable guard, so a release
        # candidate moves :4.0 for every consumer pinned to it.
        "major-minor-pointer-outside-the-stable-guard",
        "ci.yml",
        '          TAGS=(--tag "${IMAGE}:${VERSION}")\n'
        '          if [ -n "${LATEST_TAG}" ]; then\n'
        '            TAGS+=(--tag "${LATEST_TAG}")\n',
        '          TAGS=(--tag "${IMAGE}:${VERSION}")\n'
        '          MAJOR_MINOR_ALWAYS="$(printf \'%s\' "${VERSION}" | cut -d. -f1,2)"\n'
        '          TAGS+=(--tag "${IMAGE}:${MAJOR_MINOR_ALWAYS}")\n'
        '          if [ -n "${LATEST_TAG}" ]; then\n'
        '            TAGS+=(--tag "${LATEST_TAG}")\n',
        CAUGHT,
    ),
    (
        # The unpinned fetch restored: the binary handed a publish token is
        # whatever the upstream repository shipped most recently.
        "mcp-publisher-back-on-releases-latest",
        "release.yml",
        '"https://github.com/modelcontextprotocol/registry/releases/download/v1.8.1/${ASSET}"',
        '"https://github.com/modelcontextprotocol/registry/releases/latest/download/${ASSET}"',
        CAUGHT,
    ),
    (
        # Pinned but unverified -- a release asset replaced in place still
        # reaches the token, so the pin alone is not the control.
        "mcp-publisher-pinned-but-not-verified",
        "release.yml",
        "          printf '%s  %s\\n' \"${SHA256}\" \"${ASSET}\" | sha256sum --check --strict -",
        "          # checksum check removed",
        CAUGHT,
    ),
    (
        # Tolerated by design: `--strict` hardens the check but the assertion
        # is about a checksum running at all, and pinning the exact flag set
        # would fail the next time the line is reasonably reworded.
        "mcp-publisher-checksum-without-strict",
        "release.yml",
        "| sha256sum --check --strict -",
        "| sha256sum --check -",
        TOLERATED,
    ),
    (
        # The listing published before its image exists: the registry then
        # holds a reference it cannot resolve.
        "registry-publish-before-the-image-wait",
        "release.yml",
        "      - name: Wait for CI to verify the release image\n",
        "      - name: Publish early\n        run: ./mcp-publisher publish\n\n"
        "      - name: Wait for CI to verify the release image\n",
        CAUGHT,
    ),
    (
        # A tag that exists is not a tag that verified: any ending of the
        # manifest job would then let the listing through.
        "registry-gate-accepts-a-failed-manifest-job",
        "release.yml",
        "              completed/success/*) break ;;\n",
        "              completed/*) break ;;\n",
        CAUGHT,
    ),
    (
        # The mutable tag listed: it can be moved after the check above.
        "registry-lists-the-tag-not-the-verified-digest",
        "release.yml",
        '          IMAGE="ghcr.io/${GITHUB_REPOSITORY,,}:${VERSION}@${DIGEST}"\n',
        '          IMAGE="ghcr.io/${GITHUB_REPOSITORY,,}:${VERSION}"\n',
        CAUGHT,
    ),
    (
        "registry-lists-after-a-failed-verify",
        "release.yml",
        " && needs.verify.result == 'success' && ",
        " && ",
        CAUGHT,
    ),
    (
        # A re-run of the manifest job cannot reuse the first attempt's name.
        "verified-digest-artifact-loses-its-attempt",
        "ci.yml",
        "          name: verified-index-digests-${{ github.run_attempt }}\n",
        "          name: verified-index-digests\n",
        CAUGHT,
    ),
    (
        "registry-gate-skips-the-signature-on-what-the-tag-serves",
        "release.yml",
        '          scripts/release/cosign-verify.sh verify --certificate-oidc-issuer "${ISSUER}" --certificate-identity "${SIGNER}" \\\n',
        '          true verify --certificate-oidc-issuer "${ISSUER}" --certificate-identity "${SIGNER}" \\\n',
        CAUGHT,
    ),
    (
        "release-verifies-around-the-bounded-helper",
        "release.yml",
        "          scripts/release/verify-release-assets.sh published-final ",
        "          cosign verify-blob --bundle a b\n          scripts/release/verify-release-assets.sh published-final ",
        CAUGHT,
    ),
    (
        "published-check-loses-its-step-limit",
        "release.yml",
        "        timeout-minutes: 10 # measured: as the draft check above\n",
        "",
        CAUGHT,
    ),
    (
        "release-job-limit-deleted",
        "release.yml",
        "    timeout-minutes: 45\n",
        "",
        CAUGHT,
    ),
    (
        "helm-smoke-loses-its-step-limit",
        "ci.yml",
        "        timeout-minutes: 5 # measured: 4 seconds\n",
        "",
        CAUGHT,
    ),
    (
        "tampered-copy-refused-for-any-reason",
        "ci.yml",
        "          grep -q 'matching bundle to payload' \"$RUNNER_TEMP/tampered.err\" \\\n",
        "          true \\\n",
        CAUGHT,
    ),
    (
        "registry-readback-without-a-request-timeout",
        "release.yml",
        '          URL=\'https://registry.modelcontextprotocol.io/v0.1/servers/io.github.MikkoParkkola%2Fmcp-gateway/versions/latest\'\n',
        '          URL=\'https://registry.modelcontextprotocol.io/v0.1/servers/io.github.MikkoParkkola%2Fmcp-gateway/versions/latest\'\n'
        '          curl -fsS "${URL}" > /dev/null\n',
        CAUGHT,
    ),
    (
        # Any digest ci.yml signed at the tag would pass the signature check
        # alone: the -full index or a platform child is signed too.
        "registry-gate-skips-the-verified-digest-comparison",
        "release.yml",
        '          if [ "${DIGEST}" != "${VERIFIED}" ]; then\n',
        '          if false; then\n',
        CAUGHT,
    ),
    (
        "verified-digest-record-names-the-full-index",
        "ci.yml",
        "          printf '%s\\n' \"${LIST}\" > verified-index-digests/default\n",
        "          printf '%s\\n' \"${LIST_FULL}\" > verified-index-digests/default\n",
        CAUGHT,
    ),
    (
        "registry-skips-the-crates-and-npm-check",
        "release.yml",
        "      - name: Check crates.io and npm serve this release\n",
        "      - name: Check nothing\n        if: false\n",
        CAUGHT,
    ),
    (
        "registry-login-unbounded",
        "release.yml",
        "        run: timeout 120 ./mcp-publisher login github-oidc\n",
        "        run: ./mcp-publisher login github-oidc\n",
        CAUGHT,
    ),
    (
        "registry-job-budget-raised",
        "release.yml",
        "    timeout-minutes: 250\n",
        "    timeout-minutes: 360\n",
        CAUGHT,
    ),
    (
        "registry-republishes-a-listed-release",
        "release.yml",
        "      - name: Publish to MCP Registry\n        if: steps.listed.outputs.listed != 'true'\n",
        "      - name: Publish to MCP Registry\n",
        CAUGHT,
    ),
    (
        "docker-build-job-timeout-raised",
        "ci.yml",
        "    # so a stall fails in under an hour instead of at GitHub's 6-hour limit.\n"
        "    timeout-minutes: 45\n",
        "    # so a stall fails in under an hour instead of at GitHub's 6-hour limit.\n"
        "    timeout-minutes: 90\n",
        CAUGHT,
    ),
    (
        "docker-manifest-job-timeout-raised",
        "ci.yml",
        "    # minutes and the tag copies; a stall fails here, not at the 6-hour limit.\n"
        "    timeout-minutes: 60\n",
        "    # minutes and the tag copies; a stall fails here, not at the 6-hour limit.\n"
        "    timeout-minutes: 120\n",
        CAUGHT,
    ),
    (
        "verify-cosign-timeout-raised",
        "ci.yml",
        "                && cosign verify-attestation --type spdxjson --timeout 2m \\\n",
        "                && cosign verify-attestation --type spdxjson --timeout 30m \\\n",
        CAUGHT,
    ),
    (
        "registry-listing-lists-a-candidate",
        "release.yml",
        "needs.verify.outputs.is_prerelease == 'false'",
        "needs.verify.outputs.is_prerelease != 'false'",
        CAUGHT,
    ),
    (
        "docker-manifest-job-timeout-deleted",
        "ci.yml",
        "    needs: docker-build\n    # Six SBOMs, six signatures and attestations, a verify capped at 15\n"
        "    # minutes and the tag copies; a stall fails here, not at the 6-hour limit.\n"
        "    timeout-minutes: 60\n",
        "    needs: docker-build\n",
        CAUGHT,
    ),
    (
        # The second publisher back on the same name from the same commit.
        # It no longer has a step-level `push:` to reopen -- the build pushes
        # by digest under no name -- so the way back in is the condition that
        # decides whether the manifest job runs at all. Anchored to the line
        # above it: the job-level condition is identical to the step-level ones,
        # so on its own it matches several times and mutates the wrong copy.
        # The mutation re-admits tags beside the main-only pin.
        "docker-yml-pushing-on-a-tag-again",
        "docker.yml",
        "    needs: build\n"
        "    if: github.event_name == 'push' && github.ref == 'refs/heads/main'",
        "    needs: build\n"
        "    if: github.event_name == 'push' && (github.ref == 'refs/heads/main'"
        " || startsWith(github.ref, 'refs/tags/v'))",
        CAUGHT,
    ),
    (
        # Equivalent spelling: the guard written with the negation outside.
        # A workflow nobody can reformat is a workflow whose checks get
        # deleted instead.
        "release-tag-copy-with-the-image-spelled-inline",
        "ci.yml",
        '          docker buildx imagetools create "${TAGS[@]}" "${IMAGE}@${LIST}"',
        '          docker buildx imagetools create "${TAGS[@]}" '
        '"ghcr.io/mikkoparkkola/mcp-gateway@${LIST}"',
        TOLERATED,
    ),
    # NFR.PKG.1's gate. Both publishers fire on the same tag and neither can
    # block the other, so the step has to survive in each of them separately.
    (
        "smoke-gate-deleted-from-the-branch-publisher",
        "docker.yml",
        '        run: scripts/ci/smoke-image.sh'
        ' "${REGISTRY}/mikkoparkkola/mcp-gateway:scan"\n',
        "",
        CAUGHT,
    ),
    (
        "smoke-gate-deleted-from-the-release-publisher",
        "ci.yml",
        '        run: scripts/ci/smoke-image.sh'
        ' "ghcr.io/mikkoparkkola/mcp-gateway@${DIGEST}"\n',
        "",
        CAUGHT,
    ),
    (
        # The variant index built from the base legs. Every gate downstream
        # reads the index by digest and compares it to itself, so this passes
        # all of them while `:latest-full` serves the default image.
        "variant-provenance-index-built-from-the-base-legs",
        "ci.yml",
        '            "${IMAGE}@${FULL_AMD64}" "${IMAGE}@${FULL_ARM64}"\n',
        '            "${IMAGE}@${AMD64}" "${IMAGE}@${ARM64}"\n',
        CAUGHT,
    ),
    (
        "variant-tags-composed-from-the-base-index",
        "ci.yml",
        '          docker buildx imagetools create "${FULL_TAGS[@]}"'
        ' "${IMAGE}@${LIST_FULL}"\n',
        '          docker buildx imagetools create "${FULL_TAGS[@]}"'
        ' "${IMAGE}@${LIST}"\n',
        CAUGHT,
    ),
    (
        "variant-leg-built-from-the-base-stage",
        "ci.yml",
        "            --target runtime-full \\\n",
        "            --target runtime \\\n",
        CAUGHT,
    ),
    (
        "variant-digest-recorded-as-the-base-digest",
        "ci.yml",
        "          printf '%s' \"${DIGEST_FULL}\" > \"digests/${{ matrix.arch }}-full\"\n",
        "          printf '%s' \"${DIGEST}\" > \"digests/${{ matrix.arch }}-full\"\n",
        CAUGHT,
    ),
    (
        "variant-smoke-gate-deleted-from-the-release-publisher",
        "ci.yml",
        '        run: scripts/ci/smoke-full-image.sh'
        ' "ghcr.io/mikkoparkkola/mcp-gateway@${DIGEST}"\n',
        "",
        CAUGHT,
    ),
    (
        "variant-smoke-gate-deleted-from-the-branch-publisher",
        "docker.yml",
        '        run: scripts/ci/smoke-full-image.sh'
        ' "${REGISTRY}/mikkoparkkola/mcp-gateway:scan-full"\n',
        "",
        CAUGHT,
    ),
    (
        "variant-smoke-gate-turned-into-a-log-line",
        "ci.yml",
        '        run: scripts/ci/smoke-full-image.sh'
        ' "ghcr.io/mikkoparkkola/mcp-gateway@${DIGEST}"\n',
        '        continue-on-error: true\n'
        '        run: scripts/ci/smoke-full-image.sh'
        ' "ghcr.io/mikkoparkkola/mcp-gateway@${DIGEST}"\n',
        CAUGHT,
    ),
    (
        "release-publisher-builds-an-untargeted-image",
        "ci.yml",
        "          target: runtime\n",
        "",
        CAUGHT,
    ),
    (
        # Report-only: the image still fails to start, the job still goes green.
        "smoke-gate-turned-into-a-log-line",
        "docker.yml",
        "      - name: Smoke test the image (it must start and report healthy)\n",
        "      - name: Smoke test the image (it must start and report healthy)\n"
        "        continue-on-error: true\n",
        CAUGHT,
    ),
    (
        "smoke-gate-failure-swallowed",
        "ci.yml",
        '        run: scripts/ci/smoke-image.sh'
        ' "ghcr.io/mikkoparkkola/mcp-gateway@${DIGEST}"',
        '        run: scripts/ci/smoke-image.sh'
        ' "ghcr.io/mikkoparkkola/mcp-gateway@${DIGEST}" || true',
        CAUGHT,
    ),
    (
        # No argument is a usage error today, so this is red either way -- but
        # a gate that is only red by accident is one `|| true` from green with
        # no container ever started.
        "smoke-gate-handed-no-image",
        "ci.yml",
        '        run: scripts/ci/smoke-image.sh'
        ' "ghcr.io/mikkoparkkola/mcp-gateway@${DIGEST}"',
        "        run: scripts/ci/smoke-image.sh",
        CAUGHT,
    ),
    (
        # Equivalent spelling: the same script under an explicit interpreter.
        "smoke-gate-spelled-with-an-interpreter",
        "ci.yml",
        '        run: scripts/ci/smoke-image.sh'
        ' "ghcr.io/mikkoparkkola/mcp-gateway@${DIGEST}"',
        '        run: bash scripts/ci/smoke-image.sh'
        ' "ghcr.io/mikkoparkkola/mcp-gateway@${DIGEST}"',
        TOLERATED,
    ),
    (
        # A push added upstream of the gate. The step is untouched and still
        # green; what it proves is now about an image already pullable.
        "scan-build-pushing-before-the-image-is-started",
        "docker.yml",
        "          load: true\n",
        "          load: true\n"
        "          push: ${{ github.event_name != 'pull_request' }}\n",
        CAUGHT,
    ),
    (
        # The case deletion does not cover: the gate is still there, still
        # blocking, still reading the right image -- and the handoff that
        # makes those bytes reachable now runs first. Hoisting a second copy
        # of the upload above it is the smallest edit that reorders the two.
        "smoke-gate-moved-below-the-handoff",
        "docker.yml",
        SMOKE_STEP,
        PUSH_STEP + "\n" + SMOKE_STEP,
        CAUGHT,
    ),
    # The mingw cache fill downloads under its own bound, not the windows shard's 600 s, and its job timeout fits
    # two attempts of it; the shard keeps the script's bound.
    (
        "mingw-fill-bound-deleted",
        "mingw-debs.yml",
        '        env:\n          MINGW_DOWNLOAD_SECONDS: "3000"\n',
        "",
        CAUGHT,
    ),
    (
        "mingw-fill-bound-back-to-the-shards",
        "mingw-debs.yml",
        '          MINGW_DOWNLOAD_SECONDS: "3000"\n',
        '          MINGW_DOWNLOAD_SECONDS: "600"\n',
        CAUGHT,
    ),
    (
        "mingw-fill-timeout-too-short-for-two-attempts",
        "mingw-debs.yml",
        "    timeout-minutes: 115\n",
        "    timeout-minutes: 100\n",
        CAUGHT,
    ),
    (
        "mingw-fill-timeout-without-setup-slack",
        "mingw-debs.yml",
        "    timeout-minutes: 115\n",
        "    timeout-minutes: 108\n",
        CAUGHT,
    ),
    (
        "mingw-fill-index-refresh-bound-raised-at-job-level",
        "mingw-debs.yml",
        "    timeout-minutes: 115\n",
        "    timeout-minutes: 115\n    env:\n      MINGW_UPDATE_SECONDS: \"1800\"\n",
        CAUGHT,
    ),
    (
        "mingw-shard-given-the-fills-bound",
        "feature-combos.yml",
        "          CACHE_HIT: ${{ steps.mingw-cache.outputs.cache-hit }}\n",
        "          CACHE_HIT: ${{ steps.mingw-cache.outputs.cache-hit }}\n"
        '          MINGW_DOWNLOAD_SECONDS: "3000"\n',
        CAUGHT,
    ),
    (
        "mingw-shard-given-a-longer-index-refresh",
        "feature-combos.yml",
        "          CACHE_HIT: ${{ steps.mingw-cache.outputs.cache-hit }}\n",
        "          CACHE_HIT: ${{ steps.mingw-cache.outputs.cache-hit }}\n"
        '          MINGW_UPDATE_SECONDS: "1800"\n',
        CAUGHT,
    ),
    (
        "mingw-fill-bound-unquoted",
        "mingw-debs.yml",
        '          MINGW_DOWNLOAD_SECONDS: "3000"\n',
        "          MINGW_DOWNLOAD_SECONDS: 3000\n",
        TOLERATED,
    ),
]

# The rehearsal verify (the rehearsal readonly verify design)
# repeats the release verify body verbatim, so an anchor inside that body
# matches twice in ci.yml. These cases are about the release step: each case's
# own text is applied as an edit inside that step's span, where it occurs once.
_RELEASE_VERIFY = _wf_span("ci.yml", "docker-manifest", "Verify the release signature + SBOM attestation")
IN_RELEASE_VERIFY = {
    "verify-step-deleted",
    "verify-attestation-stdout-back-in-the-log",
    "verify-attestation-stdout-repointed-to-stderr",
    "verify-attestation-both-streams-dropped-by-amp",
    "verify-step-stderr-dropped-by-exec",
    "verify-attestation-stderr-dropped-too",
    "identity-relaxed-to-a-regexp",
    "verify-retry-falls-through-on-the-last-attempt",
    "verify-loses-the-cosign-timeout",
    "verify-cosign-timeout-raised",
}


def _in_release_verify(case):
    label, workflow, before, after, expected = case
    if label not in IN_RELEASE_VERIFY:
        return case
    return (label, workflow, *_mutate(_RELEASE_VERIFY, (before, after)), expected)


CASES = [_in_release_verify(case) for case in CASES]

# The read-only rehearsal verify: each case breaks one rule the design names.
REHEARSAL_IF = (
    "        if: github.event_name == 'workflow_dispatch' && (inputs.rehearse_manifest"
    " == true || inputs.rehearse_manifest == 'true')\n        timeout-minutes: 15\n"
)
REHEARSAL_LIST = "          LIST: sha256:1471cafc9f2a88855fd8997da8316b8122335bef3d3886a3bbb64768aebc9638\n"
REHEARSAL_IDENTITY = (
    "          IDENTITY: https://github.com/MikkoParkkola/mcp-gateway/.github/workflows/ci.yml"
    "@refs/tags/v4.0.0-beta.2\n"
)
_REHEARSAL = _wf_span("ci.yml", "docker-manifest", "Rehearse the release verify against a pinned signed release")
_REHEARSAL_FOR = '          for d in "${LIST}" "${AMD64}" "${ARM64}" "${LIST_FULL}" "${AMD64_FULL}" "${ARM64_FULL}"; do\n'
REHEARSAL_TAIL = (
    '"${IMAGE}@${d}" > /dev/null \\\n                && break\n'
    '              echo "::warning::verify of ${d} failed (attempt ${attempt} of 3)"\n'
    '              if [ "${attempt}" -eq 3 ]; then exit 1; fi\n'
    "              sleep 20\n            done\n          done\n\n      - name: Install syft (SBOM)\n"
)
INSTALLER_IF = (
    "        if: (github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v'))"
    " || (github.event_name == 'workflow_dispatch'"
)
SYFT_IF = (
    "      - name: Install syft (SBOM)\n"
    "        if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')\n"
)
SIGN_IF = (
    "      - name: Cosign keyless-sign the list and both children\n"
    "        if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')\n"
)
CASES += [
    ("rehearsal-verify-deleted", "ci.yml",
     "      - name: Rehearse the release verify against a pinned signed release\n",
     "      - name: Rehearse something else\n", CAUGHT),
    ("rehearsal-verifies-the-build-under-rehearsal", "ci.yml", REHEARSAL_LIST,
     "          LIST: ${{ steps.list.outputs.list }}\n", CAUGHT),
    ("rehearsal-digest-truncated", "ci.yml", REHEARSAL_LIST, REHEARSAL_LIST[:-2] + "\n", CAUGHT),
    ("rehearsal-identity-follows-the-ref", "ci.yml", REHEARSAL_IDENTITY,
     "          IDENTITY: https://github.com/MikkoParkkola/mcp-gateway/.github/workflows/ci.yml"
     "@${{ github.ref }}\n", CAUGHT),
    ("rehearsal-gains-a-cosign-toggle", "ci.yml", REHEARSAL_IDENTITY,
     REHEARSAL_IDENTITY + '          COSIGN_EXPERIMENTAL: "1"\n', CAUGHT),
    ("rehearsal-signs", "ci.yml", *_mutate(
        _REHEARSAL, (_REHEARSAL_FOR, _REHEARSAL_FOR + '            cosign sign --yes "${IMAGE}@${d}"\n')), CAUGHT),
    ("rehearsal-reassigns-a-subject", "ci.yml", *_mutate(
        _REHEARSAL, ("          for d", '          LIST="$(cat digests/amd64)"\n          for d')), CAUGHT),
    ("rehearsal-drops-a-subject", "ci.yml", *_mutate(_REHEARSAL, (' "${ARM64_FULL}"; do', "; do")), CAUGHT),
    ("rehearsal-stdout-back-in-the-log-alone", "ci.yml", REHEARSAL_TAIL,
     REHEARSAL_TAIL.replace(" > /dev/null", ""), CAUGHT),
    ("rehearsal-timeout-drifts-from-the-release", "ci.yml", REHEARSAL_IF,
     REHEARSAL_IF.replace("timeout-minutes: 15", "timeout-minutes: 12"), CAUGHT),
    ("rehearsal-step-also-runs-on-a-tag", "ci.yml", REHEARSAL_IF,
     REHEARSAL_IF.replace("== 'true')\n", "== 'true') || github.event_name == 'push'\n"), CAUGHT),
    ("rehearsal-step-runs-on-any-dispatch", "ci.yml", REHEARSAL_IF,
     "        if: github.event_name == 'workflow_dispatch'\n        timeout-minutes: 15\n", CAUGHT),
    ("installer-widened-past-a-rehearsal", "ci.yml", INSTALLER_IF,
     INSTALLER_IF.replace("'workflow_dispatch'", "'pull_request'"), CAUGHT),
    ("syft-installer-gains-the-rehearsal", "ci.yml", SYFT_IF,
     SYFT_IF.replace("'refs/tags/v')\n", "'refs/tags/v') || github.event_name == 'workflow_dispatch'\n"), CAUGHT),
    ("sign-guard-split-across-a-disjunct", "ci.yml", SIGN_IF,
     SIGN_IF.replace("&& startsWith(github.ref, 'refs/tags/v')", "&& (startsWith(github.ref, 'refs/tags/v') || github.event_name == 'workflow_dispatch')"), CAUGHT),
]


# Job-handoff retention. Each anchor carries the comment line only its own
# site has, so it names one upload and not the other two; ci.yml's comes from
# its upload step's span.
RELEASE_KEEP = (
    "          # workflow says what actually takes effect (RELEASING.md rule 4).\n"
    "          retention-days: 90\n"
)
_CI_UPLOAD = _wf_span("ci.yml", "docker-build", "Upload the digests")
_KEEP_90 = "          retention-days: 90\n"
DOCKER_KEEP = (
    "          # Read by the manifest job. Kept for the repository's 90-day retention\n"
    "          # cap so a failed manifest job can be retried without rebuilding the\n"
    "          # legs (RELEASING.md rule 4).\n"
    "          retention-days: 90\n"
)
CASES += [
    ("release-handoff-expires-in-a-day", "release.yml", RELEASE_KEEP,
     RELEASE_KEEP.replace(": 90", ": 1"), CAUGHT),
    ("ci-digest-handoff-expires-in-a-day", "ci.yml", *_mutate(_CI_UPLOAD, (_KEEP_90, _KEEP_90.replace(": 90", ": 1"))),
     CAUGHT),
    ("docker-digest-handoff-expires-in-a-day", "docker.yml", DOCKER_KEEP,
     DOCKER_KEEP.replace(": 90", ": 1"), CAUGHT),
    ("release-handoff-one-day-short", "release.yml", RELEASE_KEEP,
     RELEASE_KEEP.replace(": 90", ": 89"), CAUGHT),
    # Past the repository setting the value is clamped, so the file would
    # promise a re-run window that does not exist.
    ("release-handoff-past-the-repository-cap", "release.yml", RELEASE_KEEP,
     RELEASE_KEEP.replace(": 90", ": 120"), CAUGHT),
    # Unset inherits a repository setting nobody reviews.
    ("release-handoff-retention-unset", "release.yml", RELEASE_KEEP,
     RELEASE_KEEP.replace("          retention-days: 90\n", ""), CAUGHT),
    # Outside `with:` the action never sees the key.
    ("ci-digest-retention-moved-out-of-with", "ci.yml", *_mutate(
        _CI_UPLOAD, ("        with:\n", "        retention-days: 90\n        with:\n"), (_KEEP_90, "")), CAUGHT),
    # The scan must keep finding every handoff: a download it can no longer
    # match drops one silently, and the per-workflow guard is what says so.
    ("ci-digest-download-renamed", "ci.yml",
     "          pattern: image-digests-*\n", "          pattern: image-digest-leg-*\n", CAUGHT),
    # `name:` wins over `pattern:` in the action, so a download that names
    # some other artifact takes no digests, whatever its pattern says.
    ("ci-digest-download-named-elsewhere", "ci.yml",
     "          pattern: image-digests-*\n",
     "          name: some-other-artifact\n          pattern: image-digests-*\n", CAUGHT),
]


# The tooling unit tests fail every ref; only live-ledger checks are
# report-only. Each anchor names the new job's own header or steps.
UNIT_JOB = "    name: Release tooling unit tests\n    runs-on: ubuntu-24.04\n"
MUTATIONS_STEP = (
    "      - name: Test that the workflow-wiring assertions catch their mutations\n"
    "        run: python3 scripts/release/test_workflow_wiring_mutations.py\n"
)
_CI_TEXT = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
_RC_FIRST = (
    "      - name: Check the release-criteria ledger header against its rows\n"
    "        run: python3 scripts/release/count-release-criteria.py --check\n"
)
_RELEASE_CRITERIA_SPAN = _CI_TEXT[
    _CI_TEXT.index(MUTATIONS_STEP) : _CI_TEXT.index(_RC_FIRST) + len(_RC_FIRST)
]
CASES += [
    ("unit-tests-swallowed", "ci.yml", UNIT_JOB,
     UNIT_JOB + "    continue-on-error: true\n", CAUGHT),
    ("unit-tests-swallowed-off-a-tag", "ci.yml", UNIT_JOB,
     UNIT_JOB + "    continue-on-error: ${{ !startsWith(github.ref, 'refs/tags/v') }}\n", CAUGHT),
    ("unit-tests-explicitly-blocking", "ci.yml", UNIT_JOB,
     UNIT_JOB + "    continue-on-error: false\n", TOLERATED),
    ("publish-gate-test-back-in-the-report-only-job", "ci.yml",
     "      - name: Test the tag/manifest publish gate\n"
     "        run: python3 scripts/release/test_check_tag_manifest.py\n",
     "", CAUGHT),
    ("mutation-harness-dropped", "ci.yml",
     MUTATIONS_STEP + "\n  release-criteria:\n",
     "\n  release-criteria:\n", CAUGHT),
    # Moved, not dropped: still run, but inside the job whose failure is
    # swallowed off a tag. The span runs from the step to the first step of
    # release-criteria, so the edit is one contiguous replacement.
    ("mutation-harness-moved-to-the-report-only-job", "ci.yml",
     _RELEASE_CRITERIA_SPAN,
     _RELEASE_CRITERIA_SPAN.replace(MUTATIONS_STEP, "", 1)
     + MUTATIONS_STEP, CAUGHT),
    ("docker-build-stops-waiting-for-unit-tests", "ci.yml",
     "release-criteria, release-script-tests, package-tests, release-signing-checks]", "release-criteria, package-tests, release-signing-checks]", CAUGHT),
]

# ASI04: release binaries are signed, their SBOMs written, and the draft
# release verified before it is published.
_PUBLISH = _wf_span("release.yml", "release", "Publish the release")
_RECHECK = _wf_span("release.yml", "release", "Verify the published release's assets")
_PUBLISH_THEN_RECHECK = _wf_span("release.yml", "release", "Publish the release", "Verify the published release's assets")


def _recheck_moved_before_publish(publish=_PUBLISH, recheck=_RECHECK, both=_PUBLISH_THEN_RECHECK):
    """The two steps swapped; the comment above the recheck moves with it, and the blank line goes between them."""
    if STALE in (publish, recheck, both):
        return STALE, STALE
    gap = both[len(publish):len(both) - len(recheck)]
    # Only blank lines and comments may sit between them; anything else would move as well.
    if any(line.strip() and not line.lstrip().startswith("#") for line in gap.splitlines()):
        return STALE, STALE
    return both, gap.lstrip("\n") + recheck + "\n" + publish


CASES += [
    ("release-built-without-auditable", "release.yml",
     "        run: cargo auditable build --release --target ${{ matrix.target }}\n",
     "        run: cargo build --release --target ${{ matrix.target }}\n", CAUGHT),
    ("release-signing-step-dropped", "release.yml",
     "          scripts/release/sign-release-assets.sh release \"$VERSION\" --doc mcp-gateway.1 $BINARIES\n",
     "          true\n", CAUGHT),
    ("release-published-at-once", "release.yml",
     "          draft: true\n", "          draft: false\n", CAUGHT),
    ("draft-check-dropped", "release.yml",
     "          scripts/release/verify-release-assets.sh published \"$VERSION\" --doc mcp-gateway.1 $BINARIES\n",
     "          ls published\n", CAUGHT),
    ("publish-despite-a-failed-check", "release.yml",
     "      - name: Publish the release\n",
     "      - name: Publish the release\n        if: always()\n", CAUGHT),
    ("draft-check-swallowed", "release.yml",
     "      - name: Verify the draft release's assets\n",
     "      - name: Verify the draft release's assets\n        continue-on-error: true\n", CAUGHT),
    ("checksums-rewritten-after-signing", "release.yml",
     "      - name: Publish the release\n",
     "      - name: Rewrite checksums\n        run: sha256sum -- release/* > release/SHA256SUMS.txt\n\n"
     "      - name: Publish the release\n", CAUGHT),
    ("identity-from-the-tag-input", "release.yml",
     "      IDENTITY: https://github.com/${{ github.workflow_ref }}\n",
     "      IDENTITY: https://github.com/${{ github.repository }}/.github/workflows/release.yml@refs/tags/${{ inputs.tag }}\n", CAUGHT),
    ("oidc-granted-to-publish", "release.yml",
     "  publish:\n",
     "  publish:\n    permissions:\n      id-token: write\n", CAUGHT),
    ("signing-rehearsal-on-every-pr", "ci.yml",
     "    if: github.event_name == 'workflow_dispatch' && (inputs.rehearse_binary_signing",
     "    if: github.event_name == 'pull_request' || (inputs.rehearse_binary_signing", CAUGHT),
    ("signing-rehearsal-publishes", "ci.yml",
     '          gh release create "$DRAFT" release/* --draft --target',
     '          gh release create "$DRAFT" release/* --target', CAUGHT),
    ("signing-checks-swallowed", "ci.yml",
     "    name: Release signing checks\n",
     "    name: Release signing checks\n    continue-on-error: true\n", CAUGHT),
    ("docker-build-stops-waiting-for-signing-checks", "ci.yml",
     "package-tests, release-signing-checks]", "package-tests]", CAUGHT),
    ("sbom-rehearsal-drops-windows", "ci.yml",
     "            artifact: mcp-gateway-windows-x86_64\n            suffix: .exe\n            packages: \"\"\n    runs-on: ${{ matrix.os }}\n",
     "            artifact: mcp-gateway-windows-x86-64\n            suffix: .exe\n            packages: \"\"\n    runs-on: ${{ matrix.os }}\n", CAUGHT),
    ("sbom-rehearsal-plain-build", "ci.yml",
     "        run: cargo auditable build --release --target ${{ matrix.target }}\n      - name: Install syft (SBOM)\n",
     "        run: cargo build --release --target ${{ matrix.target }}\n      - name: Install syft (SBOM)\n", CAUGHT),
    ("sbom-rehearsal-skips-the-check", "ci.yml",
     '          python3 scripts/release/check_release_assets.py sbom --version "$version" --sbom-only "$name"\n',
     '          ls sbom\n', CAUGHT),
    ("published-release-recheck-dropped", "release.yml",
     "          scripts/release/verify-release-assets.sh published-final \"$VERSION\" --doc mcp-gateway.1 $BINARIES\n",
     "          ls published-final\n", CAUGHT),
    ("published-release-recheck-only-mentioned", "release.yml",
     "          scripts/release/verify-release-assets.sh published-final \"$VERSION\" --doc mcp-gateway.1 $BINARIES\n",
     "          echo scripts/release/verify-release-assets.sh published-final \"$VERSION\" --doc mcp-gateway.1 $BINARIES\n", CAUGHT),
    ("published-release-recheck-swallowed", "release.yml",
     "      - name: Verify the published release's assets\n",
     "      - name: Verify the published release's assets\n        continue-on-error: true\n", CAUGHT),
    ("published-release-recheck-step-removed", "release.yml", _RECHECK, "", CAUGHT),
    ("published-release-recheck-before-publish", "release.yml", *_recheck_moved_before_publish(), CAUGHT),
    ("published-release-not-refused", "release.yml",
     '        run: scripts/release/refuse-published-release.sh "$GITHUB_REPOSITORY" "$TAG"\n',
     '        run: echo skipping\n', CAUGHT),
    ("published-release-test-dropped", "ci.yml",
     "      - name: Test that an upload onto a published release is refused\n"
     "        run: python3 scripts/release/test_refuse_published_release.py\n", "", CAUGHT),
    ("release-jobs-cancel-each-other", "release.yml",
     "      cancel-in-progress: false\n    permissions:\n      contents: write\n      # Keyless",
     "      cancel-in-progress: true\n    permissions:\n      contents: write\n      # Keyless", CAUGHT),
    # Anchored on the line before it: publish-mcp-registry installs the same pin.
    ("release-verifier-downgraded", "release.yml",
     "release/mcp-gateway-linux-x86_64\n\n      - name: Install cosign\n"
     "        uses: sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4\n"
     "        with:\n          cosign-release: v2.6.5\n",
     "release/mcp-gateway-linux-x86_64\n\n      - name: Install cosign\n"
     "        uses: sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4\n"
     "        with:\n          cosign-release: v2.5.2\n", CAUGHT),
    ("fail-closed-test-dropped", "ci.yml",
     "      - name: Test that signing fails closed\n        run: python3 scripts/release/test_sign_release_assets.py\n",
     "", CAUGHT),
]

# #1812: packaged tests build on every ref and run after a merge.
CASES += [
    ("package-tests-swallowed", "ci.yml",
     "    name: Tests build from the packaged crate\n",
     "    name: Tests build from the packaged crate\n    continue-on-error: true\n", CAUGHT),
    ("package-tests-only-on-push", "ci.yml",
     "    name: Tests build from the packaged crate\n",
     "    name: Tests build from the packaged crate\n    if: github.event_name == 'push'\n", CAUGHT),
    ("package-tests-build-step-dropped", "ci.yml",
     _wf_span("ci.yml", "package-tests", "Build the tests from the packaged crate"), "", CAUGHT),
    ("docker-build-stops-waiting-for-package-tests", "ci.yml",
     "release-script-tests, package-tests, release-signing-checks]", "release-script-tests, release-signing-checks]", CAUGHT),
    ("packaged-suite-leaves-the-release-line", "packaged-suite.yml",
     "    branches: [main, docs/ranking-1-release-line]\n", "    branches: [main]\n", CAUGHT),
    ("packaged-suite-runs-on-every-pr", "packaged-suite.yml",
     "  workflow_dispatch:\n", "  pull_request:\n  workflow_dispatch:\n", CAUGHT),
    ("packaged-suite-builds-instead-of-running", "packaged-suite.yml",
     "scripts/ci/packaged-tests.sh run\n", "scripts/ci/packaged-tests.sh build\n", CAUGHT),
    ("packaged-rehearsal-on-every-pr", "ci.yml",
     "    if: github.event_name == 'workflow_dispatch' && (inputs.rehearse_packaged_suite",
     "    if: github.event_name == 'pull_request' || (inputs.rehearse_packaged_suite", CAUGHT),
    ("release-stops-waiting-for-the-packaged-suite", "release.yml",
     "verify, packaged-suite]", "verify]", CAUGHT),
    ("packaged-suite-dropped-from-the-release", "release.yml",
     "  packaged-suite:\n    needs: resolve\n    uses: ./.github/workflows/packaged-suite.yml\n",
     "  packaged-suite:\n    needs: resolve\n    uses: ./.github/workflows/task-sdk-recovery.yml\n", CAUGHT),
    ("crates-publish-stops-waiting-for-release", "release.yml",
     "  publish:\n    needs: [resolve, release,", "  publish:\n    needs: [resolve,", CAUGHT),
    # MIK-8482: the Linux suite's skips live in scripts/ci/shard_tests.py; a
    # `--skip` written into the shard job instead escapes the packaged-run
    # parity rule, so it is caught.
    ("test-job-gains-a-skip-the-package-lacks", "ci.yml",
     "        run: scripts/ci/with-memory-log.sh python3 scripts/ci/shard_tests.py run linux ${{ matrix.shard }}\n",
     "        run: scripts/ci/with-memory-log.sh python3 scripts/ci/shard_tests.py run linux ${{ matrix.shard }} --skip some_new_skip\n",
     CAUGHT),
]

# The release is the event commit: a case per checkout and called workflow
# that names a ref, and per way the dispatch guard can stop guarding. Each
# checkout anchor runs from the job header to its checkout line, so it names
# one site.
def _release_checkout_sites():
    text = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
    sites = []
    for m in re.finditer(r"(?m)^  ([a-z0-9-]+):\n", text):
        nxt = re.search(r"(?m)^  [a-z0-9-]+:\n", text[m.end():])
        body = text[m.start():m.end() + nxt.start() if nxt else len(text)]
        for c in re.finditer(r"(?m)^( +)(?:- )?uses: actions/checkout@\S+ # v\S+\n", body):
            rest = body[c.end():]
            if re.match(r" +with:\n( +(?!ref:)\S.*\n)*? +repository:", rest):
                continue  # another repository (the Homebrew tap)
            anchor = body[:c.end()]
            indent = " " * (len(c.group(1)) + (2 if c.group(0).lstrip().startswith("- ") else 0))
            added = anchor + f"{indent}with:\n{indent}  ref: ${{{{ inputs.tag }}}}\n"
            if rest.startswith(f"{indent}with:\n"):
                anchor += f"{indent}with:\n"  # the ref joins the existing inputs
            sites.append((m.group(1), anchor, added))
    return sites


for _job, _anchor, _added in _release_checkout_sites():
    CASES += [(f"{_job}-checks-out-the-tag-name", "release.yml", _anchor, _added, CAUGHT)]
for _job in ("task-sdk-recovery", "packaged-suite"):
    CASES += [
        (f"{_job}-is-passed-the-tag-name", "release.yml",
         f"  {_job}:\n    needs: resolve\n    uses: ./.github/workflows/{_job}.yml\n",
         f"  {_job}:\n    needs: resolve\n    uses: ./.github/workflows/{_job}.yml\n    with:\n      ref: ${{{{ inputs.tag || github.ref }}}}\n", CAUGHT),
    ]
CASES += [
    ("packaged-suite-stops-waiting-for-resolve", "release.yml",
     "  packaged-suite:\n    needs: resolve\n", "  packaged-suite:\n", CAUGHT),
    ("security-gate-stops-waiting-for-resolve", "release.yml",
     "    name: Security gate (block release on known vulns)\n    needs: resolve\n",
     "    name: Security gate (block release on known vulns)\n", CAUGHT),
    # The guard itself: a dispatch from a branch or another tag, and a second
    # lookup of the tag, must each turn the suite red.
    ("resolve-accepts-a-branch-dispatch", "release.yml",
     '          if [ "$GITHUB_EVENT_NAME" = workflow_dispatch ] && [ "$GITHUB_REF" != "refs/tags/$TAG" ]; then\n', "          if false; then\n", CAUGHT),
    ("resolve-accepts-any-tag-dispatch", "release.yml",
     '          if [ "$GITHUB_EVENT_NAME" = workflow_dispatch ] && [ "$GITHUB_REF" != "refs/tags/$TAG" ]; then\n',
     '          if [ "$GITHUB_EVENT_NAME" = workflow_dispatch ] && [[ "$GITHUB_REF" != refs/tags/* ]]; then\n', CAUGHT),
    ("resolve-looks-the-tag-up-again", "release.yml",
     '          echo "release commit: $GITHUB_SHA"\n',
     '          [ -z "$TAG" ] || GITHUB_SHA="$(git ls-remote "https://github.com/$GITHUB_REPOSITORY.git" "refs/tags/$TAG^{}" | cut -f1)"\n' + '          echo "release commit: $GITHUB_SHA"\n', CAUGHT),
]

# Every installed cosign stays past the verification advisories.
# The helm job's cosign installer is the same step text as docker-manifest's,
# so its span starts at the job's id line.
_COSIGN_HELM = _wf_span("ci.yml", "helm-supply-chain", None, "Install cosign")
_COSIGN_HELM_STEP = _wf_span("ci.yml", "helm-supply-chain", "Install cosign")
CASES += [
    ("cosign-pin-downgraded", "ci.yml",
     "          cosign-release: v2.6.5\n      - name: Install syft (SBOM)\n        uses: anchore/sbom-action/download-syft@dfcb83b97731532d72be422cbc51ee64adb6fd56 # v0.24.4\n      - name: Validate supply-chain smoke script\n",
     "          cosign-release: v2.6.4\n      - name: Install syft (SBOM)\n        uses: anchore/sbom-action/download-syft@dfcb83b97731532d72be422cbc51ee64adb6fd56 # v0.24.4\n      - name: Validate supply-chain smoke script\n",
     CAUGHT),
    ("cosign-pin-quoted-and-downgraded", "ci.yml",
     "          cosign-release: v2.6.5\n      - name: Install syft (SBOM)\n        uses: anchore/sbom-action/download-syft@dfcb83b97731532d72be422cbc51ee64adb6fd56 # v0.24.4\n      - name: Validate supply-chain smoke script\n",
     "          cosign-release: 'v2.5.2'\n      - name: Install syft (SBOM)\n        uses: anchore/sbom-action/download-syft@dfcb83b97731532d72be422cbc51ee64adb6fd56 # v0.24.4\n      - name: Validate supply-chain smoke script\n", CAUGHT),
    ("cosign-pin-left-to-the-installer-default", "ci.yml", *_mutate_step(_COSIGN_HELM, _COSIGN_HELM_STEP,('        with:\n          cosign-release: v2.6.5\n', '')), CAUGHT),
    ("cosign-pin-quoted-at-the-floor", "ci.yml",
     "          cosign-release: v2.6.5\n      - name: Install syft (SBOM)\n        uses: anchore/sbom-action/download-syft@dfcb83b97731532d72be422cbc51ee64adb6fd56 # v0.24.4\n      - name: Validate supply-chain smoke script\n",
     "          cosign-release: \"v2.6.5\"\n      - name: Install syft (SBOM)\n        uses: anchore/sbom-action/download-syft@dfcb83b97731532d72be422cbc51ee64adb6fd56 # v0.24.4\n      - name: Validate supply-chain smoke script\n", TOLERATED),
    # Any workflow file counts, not only the ones that install cosign today.
    ("cosign-installed-unpinned-in-another-workflow", "mrtr7b-full-burst.yml",
     "      - uses: dtolnay/rust-toolchain@29eef336d9b2848a0b548edc03f92a220660cdb8 # stable\n        with:\n          toolchain: 1.99.1\n      - name: Run the full-burst ledger\n",
     "      - uses: dtolnay/rust-toolchain@29eef336d9b2848a0b548edc03f92a220660cdb8 # stable\n        with:\n          toolchain: 1.99.1\n"
     "      - uses: sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4\n"
     "      - name: Run the full-burst ledger\n", CAUGHT),
    # A quoted action reference is still the installer and still needs the pin.
    ("cosign-installed-unpinned-with-a-quoted-uses", "mrtr7b-full-burst.yml",
     "      - uses: dtolnay/rust-toolchain@29eef336d9b2848a0b548edc03f92a220660cdb8 # stable\n        with:\n          toolchain: 1.99.1\n      - name: Run the full-burst ledger\n",
     "      - uses: dtolnay/rust-toolchain@29eef336d9b2848a0b548edc03f92a220660cdb8 # stable\n        with:\n          toolchain: 1.99.1\n"
     "      - uses: \"sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab\" # v4.1.4\n"
     "      - name: Run the full-burst ledger\n", CAUGHT),
    ("cosign-pin-below-the-floor-behind-a-single-quoted-uses", "ci.yml", *_mutate_step(_COSIGN_HELM, _COSIGN_HELM_STEP,('        uses: sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4\n', "        uses: 'sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab' # v4.1.4\n"), ('          cosign-release: v2.6.5\n', '          cosign-release: v2.6.4\n')), CAUGHT),
    # The push-guard inventory must still see a quoted installer: a second,
    # unnamed one with no tag guard is found only by what it uses.
    ("cosign-installer-quoted-and-unguarded", "ci.yml",
     "      - name: Install cosign\n        if: (github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')) || (github.event_name == 'workflow_dispatch' && (inputs.rehearse_manifest == true || inputs.rehearse_manifest == 'true'))\n",
     "      - uses: \"sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab\" # v4.1.4\n        with:\n          cosign-release: v2.6.5\n"
     "      - name: Install cosign\n        if: (github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')) || (github.event_name == 'workflow_dispatch' && (inputs.rehearse_manifest == true || inputs.rehearse_manifest == 'true'))\n", CAUGHT),
    # A quoted key is the same key.
    ("cosign-installed-unpinned-under-a-quoted-uses-key", "mrtr7b-full-burst.yml",
     "      - uses: dtolnay/rust-toolchain@29eef336d9b2848a0b548edc03f92a220660cdb8 # stable\n        with:\n          toolchain: 1.99.1\n      - name: Run the full-burst ledger\n",
     "      - uses: dtolnay/rust-toolchain@29eef336d9b2848a0b548edc03f92a220660cdb8 # stable\n        with:\n          toolchain: 1.99.1\n"
     "      - \"uses\": sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4\n"
     "      - name: Run the full-burst ledger\n", CAUGHT),
    # Any run of spaces after the list dash is the same step.
    ("cosign-installed-below-the-floor-after-a-wide-dash", "mrtr7b-full-burst.yml",
     "      - uses: dtolnay/rust-toolchain@29eef336d9b2848a0b548edc03f92a220660cdb8 # stable\n        with:\n          toolchain: 1.99.1\n      - name: Run the full-burst ledger\n",
     "      - uses: dtolnay/rust-toolchain@29eef336d9b2848a0b548edc03f92a220660cdb8 # stable\n        with:\n          toolchain: 1.99.1\n"
     "      -   uses: sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4\n          with:\n            cosign-release: v2.6.4\n"
     "      - name: Run the full-burst ledger\n", CAUGHT),
    # A flow-style step still installs cosign; its pin cannot be read.
    ("cosign-installed-below-the-floor-as-a-flow-mapping", "mrtr7b-full-burst.yml",
     "      - uses: dtolnay/rust-toolchain@29eef336d9b2848a0b548edc03f92a220660cdb8 # stable\n        with:\n          toolchain: 1.99.1\n      - name: Run the full-burst ledger\n",
     "      - uses: dtolnay/rust-toolchain@29eef336d9b2848a0b548edc03f92a220660cdb8 # stable\n        with:\n          toolchain: 1.99.1\n"
     "      - { uses: sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab, with: { cosign-release: v2.6.4 } }\n"
     "      - name: Run the full-burst ledger\n", CAUGHT),
    # An alias installs what its anchor names under a name no check reads.
    ("cosign-installer-reused-through-an-alias", "ci.yml",
     "        # cosign-release is pinned so flag behavior can't drift under a v3 default.\n        uses: sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4\n        with:\n          cosign-release: v2.6.5\n",
     "        # cosign-release is pinned so flag behavior can't drift under a v3 default.\n        uses: &cosign_installer sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4\n        with:\n          cosign-release: v2.6.5\n"
     "      - name: Install cosign again\n        uses: *cosign_installer\n        with:\n          cosign-release: v2.5.2\n", CAUGHT),
    ("cosign-installer-reused-through-a-flow-style-alias", "ci.yml",
     "        # cosign-release is pinned so flag behavior can't drift under a v3 default.\n        uses: sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4\n        with:\n          cosign-release: v2.6.5\n",
     "        # cosign-release is pinned so flag behavior can't drift under a v3 default.\n        uses: &cosign_installer sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4\n        with:\n          cosign-release: v2.6.5\n"
     "      - { uses: *cosign_installer, with: { cosign-release: v2.5.2 } }\n", CAUGHT),
    ("cosign-installer-reused-through-a-numeric-alias", "ci.yml",
     "        # cosign-release is pinned so flag behavior can't drift under a v3 default.\n        uses: sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4\n        with:\n          cosign-release: v2.6.5\n",
     "        # cosign-release is pinned so flag behavior can't drift under a v3 default.\n        uses: &1 sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4\n        with:\n          cosign-release: v2.6.5\n"
     "      - uses: *1\n        with:\n          cosign-release: v2.5.2\n", CAUGHT),
    # GitHub matches an action's owner and repository in any case.
    ("cosign-installed-below-the-floor-in-another-case", "mrtr7b-full-burst.yml",
     "      - uses: dtolnay/rust-toolchain@29eef336d9b2848a0b548edc03f92a220660cdb8 # stable\n        with:\n          toolchain: 1.99.1\n      - name: Run the full-burst ledger\n",
     "      - uses: dtolnay/rust-toolchain@29eef336d9b2848a0b548edc03f92a220660cdb8 # stable\n        with:\n          toolchain: 1.99.1\n      - uses: Sigstore/Cosign-Installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4\n        with:\n          cosign-release: v2.5.2\n      - name: Run the full-burst ledger\n", CAUGHT),
    ("cosign-installer-in-another-case-and-unguarded", "ci.yml",
     "      - name: Install cosign\n        if: (github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')) || (github.event_name == 'workflow_dispatch' && (inputs.rehearse_manifest == true || inputs.rehearse_manifest == 'true'))\n",
     "      - uses: Sigstore/Cosign-Installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4\n        with:\n          cosign-release: v2.6.5\n"
     "      - name: Install cosign\n        if: (github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')) || (github.event_name == 'workflow_dispatch' && (inputs.rehearse_manifest == true || inputs.rehearse_manifest == 'true'))\n", CAUGHT),
    ("cosign-installer-in-another-case-keeps-its-exemption", "ci.yml",
     "        # cosign-release is pinned so flag behavior can't drift under a v3 default.\n        uses: sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4\n",
     "        # cosign-release is pinned so flag behavior can't drift under a v3 default.\n        uses: Sigstore/Cosign-Installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4\n", TOLERATED),
    # A pin inside another input's block scalar is text the action never reads.
    ("cosign-pin-hidden-in-another-inputs-block-scalar", "ci.yml", *_mutate_step(_COSIGN_HELM, _COSIGN_HELM_STEP,('          cosign-release: v2.6.5\n', '          ignored-input: |\n            cosign-release: v2.6.5\n')), CAUGHT),
    # A shell redirection or a comment is not a YAML anchor.
    ("shell-redirection-and-a-comment-are-not-anchors", "mrtr7b-full-burst.yml",
     "      - uses: dtolnay/rust-toolchain@29eef336d9b2848a0b548edc03f92a220660cdb8 # stable\n        with:\n          toolchain: 1.99.1\n      - name: Run the full-burst ledger\n",
     "      - uses: dtolnay/rust-toolchain@29eef336d9b2848a0b548edc03f92a220660cdb8 # stable\n        with:\n          toolchain: 1.99.1\n      # see &notes\n      - run: true &>/dev/null\n      - name: Run the full-burst ledger\n", TOLERATED),
    # A double-quoted reference continued after `\\` is one reference to YAML.
    ("cosign-installer-reference-continued-onto-a-second-line", "mrtr7b-full-burst.yml",
     "      - uses: dtolnay/rust-toolchain@29eef336d9b2848a0b548edc03f92a220660cdb8 # stable\n        with:\n          toolchain: 1.99.1\n      - name: Run the full-burst ledger\n",
     "      - uses: dtolnay/rust-toolchain@29eef336d9b2848a0b548edc03f92a220660cdb8 # stable\n        with:\n          toolchain: 1.99.1\n      - uses: \"sigstore/cosign-\\\n          installer@881c63bd87e38389154debd8331404ce7ca8a3ab\"\n        with:\n          cosign-release: v2.5.2\n      - name: Run the full-burst ledger\n", CAUGHT),
    ("cosign-installer-reference-spelled-with-an-escape", "mrtr7b-full-burst.yml",
     "      - uses: dtolnay/rust-toolchain@29eef336d9b2848a0b548edc03f92a220660cdb8 # stable\n        with:\n          toolchain: 1.99.1\n      - name: Run the full-burst ledger\n",
     "      - uses: dtolnay/rust-toolchain@29eef336d9b2848a0b548edc03f92a220660cdb8 # stable\n        with:\n          toolchain: 1.99.1\n      - uses: \"sigstore/cosign\\x2dinstaller@881c63bd87e38389154debd8331404ce7ca8a3ab\"\n        with:\n          cosign-release: v2.5.2\n      - name: Run the full-burst ledger\n", CAUGHT),
    # The floor reads the parsed workflow: spellings a text scan misses.
    ("cosign-installer-with-escaped-key-and-value-below-the-floor", "mrtr7b-full-burst.yml",
     "      - uses: dtolnay/rust-toolchain@29eef336d9b2848a0b548edc03f92a220660cdb8 # stable\n        with:\n          toolchain: 1.99.1\n      - name: Run the full-burst ledger\n",
     "      - uses: dtolnay/rust-toolchain@29eef336d9b2848a0b548edc03f92a220660cdb8 # stable\n        with:\n          toolchain: 1.99.1\n      - \"u\\x73es\": \"sigstore/cosign\\x2dinstaller@881c63bd87e38389154debd8331404ce7ca8a3ab\"\n        with:\n          cosign-release: v2.5.2\n      - name: Run the full-burst ledger\n", CAUGHT),
    ("cosign-installer-flow-step-with-a-quoted-hash-below-the-floor", "mrtr7b-full-burst.yml",
     "      - uses: dtolnay/rust-toolchain@29eef336d9b2848a0b548edc03f92a220660cdb8 # stable\n        with:\n          toolchain: 1.99.1\n      - name: Run the full-burst ledger\n",
     "      - uses: dtolnay/rust-toolchain@29eef336d9b2848a0b548edc03f92a220660cdb8 # stable\n        with:\n          toolchain: 1.99.1\n      - { name: \"Install #1\", uses: sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab, with: { cosign-release: v2.5.2 } }\n      - name: Run the full-burst ledger\n", CAUGHT),
    # At the floor, only the recogniser check sees it: the inventory and the
    # rehearsal exemption would read past this installer.
    ("cosign-installer-with-escaped-key-at-the-floor", "mrtr7b-full-burst.yml",
     "      - uses: dtolnay/rust-toolchain@29eef336d9b2848a0b548edc03f92a220660cdb8 # stable\n        with:\n          toolchain: 1.99.1\n      - name: Run the full-burst ledger\n",
     "      - uses: dtolnay/rust-toolchain@29eef336d9b2848a0b548edc03f92a220660cdb8 # stable\n        with:\n          toolchain: 1.99.1\n      - \"u\\x73es\": \"sigstore/cosign\\x2dinstaller@881c63bd87e38389154debd8331404ce7ca8a3ab\"\n        with:\n          cosign-release: v2.6.5\n      - name: Run the full-burst ledger\n", CAUGHT),
    # PyYAML keeps the last of two keys and flattens `<<`; the strict
    # loader refuses both.
    ("cosign-pin-given-twice", "ci.yml", *_mutate_step(_COSIGN_HELM, _COSIGN_HELM_STEP,('        uses: sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4\n        with:\n', '        uses: sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4\n        with:\n          cosign-release: v2.5.2\n')), CAUGHT),
    ("cosign-pin-through-a-merge-key", "ci.yml", *_mutate_step(_COSIGN_HELM, _COSIGN_HELM_STEP,('          cosign-release: v2.6.5\n', '          <<: { cosign-release: v2.6.5 }\n')), CAUGHT),
    ("release-runs-the-floor-without-its-parser", "release.yml",
     "      - name: Install PyYAML 6.0.2 (the cosign floor parses workflows)\n        run: python3 -c 'import sys, yaml; sys.exit(yaml.__version__ != \"6.0.2\")' 2>/dev/null || python3 -m pip install --user --quiet 'pyyaml==6.0.2'\n",
     "", CAUGHT),
    # The installer's rehearsal exemption applies to it quoted as well.
    ("cosign-installer-quoted-keeps-its-exemption", "ci.yml",
     "        # cosign-release is pinned so flag behavior can't drift under a v3 default.\n        uses: sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4\n",
     "        # cosign-release is pinned so flag behavior can't drift under a v3 default.\n        uses: 'sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab' # v4.1.4\n", TOLERATED),
    # Under env: the input never reaches the action, which installs its default.
    ("cosign-pin-moved-under-env", "ci.yml", *_mutate_step(_COSIGN_HELM, _COSIGN_HELM_STEP,('        uses: sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4\n        with:\n', '        uses: sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4\n        env:\n')), CAUGHT),
    ("cosign-pin-moved-up-a-major", "ci.yml",
     "          cosign-release: v2.6.5\n      - name: Install syft (SBOM)\n        uses: anchore/sbom-action/download-syft@dfcb83b97731532d72be422cbc51ee64adb6fd56 # v0.24.4\n      - name: Validate supply-chain smoke script\n",
     "          cosign-release: v3.1.3\n      - name: Install syft (SBOM)\n        uses: anchore/sbom-action/download-syft@dfcb83b97731532d72be422cbc51ee64adb6fd56 # v0.24.4\n      - name: Validate supply-chain smoke script\n",
     CAUGHT),
]

# Release jobs restore no cache: one case per way one comes back.
CASES += [
    ("release-verify-restores-the-rust-cache", "release.yml",
     '      # No build cache: a restored cache is input nobody reviewed at the tag.\n', '      - uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2.9.3\n', CAUGHT),
    ("release-verify-restores-a-cache-quoted", "release.yml",
     '      # No build cache: a restored cache is input nobody reviewed at the tag.\n', '      - "uses": \'actions/cache/restore@v4\'\n        with:\n          path: target\n          key: release\n', CAUGHT),
    ("called-recovery-restores-the-rust-cache", "task-sdk-recovery.yml",
     '      # No build cache: the release calls this too, and a restored cache is\n      # input nobody reviewed at the tag.\n', '      - uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2.9.3\n', CAUGHT),
    ("called-packaged-suite-restores-the-rust-cache", "packaged-suite.yml",
     "      # No build cache: the release calls this, and a restored cache is input\n      # nobody reviewed at the tag.\n", "      - uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2.9.3\n", CAUGHT),
    ("release-setup-node-caches-again", "release.yml",
     "          registry-url: 'https://registry.npmjs.org'\n          package-manager-cache: false\n", "          registry-url: 'https://registry.npmjs.org'\n", CAUGHT),
    # Equivalent spellings are not a cache: a quoted callee is still scanned,
    # and YAML's `False` is still off.
    ("release-calls-the-recovery-workflow-quoted", "release.yml",
     "    uses: ./.github/workflows/task-sdk-recovery.yml\n",
     "    uses: './.github/workflows/task-sdk-recovery.yml' # quoted\n", TOLERATED),
    ("release-setup-node-cache-off-capitalised", "release.yml",
     "          package-manager-cache: false\n", "          package-manager-cache: False\n", TOLERATED),
    ("release-setup-node-sets-a-cache", "release.yml",
     "          registry-url: 'https://registry.npmjs.org'\n          package-manager-cache: false\n", "          registry-url: 'https://registry.npmjs.org'\n          package-manager-cache: false\n          cache: npm\n", CAUGHT),
    ("called-full-burst-restores-the-rust-cache", "mrtr7b-full-burst.yml",
     "      - name: Run the full-burst ledger\n",
     "      - uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2.9.3\n      - name: Run the full-burst ledger\n", CAUGHT),
]

# The full burst every per-PR job skips gates the release (MIK-7534).
CASES += [
    ("release-verify-drops-the-full-burst", "release.yml",
     "needs: [security-gate, secret-leak-lint, release-criteria, task-sdk-recovery, mrtr7b-full-burst, unlocked-install]\n",
     "needs: [security-gate, secret-leak-lint, release-criteria, task-sdk-recovery, unlocked-install]\n", CAUGHT),
    # The unlocked install of the packaged crate gates the release too.
    ("release-verify-drops-the-unlocked-install", "release.yml",
     "needs: [security-gate, secret-leak-lint, release-criteria, task-sdk-recovery, mrtr7b-full-burst, unlocked-install]\n",
     "needs: [security-gate, secret-leak-lint, release-criteria, task-sdk-recovery, mrtr7b-full-burst]\n", CAUGHT),
    ("unlocked-install-no-longer-callable", "unlocked-install.yml", "  workflow_call:\n", "", CAUGHT),
    ("unlocked-install-installs-locked", "unlocked-install.yml",
     "packaged-tests.sh install-unlocked", "packaged-tests.sh build", CAUGHT),
    ("full-burst-no-longer-callable", "mrtr7b-full-burst.yml", "  workflow_call:\n", "", CAUGHT),
    ("full-burst-runs-another-test", "mrtr7b-full-burst.yml",
     "            mik_7479_full_burst_every_call_reaches_one_terminal_frame --nocapture",
     "            mik_7479_one_call_reaches_one_terminal_frame --nocapture", CAUGHT),
    # MIK-7835: a source PR compiles on both declared toolchains, fatally.
    ("release-compile-drops-the-dockerfile-row", "docker.yml",
     "        source: [dockerfile, rust-version]\n", "        source: [rust-version]\n", CAUGHT),
    ("release-compile-drops-the-rust-version-row", "docker.yml",
     "        source: [dockerfile, rust-version]\n", "        source: [dockerfile]\n", CAUGHT),
    ("release-compile-tolerated", "docker.yml",
     "      - name: Compile as the image does (release, locked, default features)\n",
     "      - name: Compile as the image does (release, locked, default features)\n"
     "        continue-on-error: true\n", CAUGHT),
    ("release-compile-not-selected-by-source", "docker.yml",
     "            compile true \"source changed\"\n", "            echo \"source changed\"\n", CAUGHT),
    ("release-compile-ungated-off", "docker.yml",
     "    if: needs.scope.outputs.compile_check == 'true'\n", "    if: false\n", CAUGHT),
    # MIK-7678: the recursion margin runs in a required job, fatally.
    ("recursion-margin-dropped", "ci.yml", "        run: scripts/ci/check-recursion-margin.sh\n",
     "        run: echo skipped\n", CAUGHT),
    ("recursion-margin-tolerated", "ci.yml", "        run: scripts/ci/check-recursion-margin.sh\n",
     "        continue-on-error: true\n        run: scripts/ci/check-recursion-margin.sh\n", CAUGHT),
    # MIK-7952: the chart is published over the signed image, by this workflow's identity.
    ("chart-publish-stops-waiting-for-the-image", "ci.yml",
     "    name: Publish and sign the Helm chart\n    needs: docker-manifest\n",
     "    name: Publish and sign the Helm chart\n    needs: docker-build\n", CAUGHT),
    ("chart-publish-ignores-a-failed-manifest", "ci.yml",
     "      && needs.docker-manifest.result == 'success'\n", "", CAUGHT),
    ("chart-published-for-a-prerelease", "ci.yml",
     "      && needs.docker-manifest.outputs.is_prerelease == 'false')\n", ")\n", CAUGHT),
    ("chart-pins-the-movable-tag", "ci.yml",
     'image="ghcr.io/mikkoparkkola/mcp-gateway@${SIGNED_LIST}"; repo=oci://ghcr.io/mikkoparkkola/charts\n',
     'image="ghcr.io/mikkoparkkola/mcp-gateway:${GITHUB_REF_NAME#v}"; repo=oci://ghcr.io/mikkoparkkola/charts\n', CAUGHT),
    ("chart-signed-as-a-fixed-identity", "ci.yml",
     "          IDENTITY: https://github.com/${{ github.workflow_ref }}\n",
     "          IDENTITY: https://github.com/MikkoParkkola\n", CAUGHT),
    ("chart-publisher-not-run", "ci.yml",
     '            scripts/release/publish_pinned_chart.sh "$image" "$repo"',
     '            true "$image" "$repo"', CAUGHT),
    ("chart-wrong-identity-check-dropped", "ci.yml",
     '          if cosign verify --timeout 2m --certificate-identity "$wrong"',
     '          if false && cosign verify --timeout 2m --certificate-identity "$wrong"', CAUGHT),
    ("chart-wrong-identity-any-failure-passes", "ci.yml",
     "          grep -q 'none of the expected identities matched'",
     "          true || grep -q 'none of the expected identities matched'", CAUGHT),
    # MIK-7484: the documented recipe serves a call, on the built image, fatally.
    ("recipe-smoke-dropped", "docker.yml", "        run: scripts/dev/docker-smoke.sh\n",
     "        run: echo skipped\n", CAUGHT),
    ("recipe-smoke-tolerated", "docker.yml", "        run: scripts/dev/docker-smoke.sh\n",
     "        continue-on-error: true\n        run: scripts/dev/docker-smoke.sh\n", CAUGHT),
    ("recipe-smoke-builds-on-the-host", "docker.yml", '          MCP_GATEWAY_INIT_IN_IMAGE: "1"\n',
     '          MCP_GATEWAY_INIT_IN_IMAGE: "0"\n', CAUGHT),
    ("recipe-smoke-rebuilds-the-image", "docker.yml", '          MCP_GATEWAY_DOCKER_BUILD: "0"\n',
     '          MCP_GATEWAY_DOCKER_BUILD: "1"\n', CAUGHT),
    # MIK-7644: the Windows suite skips the full burst, and only the full burst.
    # MIK-8482: the Windows skip set lives in scripts/ci/shard_tests.py,
    # which this harness cannot mutate (test_windows_job_scope.py pins it by
    # equality). What the workflow can still break: run the suite outside
    # the runner, or hand the runner an extra argument.
    ("windows-runs-the-full-burst", "ci.yml",
     "        run: python scripts/ci/shard_tests.py run windows ${{ matrix.shard }}\n",
     "        run: cargo test --all-features --tests --no-fail-fast -- --show-output\n", CAUGHT),
    ("windows-skip-also-drops-the-per-pr-burst", "ci.yml",
     "        run: python scripts/ci/shard_tests.py run windows ${{ matrix.shard }}\n",
     "        run: python scripts/ci/shard_tests.py run windows ${{ matrix.shard }} --skip ac_mrtr_7b_every\n",
     CAUGHT),
]

# Throwaway runs carry the release tooling's Python suites. Both throwaway jobs
# run the same steps, so the hosted job's span starts at its id line, which
# names one job; the trusted one is named by its env block.
_HOSTED_TO_SUITES = _wf_span("ci.yml", "test-throwaway-hosted", None, "Release tooling Python suites")
_HOSTED_SUITES_STEP = _wf_span("ci.yml", "test-throwaway-hosted", "Release tooling Python suites")
_TRUSTED_HEAD = "    env:\n      CARGO_BUILD_JOBS: 6\n    steps:\n"
CASES += [
    # Every step after the swap step, through the suites, dropped.
    ("throwaway-python-suites-dropped", "ci.yml", _HOSTED_TO_SUITES,
     _wf_span("ci.yml", "test-throwaway-hosted", None, "uses:./.github/actions/add-swap"), CAUGHT),
    ("throwaway-python-failure-swallowed", "ci.yml",
     *_mutate_step(_HOSTED_TO_SUITES, _HOSTED_SUITES_STEP, ('          exit "$fail"\n', "          exit 0\n")), CAUGHT),
    ("trusted-throwaway-swallows-failures", "ci.yml",
     _TRUSTED_HEAD, "    continue-on-error: true\n" + _TRUSTED_HEAD, CAUGHT),
]

# MIK-7850: the ranking corpus compare runs every ref and fails on a mismatch.
_CORPUS_NAME = "      - name: Ranking corpus regenerates byte for byte (MIK-7850)\n"
_CORPUS_CMP = '          python3 benchmarks/ranking-baseline/gen_corpus.py "$tree" | cmp - benchmarks/ranking-baseline/corpus.json\n'
_CORPUS_STEP = _wf_span("ci.yml", "release-script-tests", _CORPUS_NAME[len("      - name: "):-1])
CASES += [
    ("corpus-compare-deleted", "ci.yml", _CORPUS_STEP, "", CAUGHT),
    ("corpus-compare-masked", "ci.yml", _CORPUS_CMP, _CORPUS_CMP[:-1] + " || true\n", CAUGHT),
    ("corpus-compare-continues-on-error", "ci.yml",
     _CORPUS_NAME, _CORPUS_NAME + "        continue-on-error: true\n", CAUGHT),
    ("corpus-compare-without-pipefail", "ci.yml",
     "          set -euo pipefail\n          git fetch --no-tags --depth=1 origin f241b464",
     "          git fetch --no-tags --depth=1 origin f241b464", CAUGHT),
]

# MIK-8245: the C6 obligation resolver runs on every pull request and every
# release-line push, unconditionally, and its status fails the run.
_C6_STEP = (
    "      - name: Every framed obligation resolves to its function\n"
    "        timeout-minutes: 1\n"
    "        run: python3 scripts/release/c6_resolve.py --tree HEAD\n"
)
CASES += [
    ("c6-resolver-deleted", "c6-obligations.yml", _C6_STEP, "", CAUGHT),
    ("c6-resolver-masked", "c6-obligations.yml",
     "c6_resolve.py --tree HEAD\n", "c6_resolve.py --tree HEAD || true\n", CAUGHT),
    ("c6-resolver-continues-on-error", "c6-obligations.yml",
     "        timeout-minutes: 1\n", "        timeout-minutes: 1\n        continue-on-error: true\n", CAUGHT),
    ("c6-resolver-job-conditional", "c6-obligations.yml",
     "    runs-on: ubuntu-24.04\n", "    if: github.event_name == 'push'\n    runs-on: ubuntu-24.04\n", CAUGHT),
    ("c6-resolver-pull-requests-path-filtered", "c6-obligations.yml",
     "  pull_request:\n", "  pull_request:\n    paths: [\"docs/release/**\"]\n", CAUGHT),
    ("c6-resolver-release-push-dropped", "c6-obligations.yml",
     "  push:\n    branches: [docs/ranking-1-release-line]\n", "", CAUGHT),
]

def verdict(directory, workflow, before, after):
    """Apply one mutation to the copied workflows and run the suite against it."""
    # A replacement built from a span that went stale carries the marker: the case is stale too.
    if STALE in after:
        return None, ""
    path = directory / workflow
    original = path.read_text(encoding="utf-8")
    # Exactly once. An anchor matching twice mutates whichever copy comes
    # first, which is not necessarily the one the case is about — and a case
    # that breaks a different rule from the one it names reports coverage it
    # does not have.
    if original.count(before) != 1:
        return None, ""
    path.write_text(original.replace(before, after, 1), encoding="utf-8")
    try:
        done = subprocess.run(
            # SupplyChain reads the same workflow copies and is one-sided in the
            # same way, so it is mutated by the same corpus. Classes that read
            # the working tree rather than the copy are left out: a mutation
            # cannot reach them, so they would report tolerated for every case.
            [sys.executable, str(SUITE), "WorkflowWiring", "SupplyChain", "RehearsalVerify", "ReleaseBounds"],
            capture_output=True,
            text=True,
            env={**os.environ, "MCPGW_WORKFLOWS_DIR": str(directory)},
        )
    finally:
        path.write_text(original, encoding="utf-8")
    output = done.stdout + done.stderr
    if done.returncode == 0:
        return TOLERATED, output
    # An exit status alone cannot tell a detection from a crash: an import
    # error, a missing file or a helper raising on mutated text all exit
    # non-zero, and counting those as detections would report a gap as
    # covered. A detection is a failed assertion and nothing else — an
    # `ERROR:` means some assertion never ran, so the verdict is unusable
    # even when another one did fail.
    if "ERROR:" in output or "FAIL:" not in output:
        return BROKEN, output
    return CAUGHT, output


def workers():
    """The CPUs this process may run on (the runner's vCPUs), or the CPU count where affinity is unknown (macOS)."""
    try:
        return len(os.sched_getaffinity(0))
    except AttributeError:
        return os.cpu_count() or 1


def judged(cases, judge, n):
    """(verdict, output) per case, in case order, from `n` workers. Each case runs on a copy of the workflows that
    no other running case holds: `judge` writes its mutation into that copy and restores it before the copy is
    handed back. A worker's exception reaches the caller, and the cases not yet started are dropped."""
    with tempfile.TemporaryDirectory() as directory:
        free = queue.Queue()
        for i in range(n):
            copy = pathlib.Path(directory, f"w{i}")
            shutil.copytree(WORKFLOWS, copy)
            free.put(copy)

        def one(case):
            _label, workflow, before, after, _expected = case
            copy = free.get()
            try:
                return judge(copy, workflow, before, after)
            finally:
                free.put(copy)

        pool = ThreadPoolExecutor(n)
        try:
            return list(pool.map(one, cases))
        finally:
            pool.shutdown(cancel_futures=True)


def report(cases, results):
    """Print one line per case, in case order, then the verdict; 1 when any case is stale or disagrees."""
    failures = []
    for (label, workflow, _before, _after, expected), (got, output) in zip(cases, results, strict=True):
        if got is None:
            failures.append(f"{label}: its anchor is no longer in {workflow}")
            print(f"STALE {label}")
            continue
        if got != expected:
            failures.append(f"{label}: expected {expected}, got {got}")
            # The suite's own output is the only diagnostic there is:
            # which assertion fired, or which exception replaced one.
            print(f"FAIL {label}: {got}")
            print("\n".join(f"    | {line}" for line in output.splitlines()))
            continue
        print(f"ok   {label}: {got}")
    print()
    if failures:
        print(f"{len(failures)} of {len(cases)} mutation cases disagree with the suite:")
        for line in failures:
            print(" -", line)
        return 1
    print(f"{len(cases)} mutation cases agree with the suite")
    return 0


def main(n=None):
    """`n` workers (for a local serial run, 1); by default one per CPU this process may use."""
    # The cases' anchors come from the span helpers, so a wrong helper aims every case
    # at the wrong text: its rows run first and stop the run.
    helper_failures = _self_test()
    if helper_failures:
        for line in helper_failures:
            print("SELF-TEST FAIL", line)
        print(f"\n{len(helper_failures)} span helper rows fail; no mutation case was run")
        return 1
    n = n or workers()
    print(f"{len(CASES)} mutation cases on {n} workers, each with its own copy of the workflows", flush=True)
    return report(CASES, judged(CASES, verdict, n))


if __name__ == "__main__":
    sys.exit(main())
