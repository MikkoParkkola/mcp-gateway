# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""The privileged rows' Defender exclusion is best effort, and nothing else is.

Windows runners sometimes refuse Add-MpPreference (0x800106ba), and that failed
whole lib-a legs on pull requests that changed nothing on Windows. The exclusion
only makes the rows faster, so its failure is a warning. Every other step must
still stop the script, so the try below is the script's only one.
"""

import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/ci/windows-privileged-rows.ps1"


def code_lines() -> list[str]:
    lines = SCRIPT.read_text().splitlines()
    return [l.strip() for l in lines if l.strip() and not l.lstrip().startswith("#")]


def test_a_refused_defender_exclusion_is_a_warning():
    code = code_lines()
    calls = [i for i, l in enumerate(code) if "Add-MpPreference" in l]
    assert len(calls) == 1, calls
    at = calls[0]
    assert code[at] == "try { Add-MpPreference -ExclusionPath $env:RUNNER_TEMP }", code[at]
    handler = code[at + 1]
    assert handler.startswith('catch { Write-Output "::warning::'), handler
    assert "$_" in handler, "the warning must carry the error"
    assert "exit" not in handler and "throw" not in handler, handler


def test_every_other_step_still_fails_hard():
    code = code_lines()
    assert code[1] == "$ErrorActionPreference = 'Stop'", code[:2]
    tries = [l for l in code if l.startswith("try") or " try " in l or "trap" in l]
    assert tries == ["try { Add-MpPreference -ExclusionPath $env:RUNNER_TEMP }"], tries
    assert sum(l.startswith("catch") for l in code) == 1
    assert not any("SilentlyContinue" in l or "-ErrorAction" in l for l in code)


if __name__ == "__main__":
    test_a_refused_defender_exclusion_is_a_warning()
    test_every_other_step_still_fails_hard()
    print("ok")
