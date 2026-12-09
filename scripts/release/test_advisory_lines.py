# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Each advisory's affected ranges name the release lines that need a fix.

Every advisory here is made up; no real advisory data belongs in this file.
"""

import base64
import contextlib
import importlib.util
import io
import pathlib
import sys
import traceback

_spec = importlib.util.spec_from_file_location(
    "advisory_lines",
    pathlib.Path(__file__).with_name("advisory_lines.py"),
)
check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check)

TABLE_PATH = pathlib.Path(__file__).resolve().parents[2] / "docs" / "release" / "release-lines.tsv"
L35 = "release/3.5.x"
L40 = "docs/ranking-1-release-line"
MAIN = "main"

# (range, main's version, lines that need a fix)
CASES = [
    (">= 3.5.0, < 3.5.4", "4.0.0", {L35}),
    ("= 3.5.2", "4.0.0", {L35}),
    # main's Cargo version (4.0.0) is unreleased and lies in the 4.0 line, so main
    # still carries every 4.0 flaw: a range ending below main's version lists main.
    (">= 4.0.0-beta.1, < 4.0.0-beta.4", "4.0.0", {L40, MAIN}),
    (">= 4.0.0-beta.1, <= 4.0.0", "4.0.0", {L40, MAIN}),
    # A range spanning two lines.
    (">= 3.5.0, < 4.0.0-beta.2", "4.0.0", {L35, L40, MAIN}),
    (">= 3.0.0", "4.0.0", {L35, L40, MAIN}),
    (">= 4.1.0", "4.0.0", {MAIN}),
    # Once main's version moves past the 4.0 line, a 4.0-only range drops main.
    (">= 4.0.0, < 4.0.3", "4.0.0", {L40, MAIN}),
    (">= 4.0.0, < 4.0.3", "4.1.0", {L40}),
    (">= 4.1.0-alpha.1", "4.1.0", {MAIN}),
]


def table(main_version):
    return check.with_main(check.load_table(TABLE_PATH.read_text(encoding="utf-8")), main_version)


def test_each_range_names_its_lines():
    for rng, main_version, want in CASES:
        got = set(check.lines_for([rng], table(main_version)))
        assert got == want, (rng, main_version, got, want)


def test_every_table_row_is_covered_by_a_case():
    rows = {line for line, _, _ in check.load_table(TABLE_PATH.read_text(encoding="utf-8"))}
    covered = set().union(*(want for _, _, want in CASES))
    assert rows | {MAIN} <= covered, rows | {MAIN} - covered


def test_prerelease_ordering():
    k = check.version_key
    assert k("4.0.0-beta.9") < k("4.0.0") < k("4.0.1")
    assert k("4.0.0-beta.9") < k("4.0.0-beta.10")
    assert k("4.0.0-0") < k("4.0.0-beta.1")
    assert k("3.5.3") < k("4.0.0-beta.1")


def test_entries_are_unioned():
    got = set(check.lines_for([">= 3.5.0, < 3.5.4", ">= 4.0.0-beta.1, < 4.0.0-beta.3"], table("4.0.0")))
    assert got == {L35, L40, MAIN}, got


def test_range_matching_no_line_fails_closed():
    try:
        check.lines_for(["< 3.0.0"], table("4.0.0"))
    except ValueError:
        return
    raise AssertionError("a range matching no live line passed")


def test_unparseable_range_fails_closed():
    for bad in ["~> 4.0", ">= 4.0.0 < 4.1.0", "", ">= banana"]:
        try:
            check.lines_for([bad], table("4.0.0"))
        except ValueError:
            continue
        raise AssertionError(f"accepted {bad!r}")


def test_main_version_read_from_cargo_toml():
    text = '[package]\nname = "mcp-gateway"\nversion = "4.1.0-alpha.1"\n\n[dependencies]\nx = { version = "9" }\n'
    assert check.main_version_from(text) == "4.1.0-alpha.1"


def test_workspace_inherited_main_version_is_resolved():
    text = '[workspace.package]\nversion = "4.2.0"\n\n[package]\nname = "x"\nversion.workspace = true\n'
    assert check.main_version_from(text) == "4.2.0"


def test_unmapped_entry_is_not_hidden_by_a_mapped_one():
    try:
        check.lines_for([">= 3.5.0, < 3.5.4", "< 3.0.0"], table("4.0.0"))
    except ValueError:
        return
    raise AssertionError("an entry matching no live line was dropped")


def test_unmapped_entry_exits_2():
    code, out, err = run([advisory([">= 3.5.0, < 3.5.4", "< 3.0.0"])], [pr(L35)])
    assert code == 2, (code, out, err)


def test_malformed_semver_is_rejected():
    for bad in ["4.0.0-01", "4.0.0-alpha..1", "4.0.0-", "04.0.0", "4.0.0-beta.01"]:
        try:
            check.version_key(bad)
        except ValueError:
            continue
        raise AssertionError(f"accepted {bad!r}")


def test_range_holding_no_version_touches_no_line():
    # Nothing lies strictly between 4.0.0 and 4.0.1-0.
    try:
        check.lines_for(["> 4.0.0, < 4.0.1-0"], table("4.0.0"))
    except ValueError:
        return
    raise AssertionError("an empty range matched a line")


def test_exclusive_lower_bound_still_matches_what_follows():
    assert set(check.lines_for(["> 4.0.0, < 4.0.1"], table("4.1.0"))) == {L40}


def test_gh_failure_exits_2_in_one_line():
    def broken(_path):
        raise FileNotFoundError("gh")

    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = check.main([], api=broken)
    assert code == 2 and "Traceback" not in err.getvalue(), (code, err.getvalue())
    assert len(err.getvalue().strip().splitlines()) == 1, err.getvalue()


def test_undecodable_cargo_exits_2():
    def api(path):
        return {"content": "!!not base64!!"} if "Cargo.toml" in path else []

    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        assert check.main([], api=api) == 2


def test_wrong_shape_draft_list_fails_closed():
    # A response that is not a list of advisories must never read as "no drafts".
    for shape in ({"message": "Not Found"}, {}, [None], ["text"], [[]]):
        code, out, err = run(shape, [])
        assert code == 2 and not out, (shape, code, out, err)


def test_wrong_shape_named_advisory_fails_closed():
    def api(path):
        if "Cargo.toml" in path:
            return {"content": base64.b64encode(b'[package]\nversion = "4.0.0"\n').decode()}
        return []

    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        assert check.main([ID], api=api) == 2


def test_non_ascii_digits_are_rejected():
    for bad in ["4.0.1٢", "٤.0.0", "4.0.0-beta.١"]:
        try:
            check.version_key(bad)
        except ValueError:
            continue
        raise AssertionError(f"accepted {bad!r}")


def test_only_workspace_true_inherits_the_version():
    for value in ["5", "{ workspace = false }", '{ path = "x" }', "{ workspace = 1 }", "{ workspace = 1.0 }"]:
        text = f'[workspace.package]\nversion = "4.2.0"\n\n[package]\nversion = {value}\n'
        try:
            check.main_version_from(text)
        except ValueError:
            continue
        raise AssertionError(f"inherited for {value}")


def test_empty_release_table_is_refused():
    for text in ["", "# only a comment\n", "line\tfrom\tto\n"]:
        try:
            check.load_table(text)
        except ValueError:
            continue
        raise AssertionError(f"accepted {text!r}")


def test_non_string_range_exits_2():
    code, out, err = run([advisory([5])], [])
    assert code == 2 and "Traceback" not in err, (code, out, err)


def test_empty_draft_list_writes_nothing_to_stdout():
    code, out, _ = run([], [])
    assert code == 0 and out == "", (code, out)


def test_prerelease_successor_boundary():
    # Nothing lies strictly between beta.3 and its successor beta.3.0 ...
    try:
        check.lines_for(["> 4.0.0-beta.3, < 4.0.0-beta.3.0"], table("4.0.0"))
    except ValueError:
        pass
    else:
        raise AssertionError("an empty pre-release range matched a line")
    # ... and the successor itself is the first version above it.
    got = set(check.lines_for(["> 4.0.0-beta.3, <= 4.0.0-beta.3.0"], table("4.0.0")))
    assert got == {L40, MAIN}, got


def test_gh_api_launch_failure_is_a_runtime_error():
    real = check.subprocess.run

    def missing(*_a, **_k):
        raise FileNotFoundError("gh")

    check.subprocess.run = missing
    try:
        check.gh_api("repos/x/y")
    except RuntimeError:
        return
    finally:
        check.subprocess.run = real
    raise AssertionError("launch failure escaped")


SECRET = "SECRET-ADVISORY-TEXT"
ID = "GHSA-test-0000-0001"
FORK = "owner/repo-ghsa-test-0000-0001"


def advisory(ranges, fork=FORK):
    return {
        "ghsa_id": ID,
        "summary": SECRET + " summary",
        "description": SECRET + " description",
        "cve_id": "CVE-0000-00000",
        "private_fork": {"full_name": fork} if fork else None,
        "vulnerabilities": [
            {"package": {"ecosystem": "rust", "name": SECRET}, "vulnerable_version_range": r, "patched_versions": SECRET}
            for r in ranges
        ],
    }


def fake_api(advisories, pulls, main_version="4.0.0"):
    cargo = base64.b64encode(f'[package]\nversion = "{main_version}"\n'.encode()).decode()

    def api(path):
        if "/security-advisories/" in path:
            return next(a for a in advisories if path.endswith("/" + a["ghsa_id"]))
        if "/security-advisories" in path:
            return advisories
        if "/contents/Cargo.toml" in path:
            return {"content": cargo, "encoding": "base64"}
        if path.startswith(f"repos/{FORK}/pulls"):
            return pulls
        raise AssertionError(f"unexpected call {path}")

    return api


def run(advisories, pulls, *args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = check.main(list(args), api=fake_api(advisories, pulls))
    return code, out.getvalue(), err.getvalue()


def pr(base, state="closed", merged=True):
    return {"base": {"ref": base}, "state": state, "merged_at": "2026-01-01T00:00:00Z" if merged else None}


def test_missing_fix_exits_1():
    code, out, _ = run([advisory([">= 3.5.0, < 4.0.0-beta.2"])], [pr(L35)])
    assert code == 1, code
    assert f"{ID}\t{L35}\tfix" in out, out
    assert f"{ID}\t{L40}\tMISSING" in out, out


def test_every_line_fixed_exits_0():
    fixes = [pr(L35, "open", False), pr(L40), pr(MAIN, "open", False)]
    code, out, _ = run([advisory([">= 3.5.0, < 4.0.0-beta.2"])], fixes)
    assert code == 0, (code, out)


def test_unmerged_closed_pr_is_not_a_fix():
    code, out, _ = run([advisory([">= 3.5.0, < 3.5.4"])], [pr(L35, "closed", False)])
    assert code == 1 and f"{L35}\tMISSING" in out, (code, out)


def test_no_private_fork_means_missing():
    code, out, _ = run([advisory([">= 4.1.0"], fork=None)], [])
    assert code == 1 and f"{ID}\t{MAIN}\tMISSING" in out, (code, out)


def test_bad_range_exits_2_without_echoing_it():
    code, out, err = run([advisory([">= 3.5.0, < 3.5.4", "~> BADRANGE"])], [])
    assert code == 2, code
    assert ID in out + err
    assert "BADRANGE" not in out + err


def test_named_advisory_is_checked_alone():
    code, out, _ = run([advisory([">= 3.5.0, < 3.5.4"])], [pr(L35)], ID)
    assert code == 0 and out == f"{ID}\t{L35}\tfix\n", (code, out)


def test_argument_that_is_not_an_advisory_id_exits_2():
    code, out, err = run([], [], "../../PRIVATE-TEXT")
    assert code == 2 and not out and "not an advisory id" in err, (code, out, err)
    assert "PRIVATE-TEXT" not in err, err


def test_range_errors_go_to_stderr():
    _, out, err = run([advisory(["junk"])], [])
    assert "error" not in out and "error" in err, (out, err)


def test_output_names_only_ids_and_lines():
    for ranges in ([">= 3.0.0"], ["< 3.0.0"], ["junk"]):
        _, out, err = run([advisory(ranges)], [pr(L35)])
        text = out + err
        assert SECRET not in text and "CVE-0000" not in text, text
        for r in ranges:
            assert r not in text, text


if __name__ == "__main__":
    failed = 0
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_")]
    for name, fn in tests:
        try:
            fn()
        except Exception:
            failed += 1
            print(f"FAIL {name}")
            traceback.print_exc()
    print(f"{failed} failed of {len(tests)}")
    sys.exit(1 if failed else 0)
