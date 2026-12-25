# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Write expected.json: what CPython prints for each case in cases.txt.

    python3 expected.py      # after changing cases.txt
"""
import contextlib
import io
import json
import pathlib

here = pathlib.Path(__file__).parent
out = []
for case in (here / "cases.txt").read_text().split("\n---\n"):
    printed = io.StringIO()
    error = None
    with contextlib.redirect_stdout(printed):
        try:
            exec(compile(case, "case", "exec"), {"__name__": "case"})
        except Exception as e:  # noqa: BLE001 - the kind is what is compared
            error = type(e).__name__
    out.append({"program": case, "printed": printed.getvalue(), "error": error})
(here / "expected.json").write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n")
