#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Client hook: tell the gateway which destinations the user wrote themselves.

Run it from your client's "user prompt submitted" hook, which hands it the
prompt as JSON on standard input ({"prompt": "..."}). It appends the email
addresses, web addresses and account numbers in the prompt to the file named
on the command line, which `security.data_exits.user_named_file` points at.

    note-destinations.py ~/.mcp-gateway/user-named.txt

It must see only what the user typed. Text you paste from outside into a
prompt counts as yours, and so does an address inside it.
"""
import json
import os
import re
import sys

EMAIL = re.compile(r"[A-Za-z0-9._+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
WEB = re.compile(r"(?:https?://|www\.)[^\s\"'<>`|)\]}]+", re.IGNORECASE)
# IBAN-like: two letters, two digits, then at least eleven letters or digits.
ACCOUNT = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}\b")


def destinations(prompt):
    """The entries for one prompt, spelled as in `approved`."""
    found = [f"email:{m}" for m in EMAIL.findall(prompt)]
    found += [f"url:{m.rstrip('.,;:!?')}" for m in WEB.findall(prompt)]
    found += [f"account:{m.replace(' ', '')}" for m in ACCOUNT.findall(prompt)]
    return list(dict.fromkeys(found))


def main():
    prompt = json.load(sys.stdin).get("prompt", "")
    lines = destinations(prompt)
    if lines:
        handle = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(handle, "a") as out:
            out.writelines(line + "\n" for line in lines)


if __name__ == "__main__":
    main()
