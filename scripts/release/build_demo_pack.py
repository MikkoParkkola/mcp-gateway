# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Make the demo's pack (src/demo/pack.json) from finished tool files and the two reviewed lists in demo_pack/.

A tool file gives a tool's description, schemas, address and query. Its pace, credit, headers, timeout and read-only
mark come from the lists, whatever the file says."""

import pathlib

LISTS = pathlib.Path(__file__).with_name("demo_pack")
PACK = pathlib.Path(__file__).parents[2] / "src/demo/pack.json"
MAX_BYTES = 2 * 1024 * 1024


class Refused(Exception):
    """Why no pack is made."""


def operations():
    raise Refused("the list of operations is not written yet")


def services():
    raise Refused("the list of services is not written yet")


def build(files, operations, services, old):
    raise Refused("no pack is made yet")


def written(pack):
    raise Refused("no pack is made yet")


def with_hashes(pack, log):
    raise Refused("no pack is made yet")
