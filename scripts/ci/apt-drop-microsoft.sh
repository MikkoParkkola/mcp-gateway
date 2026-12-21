#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# apt-drop-microsoft.sh — removes the Microsoft apt sources the hosted Ubuntu runner image ships, before a step
# runs `apt-get update`. Since 2026-12-14 packages.microsoft.com answers 403 and apt calls its index "no
# longer signed", and `apt-get update` exits 100 when any one source fails, so every step that installs an Ubuntu
# package went red though nothing it installs comes from Microsoft. No CI step installs from that repository; the
# image already carries what it ships (pwsh).
#
# A source file is dropped by what it names, not by its file name: the image has kept the same repository in
# microsoft-prod.list, and more than one product (azure-cli, edge) lists it too. scripts/ci/check_apt_update_sites.py
# holds that every workflow step that runs `apt-get update` calls this first.
#
# APT_SOURCES_DIR and APT_SUDO exist for the test (scripts/ci/check_apt_update_sites.py --self-test).
set -euo pipefail

dir=${APT_SOURCES_DIR:-/etc/apt/sources.list.d}
removed=0
for f in "$dir"/*; do
  [ -f "$f" ] || continue
  # grep: 0 a match, 1 none, 2 a read error; the error must not read as "no match" and leave the source in place.
  # Read as root, like the removal: a source file may be root-only.
  rc=0
  ${APT_SUDO-sudo} grep -qF -- 'packages.microsoft.com' "$f" || rc=$?
  if [ "$rc" -gt 1 ]; then
    echo "apt: cannot read $f" >&2
    exit 1
  fi
  if [ "$rc" -eq 0 ]; then
    echo "apt: removing $f (it names packages.microsoft.com)"
    ${APT_SUDO-sudo} rm -f -- "$f"
    removed=$((removed + 1))
  fi
done
echo "apt: removed $removed Microsoft source file(s)"
