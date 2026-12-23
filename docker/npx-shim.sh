#!/bin/bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# npx for the -full image, which ships no npm: runs the package with `pnpm dlx`.
# Supported: -y/--yes, -q/--quiet, -p/--package, -c (with a package), and
# `npx <pkg> [args]`. Anything else fails loudly rather than being dropped.
set -euo pipefail
die() { echo "npx: $*; this image runs npx as 'pnpm dlx' (see docs/DEPLOYMENT.md)" >&2; exit 64; }
pkgs=() quiet=() cmd=""
while (($#)); do
  case "$1" in
    -y | --yes) shift ;;
    -q | --quiet) quiet=(--silent); shift ;;
    -p | --package) (($# >= 2)) || die "$1 needs a package"; pkgs+=("--package=$2"); shift 2 ;;
    --package=*) pkgs+=("$1"); shift ;;
    -c) (($# >= 2)) || die "-c needs a command"; cmd="$2"; shift 2 ;;
    --) shift; break ;;
    -*) die "unsupported option '$1'" ;;
    *) break ;;
  esac
done
if [ -n "${cmd}" ]; then
  (($# == 0)) || die "-c takes no further arguments"
  ((${#pkgs[@]})) || die "-c needs -p/--package naming what to install"
  set -- -c "${cmd}"
fi
(($#)) || die "no package or command given"
# Like npx, a bin installed in the working directory's project wins over a
# download (this directory only; npx also walks up through parent folders).
if ((${#pkgs[@]} == 0)) && [[ $1 != */* ]] && [ -x "node_modules/.bin/$1" ]; then exec "node_modules/.bin/$1" "${@:2}"; fi
# A pnpm setting the operator left unset, in either spelling pnpm reads.
unset_setting() { local up="${1^^}"; [ -z "${!1+x}" ] && [ -z "${!up+x}" ]; }
# The gateway gives each npx backend its own npm_config_cache; keep pnpm in it.
default() { if unset_setting "$1"; then export "$1=$2"; fi; }
if [ -n "${npm_config_cache:-}" ]; then
  default pnpm_config_cache_dir "${npm_config_cache}/pnpm-cache"
  default pnpm_config_store_dir "${npm_config_cache}/pnpm-store"
fi
# npx runs dependency install scripts and takes a version as soon as it is
# published; pnpm's defaults may do neither.
default pnpm_config_dangerously_allow_all_builds true
default pnpm_config_minimum_release_age 0
exec pnpm "${quiet[@]}" dlx "${pkgs[@]}" "$@"
