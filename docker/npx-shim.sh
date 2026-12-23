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
# Like npx, a bin installed in the project wins over a download: the working
# directory's node_modules/.bin, then each parent folder's, up to the root.
if ((${#pkgs[@]} == 0)) && [[ $1 != */* ]]; then
  dir="${PWD}"
  while :; do
    if [ -x "${dir%/}/node_modules/.bin/$1" ]; then exec "${dir%/}/node_modules/.bin/$1" "${@:2}"; fi
    [ -n "${dir}" ] && [ "${dir}" != / ] || break
    dir="${dir%/*}"
  done
fi
# Sets a pnpm setting the operator left unset, in either spelling pnpm reads.
default() { local up="${1^^}"; if [ -z "${!1+x}" ] && [ -z "${!up+x}" ]; then export "$1=$2"; fi; }
# A set npm_config_cache means the gateway manages this backend's cache: pnpm's
# store and cache always go under it, so backends share nothing and the
# gateway's cache repair clears pnpm's tree with it. The uppercase spellings are
# dropped so they cannot point pnpm elsewhere.
if [ -n "${npm_config_cache:-}" ]; then
  unset PNPM_CONFIG_CACHE_DIR PNPM_CONFIG_STORE_DIR
  export pnpm_config_cache_dir="${npm_config_cache}/pnpm-cache" pnpm_config_store_dir="${npm_config_cache}/pnpm-store"
fi
# As npx does: run dependency install scripts, and take a version as soon as
# it is published.
default pnpm_config_dangerously_allow_all_builds true
default pnpm_config_minimum_release_age 0
exec pnpm "${quiet[@]}" dlx "${pkgs[@]}" "$@"
