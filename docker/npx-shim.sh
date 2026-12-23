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
# npm reads npm_config_* settings from the environment and pnpm 12 does not
# (a registry set that way would be skipped for registry.npmjs.org). Each is
# carried over as pnpm_config_*, unless a pnpm spelling is set, which wins.
# Read from the environment as this process received it: a name such as
# npm_config_@scope:registry is no shell variable. Passed through `env`, never
# eval'd or printed. The cache settings are the gateway's and stay as set above.
declare -A pnpm_named=()
entries=()
while IFS= read -r -d '' kv; do entries+=("${kv}"); done < "/proc/$$/environ"
for kv in "${entries[@]}"; do
  key="${kv%%=*}"
  if [[ ${key,,} == pnpm_config_* ]]; then pnpm_named["${key:12}"]=1; pnpm_named["${key,,}"]=1; fi
done
mapped=()
for kv in "${entries[@]}"; do
  key="${kv%%=*}"
  [[ ${key,,} == npm_config_* ]] || continue
  name="${key:11}"
  [[ ${key} == NPM_CONFIG_* ]] && name="${name,,}"
  case "${name,,}" in cache | cache_dir | store_dir) continue ;; esac
  [ -n "${pnpm_named[${name}]+x}" ] || [ -n "${pnpm_named[pnpm_config_${name,,}]+x}" ] && continue
  mapped+=("pnpm_config_${name}=${kv#*=}")
done
exec env "${mapped[@]}" pnpm "${quiet[@]}" dlx "${pkgs[@]}" "$@"
