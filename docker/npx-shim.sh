#!/bin/bash
# npx for an image that ships no npm: runs the package with `pnpm dlx`.
# Supported: -y/--yes, -q/--quiet, -p/--package, -c, and `npx <pkg> [args]`.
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
# Like npx: a project's own installed bin wins over a download.
if ((${#pkgs[@]} == 0)) && [[ $1 != */* ]] && [ -x "node_modules/.bin/$1" ]; then exec "node_modules/.bin/$1" "${@:2}"; fi
# The gateway gives each npx backend its own npm_config_cache; keep pnpm in it.
if [ -n "${npm_config_cache:-}" ]; then
  export pnpm_config_cache_dir="${pnpm_config_cache_dir:-${npm_config_cache}/pnpm-cache}"
  export pnpm_config_store_dir="${pnpm_config_store_dir:-${npm_config_cache}/pnpm-store}"
fi
exec pnpm "${quiet[@]}" dlx "${pkgs[@]}" "$@"
