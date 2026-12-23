#!/bin/bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# npx for the -full image, which ships no npm. Each start installs the package
# into a throwaway pnpm project, so every dependency's install script runs as it
# does under npx, then execs the package's program in this process (its pid is
# the backend's). Supported: -y/--yes, -q/--quiet, -p/--package (repeatable),
# -c '<command>' with -p, and `npx <pkg> [args]`; anything else fails loudly.
set -euo pipefail
die() { echo "npx: $*; this image runs npx through pnpm (see docs/DEPLOYMENT.md)" >&2; exit 64; }
specs=() quiet=() cmd="" prog=""
while (($#)); do
  case "$1" in
    -y | --yes) shift ;;
    -q | --quiet) quiet=(--silent); shift ;;
    -p | --package) (($# >= 2)) || die "$1 needs a package"; specs+=("$2"); shift 2 ;;
    --package=*) specs+=("${1#--package=}"); shift ;;
    -c) (($# >= 2)) || die "-c needs a command"; cmd="$2"; shift 2 ;;
    --) shift; break ;;
    -*) die "unsupported option '$1'" ;;
    *) break ;;
  esac
done
if [ -n "${cmd}" ]; then
  (($# == 0)) || die "-c takes no further arguments"
  ((${#specs[@]})) || die "-c needs -p/--package naming what to install"
elif ((${#specs[@]})); then
  (($#)) || die "-p needs the command to run"
  prog="$1"; shift
else
  (($#)) || die "no package or command given"
  # Like npx, a bin installed in the project wins over a download: the working
  # directory's node_modules/.bin, then each parent folder's, up to the root.
  if [[ $1 != */* ]]; then
    dir="${PWD}"
    while :; do
      if [ -x "${dir%/}/node_modules/.bin/$1" ]; then exec "${dir%/}/node_modules/.bin/$1" "${@:2}"; fi
      [ -n "${dir}" ] && [ "${dir}" != / ] || break
      dir="${dir%/*}"
    done
  fi
  specs=("$1"); shift
fi

# npm reads npm_config_* settings from the environment; pnpm 12 does not, and
# ignores several in its own spelling too. The ones that decide where packages
# come from go into the project's .npmrc, which pnpm reads. Read from the
# environment as received: npm_config_@scope:registry is no shell variable.
# Values are never printed. A pnpm_config_* spelling of the same setting wins.
rc=() warned=() pnpm_set=" "
entries=()
while IFS= read -r -d '' kv; do entries+=("${kv}"); done < "/proc/$$/environ"
norm() { local s="${1,,}"; [[ ${s} == //* || ${s} == @* ]] || s="${s//_/-}"; printf '%s' "${s}"; }
for kv in "${entries[@]}"; do
  key="${kv%%=*}"
  if [[ ${key,,} == pnpm_config_* ]]; then pnpm_set+="$(norm "${key:12}") "; fi
done
for kv in "${entries[@]}"; do
  key="${kv%%=*}" value="${kv#*=}"
  [[ ${key,,} == npm_config_* ]] || continue
  name="$(norm "${key:11}")"
  [[ ${pnpm_set} == *" ${name} "* ]] && continue
  case "${name}" in
    cache | loglevel) continue ;;
    registry | @*:registry | //*:_authtoken | cafile | https-proxy | proxy | strict-ssl | offline | prefer-offline) ;;
    allow-git | //* | ca | cert | key | certfile | keyfile | userconfig | globalconfig | noproxy | no-proxy | always-auth | _auth | @*)
      die "npm setting '${name}' (from ${key%%=*}) is not carried over to pnpm; unset it or use a .npmrc" ;;
    *) warned+=("${key}"); continue ;;
  esac
  [[ ${value} != *$'\n'* ]] || die "npm setting '${name}' holds a line break"
  # A token key keeps its case; //host/:_authToken is how npmrc spells it.
  [[ ${name} == //*:_authtoken ]] && name="${name%:_authtoken}:_authToken"
  rc+=("${name}=${value}")
done
for key in "${warned[@]}"; do echo "npx: npm setting ${key} has no effect under pnpm" >&2; done

# One fresh project per start, named <hostname>-<pid namespace>-<pid>. The
# gateway gives each backend its own npm_config_cache; the store and cache sit
# beside the projects there, so its cache repair clears all of them. A leftover
# is removed only when it is ours (hostname and pid namespace) and its pid is
# gone: replicas sharing a data dir never touch each other's.
base="${npm_config_cache:-${HOME}/.cache/npx}"
if [ -n "${npm_config_cache:-}" ]; then
  export pnpm_config_store_dir="${base}/pnpm-store" pnpm_config_cache_dir="${base}/pnpm-cache"
fi
host="$(cat /proc/sys/kernel/hostname)"
ns="$(readlink /proc/self/ns/pid)"; ns="${ns//[^0-9]/}"
umask 077
mkdir -p "${base}/run"
for old in "${base}/run/${host}-${ns}-"*; do
  [ -d "${old}" ] || continue
  pid="${old##*-}"
  if [ "${pid}" = "$$" ] || [ ! -d "/proc/${pid}" ]; then rm -rf "${old}"; fi
done
proj="${base}/run/${host}-${ns}-$$"
mkdir "${proj}"
# The .npmrc can hold a token and the folder can outlive the container: it is
# removed as soon as the install ends, on every path.
trap 'rm -f "${proj}/.npmrc"' EXIT
printf '%s\n' '{"name":"npx-run","private":true}' > "${proj}/package.json"
printf '%s\n' 'dangerouslyAllowAllBuilds: true' 'minimumReleaseAge: 0' \
  'managePackageManagerVersions: false' 'updateNotifier: false' > "${proj}/pnpm-workspace.yaml"
printf '%s\n' "${rc[@]}" > "${proj}/.npmrc"
(cd "${proj}" && pnpm "${quiet[@]}" add -w "${specs[@]}" >&2)
rm -f "${proj}/.npmrc"
trap - EXIT

bin="${proj}/node_modules/.bin"
if [ -n "${cmd}" ]; then
  PATH="${bin}:${PATH}" exec sh -c "${cmd}"
fi
if [ -z "${prog}" ]; then
  # The program npx picks: the package's only bin, else the one named after it.
  prog="$(node -e '
    const fs = require("fs"), path = require("path");
    const deps = Object.keys(JSON.parse(fs.readFileSync(path.join(process.argv[1], "package.json"))).dependencies || {});
    const m = JSON.parse(fs.readFileSync(path.join(process.argv[1], "node_modules", deps[0], "package.json")));
    const own = m.name.split("/").pop();
    const bins = typeof m.bin === "string" ? [own] : Object.keys(m.bin || {});
    console.log(bins.length === 1 ? bins[0] : bins.includes(own) ? own : "");
  ' "${proj}")"
  [ -n "${prog}" ] || die "cannot tell which program of ${specs[0]} to run; name it with -p"
fi
[ -x "${bin}/${prog}" ] || die "the installed packages have no program '${prog}'"
exec "${bin}/${prog}" "$@"
