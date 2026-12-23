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

# Relative package paths are the caller's: resolve them before leaving its folder.
for i in "${!specs[@]}"; do
  case "${specs[i]}" in
    ./* | ../*) specs[i]="${PWD}/${specs[i]}" ;;
    file:./* | file:../*) specs[i]="file:${PWD}/${specs[i]#file:}" ;;
  esac
done

# npm reads npm_config_* settings from the environment; pnpm 12 does not. Read
# from the environment as received (npm_config_@scope:registry is no shell
# variable); values are never printed. A pnpm_config_* spelling wins.
#  - registry, host tokens, proxies, strict-ssl, offline: proven through the
#    environment, so passed as pnpm_config_* and never written to disk;
#  - scoped registries and cafile: pnpm reads them only from an .npmrc, so they
#    go into the project's, which holds no secret and is deleted after install;
#  - anything else that decides where packages come from or what may run, and
#    that pnpm does not honour: refused by name. Other names: one warning.
envs=() rc=() warned=() pnpm_set=" " ignore_scripts=""
entries=()
while IFS= read -r -d '' kv; do entries+=("${kv}"); done < "/proc/$$/environ"
norm() { local s="${1,,}"; [[ ${s} == //* || ${s} == @* ]] || s="${s//_/-}"; printf '%s' "${s}"; }
for kv in "${entries[@]}"; do
  key="${kv%%=*}"
  if [[ ${key,,} == pnpm_config_* ]]; then pnpm_set+="$(norm "${key:12}") "; fi
done
for kv in "${entries[@]}"; do
  key="${kv%%=*}" value="${kv#*=}"
  if [[ ${key,,} == *_config_ignore_scripts && ${key,,} =~ ^p?npm_config_ ]]; then
    [[ ${value,,} == true || ${value} == 1 ]] && ignore_scripts=1
  fi
  [[ ${key,,} == npm_config_* ]] || continue
  name="$(norm "${key:11}")"
  [[ ${pnpm_set} == *" ${name} "* ]] && continue
  [[ ${key}${value} != *[$'\r\n']* ]] || die "npm setting '${name}' holds a line break"
  case "${name}" in
    cache | loglevel | ignore-scripts) ;;
    registry | https-proxy | proxy | strict-ssl | offline | prefer-offline) envs+=("pnpm_config_${name//-/_}=${value}") ;;
    //*:_authtoken) envs+=("${key}=${value}") ;;
    @*:registry | cafile)
      [[ ${value} != *"\${"* ]] || die "npm setting '${name}' holds \${, which an .npmrc would expand"
      rc+=("${name}=${value}") ;;
    allow-git | //* | ca | cert | key | certfile | keyfile | userconfig | globalconfig | noproxy | no-proxy | always-auth | _auth | @*)
      die "npm setting '${name}' (from ${key}) is not carried over to pnpm; unset it or use a .npmrc" ;;
    *) warned+=("${key}") ;;
  esac
done
for key in "${warned[@]}"; do echo "npx: npm setting ${key} has no effect under pnpm" >&2; done

# One fresh project per start, on container-local storage, named after this
# process: the shim execs the program, so the pid stays the backend's. The
# store and cache stay under the gateway's per-backend npm_config_cache, so its
# cache repair clears them. A read-only /tmp (the Helm chart's root filesystem)
# falls back to HOME, which the image and the chart keep writable.
if [ -n "${npm_config_cache:-}" ]; then
  envs+=("pnpm_config_store_dir=${npm_config_cache}/pnpm-store" "pnpm_config_cache_dir=${npm_config_cache}/pnpm-cache")
fi
umask 077
runs=""
for runs in "${TMPDIR:-/tmp}/npx-${UID}" "${HOME}/.cache/npx-run"; do
  mkdir -p "${runs}" 2> /dev/null && [ -w "${runs}" ] && break
  runs=""
done
[ -n "${runs}" ] || die "no writable folder for the npx project (tried ${TMPDIR:-/tmp} and HOME)"
[ ! -L "${runs}" ] && [ -O "${runs}" ] || die "${runs} is a symlink or not owned by uid ${UID}"
chmod 700 "${runs}"
for old in "${runs}"/*; do
  pid="${old##*/}"
  [[ ${pid} =~ ^[0-9]+$ ]] || continue
  if [ "${pid}" = "$$" ] || [ ! -d "/proc/${pid}" ]; then rm -rf "${old}"; fi
done
proj="${runs}/$$"
mkdir "${proj}"
# The .npmrc holds no secret by design; it is still removed once the install
# ends, on every path, since nothing reads it afterwards.
trap 'rm -f "${proj}/.npmrc"' EXIT
printf '%s\n' '{"name":"npx-run","private":true}' > "${proj}/package.json"
yaml=('managePackageManagerVersions: false' 'updateNotifier: false')
# npx takes a version as soon as it is published; a user who sets pnpm's
# minimum release age (a protection against fresh, unvetted releases) keeps it.
[[ ${pnpm_set} == *" minimum-release-age "* ]] || yaml+=('minimumReleaseAge: 0')
scripts=()
if [ -n "${ignore_scripts}" ]; then scripts=(--ignore-scripts); else yaml+=('dangerouslyAllowAllBuilds: true'); fi
printf '%s\n' "${yaml[@]}" > "${proj}/pnpm-workspace.yaml"
printf '%s\n' "${rc[@]}" > "${proj}/.npmrc"
(cd "${proj}" && env "${envs[@]}" pnpm "${quiet[@]}" add -w "${scripts[@]}" -- "${specs[@]}" >&2)
rm -f "${proj}/.npmrc"
trap - EXIT

bin="${proj}/node_modules/.bin"
if [ -n "${cmd}" ]; then
  # The shell keeps this pid while the command's children run under it.
  PATH="${bin}:${PATH}" exec sh -c "${cmd}"
fi
if [ -z "${prog}" ]; then
  # Without -p, the program npx picks: the package's only bin (several names
  # for one file count as one), else the bin named after the package.
  prog="$(node -e '
    const fs = require("fs"), path = require("path");
    const deps = Object.keys(JSON.parse(fs.readFileSync(path.join(process.argv[1], "package.json"))).dependencies || {});
    const m = JSON.parse(fs.readFileSync(path.join(process.argv[1], "node_modules", deps[0], "package.json")));
    const own = m.name.split("/").pop();
    const bins = typeof m.bin === "string" ? { [own]: m.bin } : (m.bin || {});
    const files = new Set(Object.values(bins).map((f) => path.normalize(f)));
    console.log(bins[own] ? own : files.size === 1 ? Object.keys(bins)[0] : "");
  ' "${proj}")"
  [ -n "${prog}" ] || die "cannot tell which program of ${specs[0]} to run; name it with -p"
fi
[ -x "${bin}/${prog}" ] || die "the installed packages have no program '${prog}'"
exec "${bin}/${prog}" "$@"
