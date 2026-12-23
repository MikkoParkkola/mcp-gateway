#!/bin/bash
# Throwaway probe: route E prototype (never merged). npx as a throwaway pnpm
# project: package.json + pnpm-workspace.yaml allowing every build script, a
# project .npmrc carrying the npm_config_* scoped registries and cafile, then
# `pnpm add` and exec of the package's program. Forms: npx <pkg> [args],
# npx -p <pkg>... <cmd> [args]. stdout stays the program's own.
set -euo pipefail
die() { echo "npx: $*" >&2; exit 64; }
pkgs=()
while (($#)); do
  case "$1" in
    -y | --yes | -q | --quiet) shift ;;
    -p | --package) pkgs+=("$2"); shift 2 ;;
    --package=*) pkgs+=("${1#--package=}"); shift ;;
    -*) die "unsupported option '$1'" ;;
    *) break ;;
  esac
done
(($#)) || die "no package or command given"
if ((${#pkgs[@]} == 0)); then pkgs=("$1"); cmd=""; shift; else cmd="$1"; shift; fi
root="${npm_config_cache:-${HOME}/.cache/npx-e}"
mkdir -p "${root}"
proj="$(mktemp -d "${root%/}/run.XXXXXX")"
printf '{"name":"npx-run","private":true}\n' > "${proj}/package.json"
printf 'dangerouslyAllowAllBuilds: true\n' > "${proj}/pnpm-workspace.yaml"
: > "${proj}/.npmrc"
while IFS= read -r -d '' kv; do
  key="${kv%%=*}"
  case "${key,,}" in
    npm_config_@*:registry) printf '%s=%s\n' "${key:11}" "${kv#*=}" >> "${proj}/.npmrc" ;;
    npm_config_cafile) printf 'cafile=%s\n' "${kv#*=}" >> "${proj}/.npmrc" ;;
  esac
done < "/proc/$$/environ"
export pnpm_config_store_dir="${root%/}/pnpm-store" pnpm_config_cache_dir="${root%/}/pnpm-cache"
(cd "${proj}" && { pnpm add -w "${pkgs[@]}" >&2 || { echo "npx-e: retrying without -w" >&2; pnpm add "${pkgs[@]}" >&2; }; })
if [ -z "${cmd}" ]; then
  # The program npx would pick: the only bin, else the one named after the package.
  name="$(node -p 'Object.keys(require(process.argv[1]).dependencies)[0]' "${proj}/package.json")"
  cmd="$(node -e '
    const m = require(process.argv[1] + "/node_modules/" + process.argv[2] + "/package.json");
    const b = typeof m.bin === "string" ? { [m.name.split("/").pop()]: m.bin } : (m.bin || {});
    const k = Object.keys(b);
    console.log(k.length === 1 ? k[0] : (b[m.name.split("/").pop()] ? m.name.split("/").pop() : ""));
  ' "${proj}" "${name}")"
  [ -n "${cmd}" ] || die "cannot tell which program of ${name} to run"
fi
exec "${proj}/node_modules/.bin/${cmd}" "$@"
