#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Guard what the published history says. A commit message states facts about
# the code; it never narrates the authoring session, names the tool that wrote
# it, or apologises. Every message in this repository is world-readable.
#
# WHAT IS REJECTED, as a quick reference -- the authoritative list is `checks`
# below, and reading it before writing a message is cheaper than a rejection:
#
#   * first person: i, i'm, i've, my, mine; we added/fixed/caught/found/
#     decided/realised/realized
#   * authoring process: sub-agent, agent session, scratchpad, worktree
#   * the tool as an actor, or a reviewing model: any assistant or model name
#   * session narration: this session, the session transcript, earlier turn,
#     compaction, context window
#   * internal shorthand: review seat, the operator, the reviewer said/asked/
#     caught, per the ruling, ruling <n>
#   * apology or self-criticism, and addressing an absent reader
#   * unfinished markers, and a subject over 72 characters
#   * private content, from scripts/dev/public-hygiene-patterns.sh: a private
#     project name, a home-directory or agent-configuration path, a
#     private-network address -- trailers included, except Co-Authored-By
#   * a tracker id or a reviewing model's name, anywhere in the message,
#     trailers included, on a commit made after the cutoff below
#
# RUN IT BEFORE YOU PUSH, and gate the push on its exit status with `&&`, not
# `;` -- a check whose verdict is not read is not a check:
#
#   bash scripts/dev/check-commit-message-hygiene.sh origin/<base>..HEAD \
#     && git push
set -euo pipefail

range="${1:-}"
if [[ -z "$range" ]]; then
  upstream="$(git rev-parse --abbrev-ref --symbolic-full-name '@{upstream}' 2>/dev/null || true)"
  if [[ -n "$upstream" ]]; then
    range="$upstream..HEAD"
  else
    range="origin/main..HEAD"
  fi
fi
# A single revision is not a range: rev-list walks its whole history back to the root. A range with an end
# that does not resolve lists no commits, which read as OK below. Both judge the wrong scope; both stop here.
# git's one-word range forms (<rev>^!, <rev>^@, <rev>^-[<n>]) are ranges too.
[[ "$range" == *..* || "$range" == *^! || "$range" == *^@ || "$range" == *^-* ]] ||
  { printf 'commit message hygiene: %s is not a range; pass <base>..HEAD, e.g. %s..HEAD\n' "$range" "$range" >&2; exit 2; }
git rev-list -n 1 "$range" >/dev/null 2>&1 ||
  { printf 'commit message hygiene: %s does not resolve; check both ends of the range\n' "$range" >&2; exit 2; }

# Each entry is <pattern>::<reason>, split on the first "::" so an alternation
# inside the pattern stays intact. Patterns are extended regular expressions
# matched case-insensitively against the message with trailers removed, so a
# Co-Authored-By line naming a model is not a hit.
checks=(
  "\\b(i|i'm|i've|my|mine)\\b::first person: state facts about the code, not about the author"
  "\\bwe (added|fixed|caught|found|decided|realised|realized)\\b::first person: describe the change, not the people who made it"
  "\\b(sub-?agent|agent session|scratchpad|worktree)\\b::authoring-process narration"
  "\\b(claude|codex|kimi|chatgpt|gpt|grok|copilot|muse|glm)\\b|\\breview models?\\b::names an AI tool or a reviewing model"
  "\\bcursor('s)? (suggest(ed|ion|s)?|ide)\\b::names the authoring tool as an actor"
  "\\b(this session|the session transcript|earlier turn|compaction|context window)\\b::session narration"
  "\\b(review seat|the operator|the reviewer (said|asked|caught)|per the ruling|ruling [0-9])\\b::internal process shorthand"
  "\\b(sorry|oops|apolog(y|ies|ise|ize)|my (mistake|bad|earlier) )::apology or self-criticism"
  "\\b(as (you|the user) (asked|requested)|as instructed)\\b::addresses a reader who is not there"
  "\\bTODO\\b::unfinished marker in published history"
)

# Matched with case: the editor is "Cursor", while a lowercase cursor is the
# pagination noun ("the next page cursor"). The lowercase forms that can only
# mean the editor ("cursor suggested", "cursor IDE") are in the list above.
case_sensitive_checks=(
  "\\bCursor\\b::names the authoring tool as an actor"
)

# shellcheck source=scripts/dev/public-hygiene-patterns.sh
source "$(dirname "${BASH_SOURCE[0]}")/public-hygiene-patterns.sh"

# Commits authored before this instant may cite a tracker id. Branches already
# in flight when the rule landed cannot rewrite what they pushed, and published
# history is never rewritten here. The AUTHOR date decides, not the committer
# date: a cherry-pick or rebase (the release/3.5.x backports) restamps the
# committer date and keeps the author date, so an old message carried across
# is still recognised as old. Set to the rule's landing plus 48 hours.
ticket_id_cutoff=1793145600 # 2026-10-28T00:00:00Z, in seconds since the epoch

failures=0
# Commits already reachable from origin/main were judged when they landed there
# and are published, so no fix can rewrite them; a merge carrying main into a
# branch brings them into the range. Skip them. With no origin/main ref, every
# commit in the range is checked. The ref is resolved to one commit here, so
# both walks below exclude the same history, and a walk that fails stops the
# check rather than reading as an empty, clean list.
published=()
main_oid="$(git rev-parse -q --verify 'refs/remotes/origin/main^{commit}' || true)"
if [[ -n "$main_oid" ]]; then
  published=(--not "$main_oid")
fi
commits="$(git rev-list --no-merges "$range" ${published[@]+"${published[@]}"})" ||
  { printf 'commit message hygiene: cannot list the commits in %s\n' "$range" >&2; exit 2; }
all_commits="$(git rev-list "$range" ${published[@]+"${published[@]}"})" ||
  { printf 'commit message hygiene: cannot list the commits in %s\n' "$range" >&2; exit 2; }
if [[ -z "$all_commits" ]]; then
  any="$(git rev-list -n 1 "$range")" ||
    { printf 'commit message hygiene: cannot list the commits in %s\n' "$range" >&2; exit 2; }
  [[ -n "$any" ]] || { printf 'Commit message hygiene OK: no commits in %s.\n' "$range"; exit 0; }
fi

while IFS= read -r sha; do
  [[ -n "$sha" ]] || continue
  # Drop trailer lines: they legitimately carry names and addresses. Drop the
  # I/O token and the lowercase "(i)" info marker too, or each reads as the
  # first-person pronoun ("(I)" in capitals stays the pronoun) -- and
  # neutralise short command flags for the same reason: a word boundary falls
  # between the dash and the letter, so a short flag reads as the pronoun.
  # Found by this guard rejecting a message that quoted its own remediation
  # advice. The pattern spells the boundary out as a character class rather
  # than using `\b`, which BSD sed accepts and silently ignores -- so the `\b`
  # form passes on Linux CI and does nothing on a macOS working copy.
  body="$(git log -1 --format='%B' "$sha" |
    sed -E '/^[A-Za-z-]+-[Bb]y:[[:space:]]/d; /^(Signed-off-by|Refs|Fixes|Closes|Reviewed-on):[[:space:]]/d' |
    sed -E 's#I/O#IO#g; s/\(i\)/(info)/g; s/ -([a-zA-Z])([^[:alnum:]]|$)/ shortflag\1\2/g')"

  # The forge appends " (#123)" when it squashes, so the ceiling governs what
  # the author wrote.
  subject="$(git log -1 --format='%s' "$sha" | sed -E 's/ \(#[0-9]+\)$//')"
  if (( ${#subject} > 72 )); then
    printf 'FAIL %s: subject is %d characters, ceiling is 72\n' "${sha:0:8}" "${#subject}" >&2
    failures=$((failures + 1))
  fi

  for check in "${checks[@]}"; do
    pattern="${check%%::*}"
    reason="${check#*::}"
    if match="$(printf '%s\n' "$body" | grep -E -i -n -m 1 "$pattern" || true)"; [[ -n "$match" ]]; then
      printf 'FAIL %s: %s -- %s\n' "${sha:0:8}" "$reason" "$match" >&2
      failures=$((failures + 1))
    fi
  done
  for check in "${case_sensitive_checks[@]}"; do
    pattern="${check%%::*}"
    reason="${check#*::}"
    if match="$(printf '%s\n' "$body" | grep -E -n -m 1 "$pattern" || true)"; [[ -n "$match" ]]; then
      printf 'FAIL %s: %s -- %s\n' "${sha:0:8}" "$reason" "$match" >&2
      failures=$((failures + 1))
    fi
  done

done <<<"$commits"

# Private content, tracker ids and reviewing models, in every commit of the
# range not already on origin/main, merges too, and in every line of the
# message: a trailer or a merge subject leaks as easily as the body.
while IFS= read -r sha; do
  [[ -n "$sha" ]] || continue
  full="$(git log -1 --format='%B' "$sha")"
  for check in "${private_content_checks[@]}"; do
    id="${check%%::*}"
    rest="${check#*::}"
    flags="${rest%%::*}"
    rest="${rest#*::}"
    regex="${rest%%::*}"
    reason="${rest#*::}"
    case_flag=()
    [[ "$flags" == i ]] && case_flag=(-i)
    if match="$(printf '%s\n' "$full" | grep -E ${case_flag[@]+"${case_flag[@]}"} -n -m 1 -e "$regex" || true)"; [[ -n "$match" ]]; then
      printf 'FAIL %s: %s (%s) -- %s\n' "${sha:0:8}" "$reason" "$id" "$match" >&2
      failures=$((failures + 1))
    fi
  done
  if (( $(git log -1 --format='%at' "$sha") >= ticket_id_cutoff )); then
    if match="$(printf '%s\n' "$full" | sed -E "s/$ac_id_regex//g" | grep -E -n -m 1 -e "$ticket_id_regex" || true)"; [[ -n "$match" ]]; then
      printf 'FAIL %s: cites a tracker id; describe the change instead -- %s\n' "${sha:0:8}" "$match" >&2
      failures=$((failures + 1))
    fi
    # Co-Authored-By and the authoring footer name the authoring tool.
    if match="$(printf '%s\n' "$full" | grep -E -v -i -e '^co-authored-by:' -e "$authoring_footer_regex" | grep -E -i -m 1 -e "$reviewer_regex" || true)"; [[ -n "$match" ]]; then
      printf 'FAIL %s: names a reviewing model -- %s\n' "${sha:0:8}" "$match" >&2
      failures=$((failures + 1))
    fi
  fi
done <<<"$all_commits"

if (( failures > 0 )); then
  printf '\nCommit message hygiene failed with %d issue(s) in %s.\n' "$failures" "$range" >&2
  printf 'State what the code does; put evidence and reasoning in the pull request\n' >&2
  printf 'body instead.\n\n' >&2
  printf 'NOT YET PUSHED: git commit --amend, or git rebase -i for an older commit.\n' >&2
  printf 'ALREADY PUSHED: rewriting a published ref is guarded here, so branch fresh\n' >&2
  printf 'from the last clean commit, replay the change with a compliant message, and\n' >&2
  printf 'open a new pull request. Run this check again over the whole new range.\n' >&2
  exit 1
fi

printf 'Commit message hygiene OK: %d commit(s) in %s.\n' "$(printf '%s\n' "$all_commits" | grep -c . || true)" "$range"
