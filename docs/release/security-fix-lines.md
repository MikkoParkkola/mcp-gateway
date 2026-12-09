# Security fixes: which release lines need one

A private security advisory is fixed on every live release line its affected
versions reach, not only on `main`. `main` is not the 4.0 line.

`release-lines.tsv` maps versions to lines: `release/3.5.x` and
`docs/ranking-1-release-line` (4.0 pre-releases and 4.0.x) are listed there.
`main` covers the version in its `Cargo.toml` and up, read at run time. That
version is the next unreleased one, so `main` is also listed whenever the line
holding it is: a draft range ends below it while `main` still has the flaw.

## The check

```sh
python3 scripts/release/advisory_lines.py            # every draft advisory
python3 scripts/release/advisory_lines.py GHSA-…     # named advisories
```

It needs the owner's `gh` token, since draft advisories are private. It prints
one row per advisory and affected line, `<advisory id>  <line>  fix|MISSING`,
and nothing else from the advisory. A line counts as fixed when the advisory's
private fork has a merged or open pull request into that line.

| Exit | Meaning |
|---|---|
| 0 | Every affected line has a fix. |
| 1 | A line is MISSING. Do not publish. |
| 2 | A range could not be read, or matches no live line, or `gh` failed. Fix the advisory's ranges first. |

Run it locally only, never in CI: a public log would show private advisory IDs.

## When

1. **When a fix starts.** Run the check, and open one fix pull request in the
   advisory's private fork per line it lists.
2. **Before publishing.** Run it again. Publish only on exit 0.
3. **At publication.** Request a CVE ID for the advisory (GitHub assigns one as
   a CNA) covering every affected line. Scanners and patch tooling key on CVE
   IDs; an advisory without one is missed.

When a release line starts or ends, update `release-lines.tsv` and add a case
for it to `scripts/release/test_advisory_lines.py`.
