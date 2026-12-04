// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Loading env files into an [`EnvOverlay`], and finding where a key was assigned.

use super::{
    EnvOverlay, Error, Path, PathBuf, Result, line_number_of, substitution_naming_defined_key,
};

impl EnvOverlay {
    /// Overlay for already-resolved paths.
    ///
    /// Unreadable or malformed files are warned about and skipped, matching the
    /// tolerance the process-mutating loader had.
    #[must_use]
    pub fn from_paths(paths: &[PathBuf]) -> Self {
        let mut overlay = Self::default();
        for path in paths {
            overlay.apply_file_tolerant(path);
        }
        // No load follows to read the bytes, so none are kept.
        overlay.drop_source_texts();
        overlay
    }

    /// As [`EnvOverlay::from_paths`], but a malformed file is an error.
    ///
    /// The diagnostic is rebuilt rather than forwarded: `dotenvy`'s own
    /// `Display` echoes the offending line, which would put a secret into a log
    /// line written because a secret was mistyped.
    pub fn from_paths_checked(paths: &[PathBuf]) -> Result<Self> {
        let mut overlay = Self::default();
        for path in paths {
            overlay.apply_file(path)?;
        }
        Ok(overlay)
    }

    /// Applies one env file, warning rather than failing on malformed content.
    pub(crate) fn apply_file_tolerant(&mut self, path: &Path) {
        if let Err(error) = self.apply_file(path) {
            tracing::warn!("Failed to load env file {}: {error}", path.display());
        }
    }

    /// Applies one env file. A missing file is not an error — the old loader
    /// skipped it silently and configs rely on that for optional files.
    pub(crate) fn apply_file(&mut self, path: &Path) -> Result<()> {
        // `try_exists`, not `exists`: a lookup that fails (a link loop, a
        // denied directory) is not absence. Treating it as absence would let a
        // reload succeed and drop every value the file supplied (#1286).
        match path.try_exists() {
            Ok(true) => {}
            Ok(false) => {
                tracing::debug!("Env file not found (skipped): {}", path.display());
                self.absent.push(path.to_path_buf());
                return Ok(());
            }
            Err(e) => {
                return Err(Error::Config(format!(
                    "Cannot read env file {}: {e}",
                    path.display()
                )));
            }
        }
        // The mode check and the read share one handle (CONFIG.2). A refusal
        // is fatal on the serving loaders and a WARN on the tolerant ones,
        // which route through `apply_file_tolerant`.
        let text = super::super::secret_file::read_secret_file(
            path,
            super::super::secret_file::SecretFile::EnvFile,
        )?;
        let iter = dotenvy::from_read_iter(std::io::Cursor::new(text.expose_str().as_bytes()));
        for entry in iter {
            let (key, value) =
                entry.map_err(|e| Self::describe(path, &e, Some(text.expose_str())))?;
            self.insert(key, value);
        }
        // The owner itself moves in, with its keyed digest; nothing is copied.
        self.sources.push(super::EnvSource {
            path: path.to_path_buf(),
            digest: super::keyed_digest(text.expose_str().as_bytes()),
            text: Some(text),
        });
        // Debug: a failed reload is retried every poll and would repeat this
        // line; startup logs the resolved list once at INFO instead.
        tracing::debug!("Loaded env file: {}", path.display());
        Ok(())
    }

    /// Where `key` is first assigned, in application order: the env file and
    /// the 1-based line, read from the bytes the overlay was parsed from.
    pub(crate) fn assignment_of(&self, key: &str) -> Option<(PathBuf, usize)> {
        self.sources.iter().find_map(|source| {
            // ponytail: one assignment per line; a quoted value spanning lines
            // that itself starts `KEY=` would be named instead of its owner.
            source.text().lines().enumerate().find_map(|(n, line)| {
                let line = line.trim_start();
                let line = line.strip_prefix("export ").map_or(line, str::trim_start);
                let (name, _) = line.split_once('=')?;
                (name.trim() == key).then(|| (source.path.clone(), n + 1))
            })
        })
    }

    /// The first env file whose own bytes substitute a key these same files
    /// define, with the key named.
    ///
    /// Scans the buffers the parser consumed, never the paths again.
    #[must_use]
    pub(crate) fn substitution_naming_owned_key(&self) -> Option<(PathBuf, String)> {
        self.sources.iter().find_map(|source| {
            substitution_naming_defined_key(source.text(), &self.owned)
                .map(|key| (source.path.clone(), key))
        })
    }

    fn insert(&mut self, key: String, value: String) {
        self.owned.insert(key.clone());
        // Wrapped at once: the parsed value's own buffer becomes the owner.
        self.vars
            .insert(key, crate::wiped_bytes::WipedText::from(value));
    }

    /// File, line and category — never the line's content.
    ///
    /// The line number is derived from the parser's own buffer rather than read
    /// off the error: `dotenvy`'s `LineParse` carries a byte offset *within* the
    /// offending line, and reporting that as the line number named line 6 of a
    /// two-line file.
    fn describe(path: &Path, error: &dotenvy::Error, text: Option<&str>) -> Error {
        let where_ = path.display();
        match error {
            dotenvy::Error::LineParse(line, _) => {
                match text.and_then(|text| line_number_of(text, line)) {
                    Some(number) => Error::Config(format!(
                        "Failed to parse env file {where_} line {number}: the line is not a \
                         KEY=value assignment. The offending text is withheld because env files \
                         carry secrets."
                    )),
                    None => Error::Config(format!(
                        "Failed to parse env file {where_}: a line is not a KEY=value assignment. \
                         The offending text is withheld because env files carry secrets."
                    )),
                }
            }
            dotenvy::Error::Io(io) => {
                Error::Config(format!("Cannot read env file {where_}: {}", io.kind()))
            }
            _ => Error::Config(format!("Cannot load env file {where_}: malformed content.")),
        }
    }
}

/// The first `${K}` or `$K` in `value` that the parser would expand and that
/// names a key in `defined`.
///
/// `value` is one whole logical line's value: where the line ends is the
/// caller's business, decided as `dotenvy`'s reader decides it.
///
/// One walk, because quoting decides three things at once: a single-quoted
/// region is inert, a double-quoted region is not, and a trailing comment only
/// begins outside both. Judging a value inert because it *starts* with a quote
/// misses `K='literal'$OTHER`, which the parser expands — measured against
/// `dotenvy` rather than assumed.
pub(super) fn first_expanded_substitution(
    value: &str,
    defined: &std::collections::BTreeSet<String>,
) -> Option<String> {
    // Walked by byte offset over `value` itself: the value is a secret, so it
    // is never copied into a buffer of its own (a `Vec<char>` would be one).
    let at = |i: usize| value.get(i..).and_then(|rest| rest.chars().next());
    let mut i = 0;
    let mut single = false;
    let mut double = false;
    while let Some(c) = at(i) {
        let next = i + c.len_utf8();
        if single {
            if c == '\'' {
                single = false;
            }
            i = next;
            continue;
        }
        match c {
            '\\' => {
                i = next + at(next).map_or(0, char::len_utf8);
                continue;
            }
            // Inside double quotes an apostrophe is literal (dotenvy 0.15.7
            // `parse.rs:218-224`), so it opens no single-quoted region there.
            '\'' if !double => {
                single = true;
                i = next;
                continue;
            }
            '"' => {
                double = !double;
                i = next;
                continue;
            }
            ' ' | '\t' if !double && at(next) == Some('#') => return None,
            '$' => {}
            _ => {
                i = next;
                continue;
            }
        }
        let mut j = next;
        // A braced name runs to the closing brace, whatever it contains:
        // `dotenvy` accepts a `.` in a key and expands `${BASE.URL}` as the
        // whole dotted name. Stopping at the first non-word character would
        // look for `BASE` and find nothing.
        let braced = at(j) == Some('{');
        if braced {
            j += 1;
        }
        let start = j;
        // An unbraced name is alphanumeric only. `dotenvy` ends it at the
        // first other character, so `$A_B` expands `A` and leaves `_B`
        // literal. Accepting `_` here would both miss that expansion and
        // refuse a reload over `$A_B` when `A_B` is the key that happens to be
        // defined — measured against `dotenvy`, not assumed.
        while let Some(c) = at(j).filter(|c| {
            if braced {
                *c != '}'
            } else {
                c.is_alphanumeric()
            }
        }) {
            j += c.len_utf8();
        }
        // A name, not a value: the identifier the reference spells.
        let name = &value[start..j];
        if !name.is_empty() && defined.contains(name) {
            return Some(name.to_owned());
        }
        // `dotenvy` ends an unbraced name by taking the character after it as
        // plain text (0.15.7 `parse.rs`, `parse_value`, substitution mode), so
        // a backslash, quote or space there escapes, opens or ends nothing:
        // `$X\${K}` still expands `K`. Only a `$` there starts another
        // reference.
        i = match at(j) {
            Some(c) if false && !braced && c != '$' => j + c.len_utf8(),
            _ => j.max(next),
        };
    }
    None
}

#[cfg(tp3)]
#[cfg(test)]
#[path = "digest_tests.rs"]
mod digest_tests;
