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
        let source = text.expose_str();
        let start = std::rc::Rc::new(std::cell::Cell::new(None));
        let feed = LineFeed {
            rest: source.as_bytes(),
            left_in_line: 0,
            begun: 0,
            start: std::rc::Rc::clone(&start),
        };
        for entry in dotenvy::from_read_iter(feed) {
            let (key, value) = entry.map_err(|e| Self::describe(path, &e, Some(source)))?;
            // Taken, so the next entry's lines start counting afresh.
            if let Some(line) = start.take() {
                self.assigned_at
                    .entry(key.clone())
                    .or_insert_with(|| (path.to_path_buf(), line));
            }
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
    /// the 1-based line dotenvy began the assignment on.
    pub(crate) fn assignment_of(&self, key: &str) -> Option<(PathBuf, usize)> {
        self.assigned_at.get(key).cloned()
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

/// An env file's bytes handed to dotenvy one physical line per read (or the
/// part of one that fits its buffer), noting the first line since the last
/// entry that dotenvy does not skip.
///
/// dotenvy reads through a `BufReader` that refills only when empty
/// (`dotenvy` 0.15.7 `iter.rs:15-21`, `:135`), so it never holds more than the
/// line it is reading: every line handed over between two entries belongs to
/// the second. dotenvy skips a line that is blank or whose first non-blank
/// character is `#` (`iter.rs:146`), one physical line at a time and only
/// between entries, so the first line it does not skip is where the entry
/// begins.
struct LineFeed<'a> {
    rest: &'a [u8],
    /// Bytes of the current physical line not yet handed over; 0 at a line start.
    left_in_line: usize,
    /// Physical lines begun so far.
    begun: usize,
    /// The first line dotenvy does not skip since the caller last took it.
    start: std::rc::Rc<std::cell::Cell<Option<usize>>>,
}

impl std::io::Read for LineFeed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.left_in_line == 0 && !self.rest.is_empty() {
            let len = self
                .rest
                .iter()
                .position(|&b| b == b'\n')
                .map_or(self.rest.len(), |at| at + 1);
            self.begun += 1;
            // Whole lines of a UTF-8 text are UTF-8.
            let skipped = std::str::from_utf8(&self.rest[..len])
                .map(str::trim_start)
                .is_ok_and(|line| line.is_empty() || line.starts_with('#'));
            if !skipped && self.start.get().is_none() {
                self.start.set(Some(self.begun));
            }
            self.left_in_line = len;
        }
        let n = self.left_in_line.min(buf.len());
        buf[..n].copy_from_slice(&self.rest[..n]);
        self.rest = &self.rest[n..];
        self.left_in_line -= n;
        Ok(n)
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
            Some(c) if !braced && c != '$' => j + c.len_utf8(),
            _ => j.max(next),
        };
    }
    None
}

/// The quote a logical line is inside, as `dotenvy`'s line reader sees it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Quote {
    None,
    Single,
    Double,
}

/// What one physical line does to the logical line it belongs to.
enum Reading {
    /// The logical line ends with this physical line.
    Ends,
    /// A quote is still open, so the next physical line joins this one.
    Continues(Quote),
    /// A comment starts at this byte offset; the rest of the line is dropped.
    CommentAt(usize),
}

/// Reads one physical line, entered inside `quote`, by the rules of
/// `dotenvy` 0.15.7's line reader (MIT license, `src/iter.rs`).
///
/// Outside quotes, each whitespace character after other text flips a "just
/// saw whitespace" flag, and `#` starts a comment only while it is set: after
/// one or three spaces, not after two. A backslash takes the next character,
/// inside a quote or out.
fn read_physical(line: &str, entered: Quote) -> Reading {
    let mut quote = entered;
    let mut escaped = false;
    let mut after_space = false;
    for (at, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            after_space = false;
            continue;
        }
        match (quote, ch) {
            (Quote::Single, '\'') | (Quote::Double, '"') => quote = Quote::None,
            (Quote::Single | Quote::Double, _) => {}
            (Quote::None, '#') if after_space => return Reading::CommentAt(at),
            (Quote::None, '\'') => quote = Quote::Single,
            (Quote::None, '"') => quote = Quote::Double,
            (Quote::None, '\n' | '\r') => after_space = false,
            (Quote::None, space) if space.is_whitespace() => after_space = !after_space,
            (Quote::None, _) => after_space = false,
        }
        if quote != Quote::None {
            after_space = false;
        }
    }
    if quote == Quote::None {
        Reading::Ends
    } else {
        Reading::Continues(quote)
    }
}

/// `text` cut into the lines `dotenvy` 0.15.7 hands its assignment parser, as
/// slices of `text`: a value is a secret and is never copied.
///
/// `dotenvy` exposes only the pairs it parsed, not where it cut the lines, so
/// the rule is restated in [`read_physical`] and `logical_lines_tests` holds it
/// to `dotenvy`'s own output. A logical line whose text so far begins with `#`
/// is dropped whole; a line that ends loses its line ending.
pub(super) fn logical_lines(text: &str) -> LogicalLines<'_> {
    LogicalLines { rest: text }
}

/// The iterator [`logical_lines`] returns.
pub(super) struct LogicalLines<'a> {
    rest: &'a str,
}

impl<'a> Iterator for LogicalLines<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        let text = self.rest;
        if text.is_empty() {
            return None;
        }
        let mut quote = Quote::None;
        let mut taken = 0;
        loop {
            let through = text[taken..]
                .find('\n')
                .map_or(text.len(), |n| taken + n + 1);
            if text[..through].trim_start().starts_with('#') {
                self.rest = &text[through..];
                return Some("");
            }
            match read_physical(&text[taken..through], quote) {
                Reading::CommentAt(at) => {
                    self.rest = &text[through..];
                    return Some(&text[..taken + at]);
                }
                Reading::Continues(open) if through < text.len() => {
                    quote = open;
                    taken = through;
                }
                // An open quote at the end of the file is a parse error to
                // `dotenvy`, so the load fails anyway.
                Reading::Continues(_) => {
                    self.rest = "";
                    return Some(text);
                }
                Reading::Ends => {
                    self.rest = &text[through..];
                    let line = &text[..through];
                    let line = line
                        .strip_suffix('\n')
                        .map_or(line, |l| l.strip_suffix('\r').unwrap_or(l));
                    return Some(line);
                }
            }
        }
    }
}

#[cfg(tp3)]
#[cfg(test)]
#[path = "digest_tests.rs"]
mod digest_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "logical_lines_tests.rs"]
mod logical_lines_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "assignment_line_tests.rs"]
mod assignment_line_tests;
