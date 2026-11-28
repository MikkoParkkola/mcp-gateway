// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Asking before a command deletes, and never asking where nobody can answer.
//!
//! RED-STAGE STUB: `decide` answers `Proceed` for every input, which is what every command does today (none asks).
//! It exists so the T2b table compiles and fails on its own assertions; the green replaces it whole.

/// What the person (or the absence of a terminal) decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "red-stage stub; the green constructs every answer"
)]
pub(crate) enum Answer {
    /// Go ahead: consent was given, or the person answered yes.
    Proceed,
    /// The person answered anything but yes, or closed the input.
    Declined,
    /// Nobody can be asked: stdin is not a terminal and no consent flag was given.
    NoTerminal,
}

/// The pure rule: given the consent flag, whether stdin is a terminal, and a way to read one line of the answer.
#[allow(dead_code, reason = "red-stage stub; the green wires every caller")]
pub(crate) fn decide(
    _consent: bool,
    _stdin_is_terminal: bool,
    _read_line: impl FnOnce() -> Option<String>,
) -> Answer {
    Answer::Proceed
}

#[cfg(tp2)]
#[cfg(test)]
mod tests {
    use super::{Answer, decide};
    use std::cell::Cell;

    /// T2b: every (consent, terminal, input) case gives its literal answer, and the reader is called only when
    /// someone can be asked.
    #[test]
    fn t2b_decide_table() {
        let inputs: [Option<&str>; 7] = [
            Some("y"),
            Some("Y"),
            Some(" yes "),
            Some("n"),
            Some(""),
            Some("maybe"),
            None,
        ];
        for consent in [true, false] {
            for terminal in [true, false] {
                for input in inputs {
                    let read = Cell::new(false);
                    let answer = decide(consent, terminal, || {
                        read.set(true);
                        input.map(str::to_owned)
                    });
                    let want = if consent {
                        Answer::Proceed
                    } else if !terminal {
                        Answer::NoTerminal
                    } else if matches!(input.map(str::trim), Some(a) if a.eq_ignore_ascii_case("y") || a.eq_ignore_ascii_case("yes"))
                    {
                        Answer::Proceed
                    } else {
                        Answer::Declined
                    };
                    assert_eq!(
                        answer, want,
                        "consent {consent}, terminal {terminal}, input {input:?}"
                    );
                    assert_eq!(
                        read.get(),
                        !consent && terminal,
                        "the reader runs only when someone can be asked: consent {consent}, terminal {terminal}"
                    );
                }
            }
        }
    }
}
