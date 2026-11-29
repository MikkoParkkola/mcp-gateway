// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Asking before a command deletes, and never asking where nobody can answer.
//!
//! A command that deletes calls [`confirm`] once its own checks have passed: consent (`--yes`, or `--force` for
//! `remove`) proceeds silently; on a terminal the person is asked once and only `y`/`yes` proceeds; off a terminal
//! the command is refused, so a script never hangs on a question nobody sees.

use std::io::{self, BufRead, IsTerminal, Write};
use std::process::ExitCode;

use super::CliExit;

/// What the person (or the absence of a terminal) decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answer {
    /// Go ahead: consent was given, or the person answered yes.
    Proceed,
    /// The person answered anything but yes, or closed the input.
    Declined,
    /// Nobody can be asked: stdin is not a terminal and no consent flag was given.
    NoTerminal,
}

/// The pure rule: given the consent flag, whether stdin is a terminal, and a way to read one line of the answer.
pub(crate) fn decide(
    consent: bool,
    stdin_is_terminal: bool,
    read_line: impl FnOnce() -> Option<String>,
) -> Answer {
    if consent {
        return Answer::Proceed;
    }
    if !stdin_is_terminal {
        return Answer::NoTerminal;
    }
    let yes = read_line().is_some_and(|line| {
        let answer = line.trim();
        answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes")
    });
    if yes {
        Answer::Proceed
    } else {
        Answer::Declined
    }
}

/// Ask `question` (e.g. "Remove backend 'a'?") unless `consent` was given. `None` = go ahead; `Some(code)` = the
/// command stops with that exit and has changed nothing: 7 when the person said no, 2 off a terminal.
pub(crate) fn confirm(question: &str, consent: bool) -> Option<ExitCode> {
    let read_line = || {
        let mut stderr = io::stderr().lock();
        // A prompt that cannot be shown is answered "no" by the empty read below, never "yes".
        let _ = write!(stderr, "{question} [y/N] ");
        let _ = stderr.flush();
        let mut line = String::new();
        // EOF (0 bytes) and a read error both mean nobody said yes.
        match io::stdin().lock().read_line(&mut line) {
            Ok(n) if n > 0 => Some(line),
            _ => None,
        }
    };
    match decide(consent, io::stdin().is_terminal(), read_line) {
        Answer::Proceed => None,
        Answer::Declined => {
            eprintln!("Nothing was changed.");
            Some(ExitCode::from(CliExit::Declined.code()))
        }
        Answer::NoTerminal => Some(refuse_off_terminal(question)),
    }
}

/// The refusal when `question` would be asked but stdin is not a terminal: exit 2, nothing changed.
pub(crate) fn refuse_off_terminal(question: &str) -> ExitCode {
    // The house two-line shape every local CLI error uses (`fail`), so scripts see one error format.
    super::fail(
        CliExit::Usage,
        &format!("this command asks \"{question}\" and stdin is not a terminal"),
        "Pass --yes to proceed.",
    )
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
