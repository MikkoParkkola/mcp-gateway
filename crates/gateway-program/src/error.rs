// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Errors: what a program can catch, and what ends it.

/// Why a program did not finish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The text is not a program this interpreter accepts. Nothing ran.
    Syntax,
    /// An exception the program did not catch.
    Exception,
    /// A limit was reached: time, steps, memory, calls or depth.
    Limit,
    /// The host stopped the run: a call is waiting for a person, or the
    /// client went away.
    Stopped,
}

/// A program's failure, worded for the model that wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramError {
    pub kind: ErrorKind,
    /// The line it happened on, when known.
    pub line: Option<u32>,
    pub message: String,
}

impl ProgramError {
    pub(crate) fn syntax(line: u32, message: impl Into<String>) -> Self {
        Self {
            kind: ErrorKind::Syntax,
            line: Some(line),
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ProgramError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.kind == ErrorKind::Syntax {
            f.write_str("SyntaxError: ")?;
        }
        f.write_str(&self.message)?;
        match self.line {
            Some(line) => write!(f, " (line {line})"),
            None => Ok(()),
        }
    }
}

impl std::error::Error for ProgramError {}

/// An exception inside the program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Raised {
    pub(crate) kind: String,
    pub(crate) message: String,
    pub(crate) line: Option<u32>,
}

/// How evaluation stops early.
#[derive(Debug, Clone)]
pub(crate) enum Fault {
    /// The program can catch this.
    Raise(Box<Raised>),
    /// The program cannot: a limit, or the host's stop.
    End(ErrorKind, String),
}

impl Fault {
    pub(crate) fn raise(kind: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Raise(Box::new(Raised {
            kind: kind.into(),
            message: message.into(),
            line: None,
        }))
    }

    pub(crate) fn limit(message: impl Into<String>) -> Self {
        Self::End(ErrorKind::Limit, message.into())
    }

    pub(crate) fn memory(limit: usize) -> Self {
        Self::limit(format!(
            "memory limit reached ({} MB); keep only the fields you need",
            limit / 1_048_576
        ))
    }

    pub(crate) fn at(mut self, at: u32) -> Self {
        if let Self::Raise(raised) = &mut self
            && raised.line.is_none()
        {
            raised.line = Some(at);
        }
        self
    }
}

/// The parents an `except` clause can name, beside `Exception` itself.
pub(crate) fn caught_by(kind: &str, handler: &str) -> bool {
    handler == kind
        || handler == "Exception"
        || handler == "BaseException"
        || matches!(
            (kind, handler),
            ("KeyError" | "IndexError", "LookupError")
                | ("JSONDecodeError", "ValueError")
                | ("ZeroDivisionError" | "OverflowError", "ArithmeticError")
                | ("RecursionError", "RuntimeError")
                | ("UnboundLocalError", "NameError")
        )
}
