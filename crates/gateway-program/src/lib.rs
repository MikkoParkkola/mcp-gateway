// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Runs one model-written program over many tool calls.
//!
//! The language is a subset of Python, because that is what small models
//! write best. A program can compute and it can ask the [`Host`] to call a
//! tool. It has no other way out: this crate opens no file, no socket and no
//! process, reads no environment, and gives the program only the time the
//! host states in [`Limits::now`].
//!
//! Every run is bounded in steps, wall time, live memory, tool calls, output
//! and depth ([`Limits`]). The same program with the same inputs and the
//! same tool answers takes the same path, so a host can record the answers,
//! stop at a call that needs a person, and later run the program again over
//! the recorded answers to reach the same point.

mod ast;
mod builtins;
mod dates;
mod error;
mod eval;
mod interp;
mod json;
mod lexer;
mod methods;
mod modules;
mod ops;
mod parser;
mod parser_expr;
mod strings;
mod text;
mod value;

use std::time::Duration;

use serde_json::Value;

use error::Fault;
pub use error::{ErrorKind, ProgramError};

/// One tool call a program makes.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolCall {
    /// As the program wrote it, normally `server:tool`. Not checked here.
    pub tool: String,
    /// Always a JSON object.
    pub arguments: Value,
}

/// The host ends the run; the text is the reason.
#[derive(Debug, Clone)]
pub struct Stop(pub String);

/// What a program can reach. Everything goes through here.
pub trait Host {
    /// Run `calls` at the same time and answer them in order: a tool's
    /// value, or the text of its failure. `time_left` is what remains of the
    /// run's wall time.
    ///
    /// # Errors
    ///
    /// [`Stop`] ends the program; it cannot catch this.
    fn call(
        &mut self,
        calls: Vec<ToolCall>,
        time_left: Duration,
    ) -> Result<Vec<Result<Value, String>>, Stop>;

    /// Whether the run should end now, asked every few thousand steps.
    fn stopped(&self) -> bool {
        false
    }
}

/// Hard bounds on one run.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Bytes of program text.
    pub source_bytes: usize,
    /// Evaluation steps.
    pub steps: u64,
    /// Wall time, tool calls included.
    pub wall: Duration,
    /// Live memory held by the program's values.
    pub memory_bytes: usize,
    /// Tool calls.
    pub calls: usize,
    /// Bytes of the returned value, and separately of printed text.
    pub output_bytes: usize,
    /// The only time the program can read, as seconds since 1970.
    pub now: i64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            source_bytes: 32 * 1024,
            steps: 5_000_000,
            wall: Duration::from_mins(1),
            memory_bytes: 64 * 1024 * 1024,
            calls: 100,
            output_bytes: 32 * 1024,
            now: 0,
        }
    }
}

/// What a run used.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stats {
    pub steps: u64,
    pub calls: usize,
    pub failed_calls: usize,
    pub peak_memory_bytes: usize,
    /// The value or the printed text was cut to `output_bytes`.
    pub truncated: bool,
}

/// The end of a run, whether it finished or not.
#[derive(Debug, Clone)]
pub struct Outcome {
    /// What the program returned: its `return` value, else its last
    /// expression, else its `result` variable; `null` when it left none.
    pub result: Result<Value, ProgramError>,
    pub printed: String,
    pub stats: Stats,
}

/// The stack the interpreter's bounded depth needs, with room to spare.
const STACK: usize = 64 * 1024 * 1024;

/// Check `source` without running it.
///
/// # Errors
///
/// The first thing in it this interpreter does not accept.
pub fn check(source: &str) -> Result<(), ProgramError> {
    parser::parse(source).map(drop)
}

/// Run `source` with `args` bound to the name `args`, on a thread of its
/// own. Blocks until the program ends.
pub fn run(source: &str, args: &Value, limits: &Limits, host: &mut (dyn Host + Send)) -> Outcome {
    let failed = |message: &str| Outcome {
        result: Err(ProgramError {
            kind: ErrorKind::Limit,
            line: None,
            message: message.to_owned(),
        }),
        printed: String::new(),
        stats: Stats::default(),
    };
    if source.len() > limits.source_bytes {
        return failed("the program is too long");
    }
    std::thread::scope(|scope| {
        let worker = std::thread::Builder::new()
            .name("gateway-program".to_owned())
            .stack_size(STACK)
            .spawn_scoped(scope, || run_here(source, args, limits, host));
        match worker.map(std::thread::ScopedJoinHandle::join) {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(_)) => failed("the interpreter failed on this program"),
            Err(_) => failed("no thread was available to run the program"),
        }
    })
}

fn run_here(source: &str, args: &Value, limits: &Limits, host: &mut dyn Host) -> Outcome {
    let program = match parser::parse(source) {
        Ok(program) => program,
        Err(error) => {
            return Outcome {
                result: Err(error),
                printed: String::new(),
                stats: Stats::default(),
            };
        }
    };
    let mut interp = match interp::Interp::new(limits.clone(), host) {
        Ok(interp) => interp,
        Err(fault) => {
            return Outcome {
                result: Err(as_error(fault)),
                printed: String::new(),
                stats: Stats::default(),
            };
        }
    };
    let result = interp.program(&program, args);
    let mut stats = std::mem::take(&mut interp.stats);
    let printed = std::mem::take(&mut interp.printed);
    let meter = std::rc::Rc::clone(&interp.meter);
    drop(interp);
    meter.release_all();
    stats.peak_memory_bytes = meter.peak();
    Outcome {
        result: result.map_err(as_error),
        printed,
        stats,
    }
}

fn as_error(fault: Fault) -> ProgramError {
    match fault {
        Fault::Raise(raised) => ProgramError {
            kind: ErrorKind::Exception,
            line: raised.line,
            message: if raised.message.is_empty() {
                raised.kind
            } else {
                format!("{}: {}", raised.kind, raised.message)
            },
        },
        Fault::End(kind, message) => ProgramError {
            kind,
            line: None,
            message,
        },
    }
}

impl interp::Interp<'_> {
    fn program(&mut self, body: &[ast::Stmt], args: &Value) -> Result<Value, Fault> {
        /// What the value may unfold to before it is cut for output.
        const MAX_VALUE: usize = 8 * 1024 * 1024;
        let args = json::to_val(&self.meter, args)?;
        self.set_name(&ast::Name::from("args"), args)?;
        let value = match self.block(body)? {
            interp::Flow::Return(value) => value,
            _ => std::mem::replace(&mut self.last, value::Val::None),
        };
        let value = match value {
            value::Val::None => {
                let named = self.scope.vars.borrow().get("result").cloned();
                named.unwrap_or(value::Val::None)
            }
            value => value,
        };
        let value = json::from_val(&value, MAX_VALUE)?;
        let size = match &value {
            Value::String(s) => s.len(),
            other => serde_json::to_string(other).map_or(0, |s| s.len()),
        };
        if size <= self.limits.output_bytes {
            return Ok(value);
        }
        // Cut, not refused: the calls behind it have already run.
        self.stats.truncated = true;
        let mut shown = match value {
            Value::String(s) => s,
            other => other.to_string(),
        };
        let mut end = self.limits.output_bytes;
        while !shown.is_char_boundary(end) {
            end -= 1;
        }
        shown.truncate(end);
        Ok(Value::String(shown))
    }
}
