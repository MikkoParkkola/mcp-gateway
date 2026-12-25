// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Both ends of the gateway race: `gateway-race tool` is the MCP server every
//! gateway forwards to, `gateway-race load` is the client that times the calls
//! and checks every answer. `benchmarks/race/race.py` runs them around each
//! gateway in turn.

mod client;
mod histogram;
mod load;
mod options;
mod scenario;
mod tool;

use std::process::ExitCode;

const USAGE: &str = "usage:
  gateway-race tool [--listen 127.0.0.1:29001] [--threads 2] [--stdio yes]
  gateway-race load --url http://host:port/mcp [--conns 1] [--seconds 10]
      [--warmup 1] [--rate CALLS_PER_SECOND] [--scenario FILE | --tool echo]
      [--name-format '{}'] [--via-invoke SERVER] [--header 'Name: value']...
      [--protocol 2025-06-18] [--threads 2]";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let outcome = match args.next().as_deref() {
        Some("tool") => options::Options::parse(args).and_then(|options| tool::run(&options)),
        Some("load") => options::Options::parse(args).and_then(|options| load::run(&options)),
        _ => Err(USAGE.to_owned()),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(problem) => {
            eprintln!("{problem}");
            ExitCode::FAILURE
        }
    }
}
