// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The load generator. An answer counts only when it is the right one: status
//! 200, this call's own value inside, and an error only where one was meant.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::client::{Connection, Target, find};
use crate::histogram::Histogram;
use crate::options::Options;
use crate::scenario::{Naming, Scenario};

/// What one run is asked to do.
struct Plan {
    target: Target,
    scenario: Scenario,
    serial: AtomicU64,
    begin: Instant,
    end: Instant,
    /// Time between two calls of one connection at a fixed rate.
    gap: Option<Duration>,
    conns: u32,
}

/// What one connection saw.
struct Tally {
    latency: Histogram,
    wrong: u64,
    failed: u64,
    bytes: u64,
    first_problem: Option<String>,
}

/// Runs the load and prints one JSON line.
pub fn run(options: &Options) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(options.number("threads", 2)?)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let report = runtime.block_on(measure(options))?;
    println!("{report}");
    Ok(())
}

async fn measure(options: &Options) -> Result<Value, String> {
    let protocol = options.text("protocol").unwrap_or("2025-06-18");
    let url = options.text("url").ok_or("--url is required")?;
    let mut target = Target::new(url, protocol, options.all("header"))?;
    handshake(&mut target, protocol).await?;

    let naming = Naming {
        format: options.text("name-format").unwrap_or("{}"),
        via_invoke: options.text("via-invoke"),
    };
    let scenario = match options.text("scenario") {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
            Scenario::parse(&text, &naming)?
        }
        None => Scenario::single(options.text("tool").unwrap_or("echo"), &naming)?,
    };
    let conns: u32 = options.number("conns", 1)?;
    let seconds: f64 = options.number("seconds", 10.0)?;
    let rate: f64 = options.number("rate", 0.0)?;
    let begin = Instant::now() + Duration::from_secs_f64(options.number("warmup", 1.0)?);
    let plan = Arc::new(Plan {
        target,
        scenario,
        // Runs against one gateway must not repeat each other's values.
        serial: AtomicU64::new(options.number("first-serial", 0)?),
        begin,
        end: begin + Duration::from_secs_f64(seconds),
        gap: (rate > 0.0).then(|| Duration::from_secs_f64(f64::from(conns) / rate)),
        conns,
    });
    let workers: Vec<_> = (0..conns)
        .map(|index| tokio::spawn(connection(Arc::clone(&plan), index)))
        .collect();
    let mut sum = Tally::new();
    for worker in workers {
        sum.add(worker.await.map_err(|e| e.to_string())?);
    }
    #[allow(clippy::cast_precision_loss)]
    let per_second = sum.latency.total() as f64 / seconds;
    Ok(json!({
        "conns": conns,
        "seconds": seconds,
        "rate_asked": rate,
        "calls": sum.latency.total(),
        "calls_per_second": per_second.round(),
        "wrong": sum.wrong,
        "failed": sum.failed,
        "answer_bytes": sum.bytes,
        "p50_us": sum.latency.micros_at(500),
        "p90_us": sum.latency.micros_at(900),
        "p99_us": sum.latency.micros_at(990),
        "p999_us": sum.latency.micros_at(999),
        "max_us": sum.latency.micros_at(1000),
        "first_problem": sum.first_problem,
        "last_serial": plan.serial.load(Ordering::Relaxed),
    }))
}

/// Opens an MCP session the way any client does and keeps its id.
async fn handshake(target: &mut Target, protocol: &str) -> Result<(), String> {
    let mut connection = Connection::open(&target.address)
        .await
        .map_err(|e| format!("{}: {e}", target.address))?;
    let hello = json!({"jsonrpc": "2.0", "id": "hello", "method": "initialize", "params": {
        "protocolVersion": protocol,
        "capabilities": {},
        "clientInfo": {"name": "gateway-race", "version": env!("CARGO_PKG_VERSION")},
    }});
    let answer = connection.post(target, &hello.to_string()).await?;
    if answer.status != 200 {
        let body = String::from_utf8_lossy(&connection.body);
        return Err(format!("initialize: {} {body}", answer.status));
    }
    if let Some(session) = answer.session {
        target.add_header("Mcp-Session-Id", &session);
    }
    let ready = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
    connection.post(target, &ready.to_string()).await?;
    Ok(())
}

async fn connection(plan: Arc<Plan>, index: u32) -> Tally {
    let mut tally = Tally::new();
    let mut open: Option<Connection> = None;
    let mut body = String::with_capacity(1024);
    // Connections start spread over one gap, so a fixed rate is not a burst.
    let mut due = Instant::now()
        + plan.gap.map_or(Duration::ZERO, |gap| {
            gap.mul_f64(f64::from(index) / f64::from(plan.conns))
        });
    while Instant::now() < plan.end {
        let serial = plan.serial.fetch_add(1, Ordering::Relaxed);
        let expected = plan.scenario.write_call(serial, &mut body);
        if expected.pause_ms > 0 {
            tokio::time::sleep(Duration::from_millis(expected.pause_ms)).await;
        }
        let mut connection = match open.take() {
            Some(connection) => connection,
            None => match Connection::open(&plan.target.address).await {
                Ok(connection) => connection,
                Err(e) => {
                    tally.fail(format!("connect: {e}"));
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
            },
        };
        let mut start = Instant::now();
        if let Some(gap) = plan.gap {
            if start < due {
                tokio::time::sleep_until(due.into()).await;
                start = Instant::now();
            } else {
                // Behind schedule: the wait counts, as it would for a user.
                start = due;
            }
            due += gap;
        }
        let answer = connection.post(&plan.target, &body).await;
        let elapsed = start.elapsed();
        let timed = Instant::now() >= plan.begin;
        match answer {
            Err(problem) => {
                if timed {
                    tally.fail(problem);
                }
                continue;
            }
            Ok(answer) if !timed && answer.status == 200 => {}
            Ok(answer) => {
                if right(answer.status, &connection.body, &expected) {
                    tally.latency.record(elapsed);
                    tally.bytes += connection.body.len() as u64;
                } else {
                    tally.wrong += 1;
                    if tally.first_problem.is_none() {
                        let text = String::from_utf8_lossy(&connection.body);
                        let text: String = text.chars().take(300).collect();
                        tally.first_problem = Some(format!("{} {text}", answer.status));
                    }
                }
            }
        }
        open = Some(connection);
    }
    tally
}

fn right(status: u16, body: &[u8], expected: &crate::scenario::Expected) -> bool {
    let has = |needle: &[u8]| find(body, needle, 0).is_some();
    // Only the envelope is searched for an error: its tail or its head, never
    // the tool's own text, which is a JSON string and so escapes its quotes.
    let error = has(br#""isError":true"#) || has(br#""isError": true"#) || has(br#""error":{"#);
    status == 200
        && error == expected.error
        && expected
            .token
            .as_ref()
            .is_none_or(|token| has(token.as_bytes()))
}

impl Tally {
    fn new() -> Self {
        Self {
            latency: Histogram::new(),
            wrong: 0,
            failed: 0,
            bytes: 0,
            first_problem: None,
        }
    }

    fn fail(&mut self, problem: String) {
        self.failed += 1;
        self.first_problem.get_or_insert(problem);
    }

    fn add(&mut self, other: Self) {
        self.latency.merge(&other.latency);
        self.wrong += other.wrong;
        self.failed += other.failed;
        self.bytes += other.bytes;
        if self.first_problem.is_none() {
            self.first_problem = other.first_problem;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scenario::Expected;

    fn expected(error: bool) -> Expected {
        Expected {
            token: Some("race-000000000007".to_owned()),
            error,
            pause_ms: 0,
        }
    }

    #[test]
    fn an_answer_to_another_call_or_an_unmeant_error_is_wrong() {
        let mine = br#"{"result":{"content":[{"text":"race-000000000007"}]}}"#;
        let other = br#"{"result":{"content":[{"text":"race-000000000008"}]}}"#;
        let failed = br#"{"result":{"content":[{"text":"race-000000000007"}],"isError":true}}"#;
        assert!(right(200, mine, &expected(false)));
        assert!(!right(200, other, &expected(false)));
        assert!(!right(200, failed, &expected(false)));
        assert!(right(200, failed, &expected(true)));
        assert!(!right(500, mine, &expected(false)));
    }
}
