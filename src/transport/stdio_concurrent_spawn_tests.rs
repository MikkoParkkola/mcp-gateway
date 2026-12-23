// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
//! Backends started at the same instant on macOS. With PATH in the child's
//! environment and a bare program name (`npx`, `uvx`, `python3`), std forks
//! instead of using `posix_spawn`, and it makes each pipe with `pipe()` and
//! marks it close-on-exec one step later. A second fork in that gap carries the
//! first spawn's pipe ends into the second child:
//! - its exec-error pipe: the first `spawn()` reads that pipe until EOF, so it
//!   blocks for as long as the second child lives (row A);
//! - its stdout: a first child that exits reads EOF only when the second child
//!   exits, so its death is noticed late (row B).
//!
//! Both rows are probabilistic: the gap is microseconds wide. Each runs many
//! rounds of concurrent spawns from several OS threads and counts the rounds
//! that hit, so one run shows the rate. The children outlive the bound by
//! `SLEEP_SECS - BOUND`, so a hit is never mistaken for a slow runner.

use std::collections::HashMap;
use std::sync::Barrier;
use std::time::{Duration, Instant};

use process_wrap::tokio::ChildWrapper;
use tokio::io::AsyncReadExt as _;
use tokio::process::Command;

/// OS threads spawning at once: more than the runner's cores, so forks overlap.
const THREADS: usize = 8;
/// Spawns per thread per round.
const PER_THREAD: usize = 25;
/// Rounds per row: generous, and a green row still ends in well under 30 s.
const ROUNDS: usize = 30;
/// How long a held child lives, in seconds: a spawn or a read caught by a
/// leaked pipe ends only when that child does, well past `BOUND`.
const SLEEP_SECS: &str = "20";
/// The most a spawn or an EOF may take; a leak costs about `SLEEP_SECS`.
const BOUND: Duration = Duration::from_secs(10);

/// Every child a round started, killed and reaped at the end of the round. If
/// the row panics first, `Drop` kills each process group, and the children's
/// `kill_on_drop` hands them to tokio's orphan reaper.
#[derive(Default)]
struct Children(Vec<Box<dyn ChildWrapper>>);

impl Children {
    async fn end(mut self) {
        for child in &mut self.0 {
            let _ = child.start_kill();
            let _ = child.wait().await;
        }
        self.0.clear();
    }
}

impl Drop for Children {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.start_kill();
        }
    }
}

/// A backend-shaped command: a bare program name, the environment production
/// gives a backend (PATH included), and piped stdio.
fn backend_command(program: &str, args: &[&str]) -> Command {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    super::configure_child_environment(&mut cmd, &HashMap::new());
    cmd
}

/// What one round started.
#[derive(Default)]
struct Round {
    children: Children,
    /// Per child, in `children` order: started as `true`, not as `sleep`.
    short: Vec<bool>,
    /// The slowest single `spawn_in_own_tree` call.
    slowest: Duration,
}

/// One round: `THREADS` OS threads, released together, each spawning
/// `PER_THREAD` children through `spawn_in_own_tree`; `short(i)` picks `true`
/// over a held `sleep` for a thread's `i`th spawn.
fn spawn_round(short: fn(usize) -> bool) -> Round {
    let handle = tokio::runtime::Handle::current();
    let barrier = Barrier::new(THREADS);
    let started = parking_lot::Mutex::new(Round::default());
    std::thread::scope(|scope| {
        for _ in 0..THREADS {
            scope.spawn(|| {
                let _runtime = handle.enter();
                barrier.wait();
                for i in 0..PER_THREAD {
                    let is_short = short(i);
                    let cmd = if is_short {
                        backend_command("true", &[])
                    } else {
                        backend_command("sleep", &[SLEEP_SECS])
                    };
                    let began = Instant::now();
                    let child = super::spawn_in_own_tree(cmd).expect("spawn by bare name");
                    let took = began.elapsed();
                    let mut round = started.lock();
                    round.children.0.push(child);
                    round.short.push(is_short);
                    round.slowest = round.slowest.max(took);
                }
            });
        }
    });
    started.into_inner()
}

/// Row A. Red when a spawn blocks on its exec-error pipe held by a neighbour.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_bare_name_spawns_each_return_promptly() {
    let mut hit = Vec::new();
    for round in 0..ROUNDS {
        let Round {
            children, slowest, ..
        } = spawn_round(|_| false);
        eprintln!("row A round {round}: slowest spawn {slowest:?}");
        // timing-oracle: vs SLEEP_SECS (why: a blocked spawn returns only when the child holding its pipe exits, long past the bound)
        if slowest > BOUND {
            hit.push((round, slowest));
        }
        children.end().await;
    }
    assert!(
        hit.is_empty(),
        "{} of {ROUNDS} rounds had a spawn blocked past {BOUND:?} (round, slowest): {hit:?}",
        hit.len()
    );
}

/// Row B. Red when an exited child's stdout stays open in a living neighbour.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_exited_backend_reads_eof_while_its_neighbours_live() {
    let mut hit = Vec::new();
    for round in 0..ROUNDS {
        let Round {
            mut children,
            short,
            ..
        } = spawn_round(|i| i % 2 == 0);
        let reads = children
            .0
            .iter_mut()
            .zip(&short)
            .filter(|(_, is_short)| **is_short)
            .map(|(child, _)| {
                let mut stdout = child.stdout().take().expect("piped stdout");
                async move {
                    let mut sink = Vec::new();
                    // timing-oracle: vs SLEEP_SECS (why: a held stdout reaches EOF only when the child holding it exits, long past the bound)
                    tokio::time::timeout(BOUND, stdout.read_to_end(&mut sink))
                        .await
                        .is_err()
                }
            });
        let late = futures::future::join_all(reads)
            .await
            .into_iter()
            .filter(|late| *late)
            .count();
        eprintln!("row B round {round}: {late} exited children without EOF in {BOUND:?}");
        if late > 0 {
            hit.push((round, late));
        }
        children.end().await;
    }
    assert!(
        hit.is_empty(),
        "{} of {ROUNDS} rounds had an exited child's stdout held open past {BOUND:?} (round, children): {hit:?}",
        hit.len()
    );
}
