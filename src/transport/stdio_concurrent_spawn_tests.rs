// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
//! Backends started at the same instant on macOS. Std makes each pipe with
//! `pipe()` and marks it close-on-exec one step later, so a concurrent spawn
//! could fork inside that gap and carry the other spawn's pipe end into its own
//! child, which then held it for its whole life: a held exec-error pipe hung
//! the other spawn, a held stdout delayed the other child's EOF.
//! `spawn_alone` keeps spawns apart; this row looks for the leaked pipe end
//! itself, not for a hang it may cause.
//!
//! Each child is `sh` reporting, with the shell's own `test` (a stat, which
//! opens nothing), which descriptors from 3 to 255 it holds. A child started
//! alone first gives the baseline: descriptors every child inherits on
//! purpose, such as cargo's jobserver pipes. A pipe at any other number came
//! from another spawn in flight. Measured on a macOS runner with std's own
//! `Command` and 4,000 children from 8 threads: 6 such pipe ends without a
//! lock around the spawn, none with one.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Barrier;
use std::time::Instant;

/// OS threads spawning at once: more than the runner's cores, so forks overlap.
const THREADS: usize = 8;
/// Children per thread.
const PER_THREAD: usize = 600;
/// Prints `p<n>` for a pipe and `o<n>` for anything else at descriptor `n`,
/// then [`DONE`], so a scan cut short is told from a clean one.
const SCRIPT: &str = "n=3; while [ $n -lt 256 ]; do if [ -p /dev/fd/$n ]; then printf 'p%s ' $n; elif [ -e /dev/fd/$n ]; then printf 'o%s ' $n; fi; n=$((n+1)); done; printf END";
/// The last word of a finished scan.
const DONE: &str = "END";

/// The descriptors one child holds, by number, `true` for a pipe. Started the
/// way a backend is: a bare name, a backend's environment (PATH included),
/// three pipes, through `spawn_in_own_tree`. The child exits by itself and is
/// reaped here; a child left behind by a panic is killed by `kill_on_drop`.
fn held_descriptors(handle: &tokio::runtime::Handle) -> BTreeMap<u32, bool> {
    let mut cmd = tokio::process::Command::new("sh");
    cmd.args(["-c", SCRIPT])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    super::configure_child_environment(&mut cmd, &std::collections::HashMap::new());
    let child = {
        let _runtime = handle.enter();
        super::spawn_in_own_tree(cmd).expect("spawn sh by bare name")
    };
    let output = handle
        .block_on(Box::into_pin(child.wait_with_output()))
        .expect("the child's report");
    let report = String::from_utf8_lossy(&output.stdout);
    // A shell that failed or ended early reports nothing: that must fail the
    // row, never count as a child with no foreign descriptor.
    assert!(
        output.status.success() && report.split_whitespace().last() == Some(DONE),
        "a child's descriptor scan did not finish: {}, stdout {report:?}, stderr {:?}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    report
        .split_whitespace()
        .filter(|item| *item != DONE)
        .map(|item| {
            let (kind, number) = item.split_at(1);
            let number = number
                .parse::<u32>()
                .unwrap_or_else(|_| panic!("an unreadable report item {item:?} in {report:?}"));
            (number, kind == "p")
        })
        .collect()
}

/// Red when a child holds a pipe end another spawn made: removing the lock in
/// `spawn_alone` turns it red on a macOS runner (see the module text).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_child_holds_a_pipe_end_of_a_concurrent_spawn() {
    // Alone in its own test process: another row's spawn, which takes no lock,
    // could leak into these children and turn this row red for nothing.
    if crate::test_home::isolate(
        "transport::stdio::concurrent_spawn_tests::no_child_holds_a_pipe_end_of_a_concurrent_spawn",
        &[],
        &[],
    )
    .is_some()
    {
        return;
    }
    let handle = tokio::runtime::Handle::current();
    let baseline: BTreeSet<u32> = std::thread::scope(|scope| {
        scope
            .spawn(|| held_descriptors(&handle).into_keys().collect())
            .join()
            .expect("the baseline child")
    });
    let barrier = Barrier::new(THREADS);
    let leaked = parking_lot::Mutex::new(Vec::new());
    let began = Instant::now();
    std::thread::scope(|scope| {
        for _ in 0..THREADS {
            scope.spawn(|| {
                barrier.wait();
                for _ in 0..PER_THREAD {
                    let foreign: Vec<u32> = held_descriptors(&handle)
                        .into_iter()
                        .filter(|(number, pipe)| *pipe && !baseline.contains(number))
                        .map(|(number, _)| number)
                        .collect();
                    if !foreign.is_empty() {
                        leaked.lock().push(foreign);
                    }
                }
            });
        }
    });
    let leaked = leaked.into_inner();
    println!(
        "{} children from {THREADS} threads in {:?}; baseline {baseline:?}",
        THREADS * PER_THREAD,
        began.elapsed()
    );
    assert!(
        leaked.is_empty(),
        "{} of {} children held a pipe end of another spawn (descriptors per child: {leaked:?}; baseline {baseline:?})",
        leaked.len(),
        THREADS * PER_THREAD
    );
}
