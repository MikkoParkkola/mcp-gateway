// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Measurement only, never a CI row: do concurrent `std::process::Command`
//! spawns on macOS carry another spawn's pipe ends into their children?
//!
//! Each child is `sh` checking, with the shell's own `test` (a stat, no open),
//! which descriptors from 3 to 255 it holds, then exiting. A descriptor beyond
//! what a child started alone holds came from another spawn in flight. Three
//! variants, the same counts: a bare name with PATH set (std forks), the same
//! with one lock held across each `spawn()`, and an absolute path with PATH
//! set (std uses `posix_spawn`).
#![cfg(target_os = "macos")]

use std::collections::BTreeSet;
use std::process::{Command, Stdio};
use std::sync::{Barrier, Mutex};
use std::time::Instant;

const THREADS: usize = 8;
const PER_THREAD: usize = 500;
const SCRIPT: &str = "n=3; while [ $n -lt 256 ]; do if [ -p /dev/fd/$n ]; then printf 'p%s ' $n; elif [ -e /dev/fd/$n ]; then printf 'o%s ' $n; fi; n=$((n+1)); done";

/// The descriptors one child reports, as `p<n>` (a pipe) or `o<n>` (other).
fn start(program: &str, lock: Option<&Mutex<()>>) -> BTreeSet<String> {
    let mut command = Command::new(program);
    command
        .args(["-c", SCRIPT])
        .env_clear() // spawn-check: not the gateway: a sh probe child with PATH alone
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = {
        let _held = lock.map(|lock| lock.lock().expect("lock"));
        command.spawn().expect("spawn sh")
    };
    let output = child.wait_with_output().expect("child output");
    String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

fn variant(name: &str, program: &str, lock: Option<&Mutex<()>>) {
    let baseline = start(program, None);
    let barrier = Barrier::new(THREADS);
    let leaked = Mutex::new((0_usize, 0_usize, BTreeSet::new()));
    let began = Instant::now();
    std::thread::scope(|scope| {
        for _ in 0..THREADS {
            scope.spawn(|| {
                barrier.wait();
                for _ in 0..PER_THREAD {
                    let extra: BTreeSet<String> = start(program, lock)
                        .difference(&baseline)
                        .cloned()
                        .collect();
                    if !extra.is_empty() {
                        let mut leaked = leaked.lock().expect("tally");
                        leaked.0 += 1;
                        leaked.1 += extra.iter().filter(|fd| fd.starts_with('p')).count();
                        leaked.2.extend(extra);
                    }
                }
            });
        }
    });
    let (children, pipes, seen) = leaked.into_inner().expect("tally");
    println!(
        "PROBE {name}: {children} of {} children held a descriptor not their own ({pipes} pipe ends); \
         baseline {baseline:?}; extra descriptors seen {seen:?}; {:?}",
        THREADS * PER_THREAD,
        began.elapsed()
    );
}

#[test]
#[ignore = "a measurement run by hand or by a probe workflow, not a CI row"]
fn concurrent_spawns_and_leaked_pipe_ends() {
    let lock = Mutex::new(());
    variant("bare name, no lock", "sh", None);
    variant("bare name, lock around spawn", "sh", Some(&lock));
    variant("absolute path, no lock", "/bin/sh", None);
}
