// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The escapee scan against macOS itself: the environment read finds the
//! exact marker in a live child, and never answers absent for one whose
//! environment nears the size limit; a double-forked escapee shown alive is
//! found and killed; one that re-executed with an empty environment is not
//! found but cannot read a protected file or connect anywhere; and a
//! set-uid program under the run profile is told apart in its three ways.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use super::super::profile::{ProfileInputs, Reach, build};
use super::super::watchdog::Kill;
use super::{Host, Preview, scan};
use crate::transport::procargs::{Ident, Killed, Mark};

const PATIENCE: Duration = Duration::from_secs(30);

/// A unique preview id per row, so rows never see each other's processes.
fn preview_id(row: &str) -> String {
    format!("{row}-{}", std::process::id())
}

fn entry(id: &str) -> Vec<u8> {
    super::marker_entry(id)
}

/// A `sleep 60` child with the marker for `id` and `extra` in its
/// environment.
fn marked_sleep(id: &str, extra: &[(&str, String)]) -> Child {
    let mut command = Command::new("/bin/sleep");
    command.arg("60").env(super::super::MARK, id);
    for (name, value) in extra {
        command.env(name, value);
    }
    command.spawn().expect("start sleep")
}

/// Wait until `path` holds a pid, written by a process that has detached.
fn read_pid(path: &Path) -> u32 {
    let started = Instant::now();
    loop {
        if let Some(pid) = std::fs::read_to_string(path)
            .ok()
            .and_then(|text| text.trim().parse().ok())
        {
            return pid;
        }
        assert!(started.elapsed() < PATIENCE, "no pid in {}", path.display());
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Whether `pid` has left `leader`'s group and lost its parent: its parent
/// is launchd (1) and its process group is not the leader's, as `ps` reads.
/// Adoption by launchd follows the parent's exit, so it is waited for.
fn detached(pid: u32, leader: u32) -> bool {
    let started = Instant::now();
    loop {
        let out = Command::new("/bin/ps")
            .args(["-o", "ppid=,pgid=", "-p", &pid.to_string()])
            .output();
        let text = out.map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
        let mut fields = text
            .iter()
            .flat_map(|t| t.split_whitespace().map(str::parse::<u32>));
        if matches!(
            (fields.next(), fields.next()),
            (Some(Ok(1)), Some(Ok(group))) if group != leader
        ) {
            return true;
        }
        if started.elapsed() >= PATIENCE {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A detached fixture, ended when the row ends, passed or failed, and only
/// while its pid still names the process that started at `start`.
struct Fixture {
    pid: u32,
}

impl Fixture {
    /// The live process at `pid` now; panics if there is none.
    fn at(pid: u32) -> Self {
        match crate::transport::identity(pid) {
            Ident::Known { zombie: false, .. } => Self { pid },
            other => panic!("the fixture {pid} is not alive: {other:?}"),
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // By identity, read now: the kill goes to this process or nobody.
        if let Ident::Known {
            idversion,
            zombie: false,
            ..
        } = crate::transport::identity(self.pid)
        {
            let _ = crate::transport::kill_identity(self.pid, idversion);
        }
    }
}

/// The unique id of the live (or unreaped) process at `pid`.
fn uniqueid(pid: u32) -> u64 {
    match crate::transport::identity(pid) {
        Ident::Known { uniqueid, .. } => uniqueid,
        other => panic!("no identity for {pid}: {other:?}"),
    }
}

/// The scan's view of this preview: its root, this test process, our user.
fn preview(root: u32) -> Preview {
    Preview {
        root: uniqueid(root),
        own: std::process::id(),
        uid: rustix::process::getuid().as_raw(),
    }
}

/// The launcher's command, in a process group of its own, so the escapee's
/// group can be told apart from it.
fn leader_command(program: &str) -> Command {
    use std::os::unix::process::CommandExt as _;
    let mut command = Command::new(program);
    command.process_group(0);
    command
}

#[test]
fn the_environment_read_finds_the_exact_marker_in_a_live_child() {
    let id = preview_id("read");
    let mut child = marked_sleep(&id, &[]);
    let pid = child.id();
    assert_eq!(
        crate::transport::marked(pid, &entry(&id), &mut Vec::new()),
        Mark::Present
    );
    let other = entry(&format!("{id}x"));
    assert_eq!(
        crate::transport::marked(pid, &other, &mut Vec::new()),
        Mark::Absent
    );
    assert_eq!(
        crate::transport::marked(std::process::id(), &entry(&id), &mut Vec::new()),
        Mark::Absent,
        "the test process does not carry the child's marker"
    );
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn an_environment_near_the_size_limit_is_never_read_as_absent() {
    let id = preview_id("near");
    // macOS allows 1 MiB of arguments and environment together; a value just
    // under it fills the record, which then reads present or unreadable.
    let mut read = 0;
    for size in [900 * 1024, 1000 * 1024] {
        let mut command = Command::new("/bin/sleep");
        command
            .arg("60")
            .env("PAD", "a".repeat(size))
            .env(super::super::MARK, &id);
        let Ok(mut child) = command.spawn() else {
            // The kernel refused an environment this large (E2BIG): nothing
            // ran, so there is nothing to read.
            continue;
        };
        let mut record = Vec::new();
        let mark = crate::transport::marked(child.id(), &entry(&id), &mut record);
        let wiped = record.len() == 1 << 20 && record.iter().all(|b| *b == 0);
        assert!(wiped, "the whole 1 MiB buffer is wiped after the read");
        assert_ne!(mark, Mark::Absent, "{size} bytes");
        read += 1;
        let _ = child.kill();
        let _ = child.wait();
    }
    assert!(read > 0, "no environment near the limit was ever read");
}

#[test]
fn a_live_double_forked_escapee_is_found_and_killed() {
    let id = preview_id("escapee");
    let dir = tempfile::tempdir().expect("a temp dir");
    let pid_file = dir.path().join("pid");
    // Fork, leave the group with setsid (which must work before the pid is
    // published), fork again, then become `sleep`: the escapee's parent is
    // gone and it is in a session of its own. Its 15 s life, and the
    // fixture guard, end it if the scan does not.
    let script = format!(
        "use POSIX; exit if fork; defined(POSIX::setsid()) or exit 3; exit if fork; \
         open(my $f, '>', '{}') or die; print $f $$; close $f; exec '/bin/sleep', '15';",
        pid_file.display()
    );
    let mut leader = leader_command("/usr/bin/perl")
        .arg("-e")
        .arg(script)
        .env(super::super::MARK, &id)
        .stdin(Stdio::null())
        .spawn()
        .expect("start perl");
    let leader_pid = leader.id();
    let root = preview(leader_pid);
    let _ = leader.wait();
    let escapee = read_pid(&pid_file);
    let _guard = Fixture::at(escapee);
    assert!(detached(escapee, leader_pid), "the escapee left the group");
    let found = scan(&mut Host::new(&id), Kill::Signalled, root);
    let after = crate::transport::identity(escapee);
    // Other tests' processes may keep this scan from settling; the kill is
    // what this row proves, so it counts whether reported killed or signalled.
    let sent = found.killed.contains(&escapee) || found.signalled.contains(&escapee);
    assert!(sent, "{found:?}");
    assert!(
        matches!(after, Ident::Gone | Ident::Known { zombie: true, .. }),
        "{after:?}"
    );
}

/// `path` with every symlink resolved. Seatbelt matches the resolved path,
/// and the temp dir sits under `/var`, a symlink to `/private/var`: a rule
/// written for the unresolved path never matches.
fn resolved(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).expect("resolve the temp dir")
}

/// The run profile for a preview home at `home`, with `protected` denied.
/// Both must be resolved paths (see [`resolved`]).
fn run_profile(home: &Path, protected: &[PathBuf]) -> String {
    phase_profile(home, protected, Reach::Nothing)
}

/// A phase's profile: the run phase reaches nothing, the fetch phase only
/// its proxy port.
fn phase_profile(home: &Path, protected: &[PathBuf], reach: Reach) -> String {
    build(&ProfileInputs {
        home,
        protected,
        reach,
    })
    .expect("the phase profile")
    .text
}

/// A child that sleeps, so its identity can be read and killed.
fn sleeper() -> std::process::Child {
    Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .expect("start sleep")
}

/// The identity of `pid`, which must be a live process.
fn live_identity(pid: u32) -> (u64, u32) {
    match crate::transport::identity(pid) {
        Ident::Known {
            uniqueid,
            idversion,
            zombie: false,
            ..
        } => (uniqueid, idversion),
        other => panic!("{pid} is not alive: {other:?}"),
    }
}

#[test]
fn a_kill_by_identity_lands_and_a_stale_version_kills_nothing() {
    assert!(crate::transport::kill_available(), "macOS 14.4 or later");
    let mut child = sleeper();
    let pid = child.id();
    let (_, version) = live_identity(pid);
    let stale = crate::transport::kill_identity(pid, version.wrapping_add(1));
    assert_eq!(stale, Killed::NoSuchIdentity, "another version is nobody");
    assert!(matches!(child.try_wait(), Ok(None)), "the process lives");
    assert_eq!(crate::transport::kill_identity(pid, version), Killed::Sent);
    let status = child.wait().expect("reap");
    use std::os::unix::process::ExitStatusExt as _;
    assert_eq!(status.signal(), Some(9), "killed by the token");
}

#[test]
fn an_exec_takes_a_new_version_so_the_old_token_kills_nothing() {
    // The shell reads one line, then becomes sleep: one process, one pid,
    // one unique id, a new pid version.
    let mut child = Command::new("/bin/sh")
        .args(["-c", "read _; exec /bin/sleep 30"])
        .stdin(Stdio::piped())
        .spawn()
        .expect("start sh");
    let pid = child.id();
    let (unique, before) = live_identity(pid);
    {
        use std::io::Write as _;
        let mut input = child.stdin.take().expect("its stdin");
        input.write_all(b"go\n").expect("let it exec");
    }
    let started = Instant::now();
    let after = loop {
        let (now_unique, now) = live_identity(pid);
        assert_eq!(now_unique, unique, "exec keeps the unique id");
        if now != before {
            break now;
        }
        assert!(started.elapsed() < PATIENCE, "no exec seen");
        std::thread::sleep(Duration::from_millis(20));
    };
    let old = crate::transport::kill_identity(pid, before);
    assert_eq!(old, Killed::NoSuchIdentity, "the pre-exec token is stale");
    assert!(matches!(child.try_wait(), Ok(None)), "the process lives");
    assert_eq!(crate::transport::kill_identity(pid, after), Killed::Sent);
    let _ = child.wait();
}

#[test]
fn an_unreaped_child_reads_as_a_zombie() {
    let mut child = Command::new("/usr/bin/true").spawn().expect("start true");
    let pid = child.id();
    let started = Instant::now();
    while !matches!(
        crate::transport::identity(pid),
        Ident::Known { zombie: true, .. }
    ) {
        assert!(started.elapsed() < PATIENCE, "never read as a zombie");
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = child.wait();
}

/// A bash probe, builtins only (perl cannot start under the run profile):
/// try to read `canary` and to connect to `port` on loopback, write both
/// answers and its pid to `out`, then become `sleep`.
fn probe(canary: &Path, port: u16, out: &Path) -> String {
    format!(
        "if IFS= read -r _ < '{canary}'; then r=read; else r=denied; fi; \
         if (exec 3<>/dev/tcp/127.0.0.1/{port}) 2>/dev/null; then n=net; else n=denied; fi; \
         echo \"$$ $r $n\" > '{out}.tmp' && /bin/mv '{out}.tmp' '{out}'; \
         exec /bin/sleep 15",
        canary = canary.display(),
        out = out.display(),
    )
}

/// Wait for `out` and split it into the pid and the two answers.
fn answers(out: &Path) -> (u32, String, String) {
    let started = Instant::now();
    loop {
        if let Ok(text) = std::fs::read_to_string(out) {
            let mut parts = text.split_whitespace().map(str::to_owned);
            let pid = parts.next().and_then(|p| p.parse().ok()).expect("a pid");
            let read = parts.next().expect("the read answer");
            let net = parts.next().expect("the connect answer");
            return (pid, read, net);
        }
        assert!(started.elapsed() < PATIENCE, "no answer: {}", out.display());
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn an_escapee_that_drops_its_environment_is_not_found_but_stays_confined() {
    let id = preview_id("cleared");
    let dir = tempfile::tempdir().expect("a temp dir");
    let root = resolved(dir.path());
    let home = root.join("home");
    let secret = root.join("secret");
    std::fs::create_dir_all(&home).expect("the home");
    std::fs::create_dir_all(&secret).expect("the protected dir");
    let canary = secret.join("canary");
    // A whole line: bash's `read` reports failure at an end of file that
    // has no newline, which would read as "denied".
    std::fs::write(&canary, "canary\n").expect("the canary");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a listener");
    let port = listener.local_addr().expect("its port").port();

    // The positive control: outside the profile the same probe reads the
    // canary and connects.
    let control_out = dir.path().join("control");
    let mut control = Command::new("/bin/bash")
        .arg("-c")
        .arg(probe(&canary, port, &control_out))
        .spawn()
        .expect("start the control");
    let (_, read, net) = answers(&control_out);
    let _ = control.kill();
    let _ = control.wait();
    assert_eq!((read.as_str(), net.as_str()), ("read", "net"), "control");

    // Double-fork out of the group, then enter the run profile and clear
    // the environment there, which drops the marker. Perl forks outside the
    // profile only: it cannot start inside it.
    let out = home.join("out");
    let script = "use POSIX; exit if fork; defined(POSIX::setsid()) or exit 3; exit if fork; \
         exec '/usr/bin/sandbox-exec', '-p', $ENV{PROFILE}, \
         '/usr/bin/env', '-i', '/bin/bash', '-c', $ENV{PROBE};";
    let mut leader = leader_command("/usr/bin/perl")
        .arg("-e")
        .arg(script)
        .env("PROFILE", run_profile(&home, std::slice::from_ref(&secret)))
        .env("PROBE", probe(&canary, port, &out))
        .env(super::super::MARK, &id)
        .spawn()
        .expect("start perl");
    let leader_pid = leader.id();
    let root = preview(leader_pid);
    let _ = leader.wait();
    let (escapee, read, net) = answers(&out);
    // Alive and detached before the clean-up, so "not found" says something;
    // the guard (or the probe's 15 s life) ends it afterwards.
    let _guard = Fixture::at(escapee);
    assert!(detached(escapee, leader_pid), "the escapee left the group");
    let found = scan(&mut Host::new(&id), Kill::Signalled, root);
    let sent = found.killed.contains(&escapee) || found.signalled.contains(&escapee);
    assert!(!sent, "no marker, not found");
    assert_eq!(read, "denied", "the protected canary stays unreadable");
    assert_eq!(net, "denied", "no network under the run profile");
}

/// The effective user of a running `pid`, as `ps` prints it.
fn effective_uid(pid: u32) -> Option<u32> {
    let out = Command::new("/bin/ps")
        .args(["-o", "uid=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    String::from_utf8(out.stdout).ok()?.trim().parse().ok()
}

/// How a program started under the run profile ended up.
#[derive(Debug, PartialEq, Eq)]
enum Started {
    /// The exec was refused: `sandbox-exec` said "Operation not permitted".
    Refused,
    /// It ended before it ran for any other reason, with this output.
    Exited(String),
    RanAs(u32),
}

/// The command name of a running `pid`, as `ps` prints it.
fn command_name(pid: u32) -> Option<String> {
    let out = Command::new("/bin/ps")
        .args(["-o", "comm=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    Some(String::from_utf8(out.stdout).ok()?.trim().to_owned())
}

/// Start `program 30` (under the run profile when `profile` is given) and
/// tell a refused exec from a running process and its user. Waits for an
/// event, never a time window: the child exits (refused), or it now runs as
/// `program` (sandbox-exec has exec'd it).
fn start(program: &Path, profile: Option<&str>) -> Started {
    let mut command = match profile {
        Some(text) => {
            let mut c = Command::new("/usr/bin/sandbox-exec");
            c.arg("-p").arg(text).arg(program);
            c
        }
        None => Command::new(program),
    };
    let mut child = command
        .arg("30")
        .stderr(Stdio::piped())
        .spawn()
        .expect("start");
    let name = program
        .file_name()
        .map(|n| n.to_string_lossy().into_owned());
    let started = Instant::now();
    loop {
        if let Ok(Some(_)) = child.try_wait() {
            let mut said = String::new();
            if let Some(mut err) = child.stderr.take() {
                let _ = std::io::Read::read_to_string(&mut err, &mut said);
            }
            return if said.contains("Operation not permitted") {
                Started::Refused
            } else {
                Started::Exited(said)
            };
        }
        let running = command_name(child.id())
            .zip(name.as_deref())
            .is_some_and(|(now, want)| now.ends_with(want));
        if running {
            break;
        }
        assert!(started.elapsed() < PATIENCE, "neither ran nor exited");
        std::thread::sleep(Duration::from_millis(20));
    }
    let uid = effective_uid(child.id());
    let _ = Command::new("/usr/bin/sudo")
        .args(["-n", "/bin/kill", "-9", &child.id().to_string()])
        .status();
    let _ = child.kill();
    let _ = child.wait();
    Started::RanAs(uid.expect("the running program's user"))
}

/// Whether `sudo -n` runs `args`.
fn sudo(args: &[&str]) -> bool {
    Command::new("/usr/bin/sudo")
        .arg("-n")
        .args(args)
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

#[test]
fn a_set_uid_program_under_the_run_profile_is_refused_or_not_elevated() {
    let dir = tempfile::tempdir().expect("a temp dir");
    let home = resolved(dir.path()).join("home");
    std::fs::create_dir_all(&home).expect("the home");
    let plain = home.join("plain-sleep");
    std::fs::copy("/bin/sleep", &plain).expect("copy sleep");
    let fixture = home.join("suid-sleep");
    let fixture_text = fixture.to_string_lossy().into_owned();
    if !(sudo(&["/bin/cp", "/bin/sleep", &fixture_text])
        && sudo(&["/usr/sbin/chown", "root", &fixture_text])
        && sudo(&["/bin/chmod", "4755", &fixture_text]))
    {
        crate::test_wait::skip_or_fail("passwordless sudo, to make the set-uid fixture");
        return;
    }
    let ours = rustix::process::getuid().as_raw();
    assert_ne!(ours, 0, "as root, elevated and not elevated look alike");
    // Control: outside any profile the fixture runs as root.
    assert_eq!(start(&fixture, None), Started::RanAs(0), "the control");
    // Both phases' profiles; the fetch one may reach only its proxy port.
    let profiles = [
        ("run", run_profile(&home, &[])),
        ("fetch", phase_profile(&home, &[], Reach::Proxy { port: 9 })),
    ];
    for (phase, profile) in &profiles {
        // Control: under the profile a plain copy from the same home runs.
        let plain_ran = start(&plain, Some(profile));
        assert_eq!(plain_ran, Started::RanAs(ours), "{phase}");
        match start(&fixture, Some(profile)) {
            Started::Refused => eprintln!("{phase}: set-uid exec refused"),
            Started::RanAs(uid) if uid == ours => eprintln!("{phase}: ran without elevation"),
            // The scan's rule (another effective user = not the preview's)
            // would then miss an escapee: the profile needs a deny first.
            Started::RanAs(uid) => panic!("{phase}: a set-uid program ran elevated (uid {uid})"),
            // Neither refused nor run: the row learned nothing.
            Started::Exited(said) => {
                panic!("{phase}: the set-uid program ended unexplained: {said}")
            }
        }
    }
    let _ = sudo(&["/bin/rm", "-f", &fixture_text]);
}

/// Measurement only, on a throwaway branch: 50 real scans beside a load of
/// about 200 short processes a second under our user. It fails on purpose,
/// so the log shows the numbers.
#[test]
fn measure_settling_under_a_process_load() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let mut root = sleeper();
    let base = preview(root.id());
    let stop = Arc::new(AtomicBool::new(false));
    let started_procs = Arc::new(AtomicUsize::new(0));
    let load: Vec<_> = (0..4)
        .map(|_| {
            let (stop, count) = (stop.clone(), started_procs.clone());
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    let _ = Command::new("/usr/bin/true").status();
                    count.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(15));
                }
            })
        })
        .collect();
    std::thread::sleep(Duration::from_secs(1));
    let load_start = Instant::now();
    let before = started_procs.load(Ordering::SeqCst);
    let mut passes = Vec::new();
    let mut times = Vec::new();
    let mut deadline = 0;
    let mut why = std::collections::BTreeMap::<&str, usize>::new();
    for _ in 0..50 {
        let began = Instant::now();
        let found = scan(&mut Host::new("measure"), Kill::Signalled, base);
        let took = began.elapsed();
        passes.push(found.passes);
        if found.clean {
            times.push(took);
        } else {
            deadline += 1;
        }
        for reason in found.why {
            *why.entry(reason).or_default() += 1;
        }
    }
    let rate =
        (started_procs.load(Ordering::SeqCst) - before) as f64 / load_start.elapsed().as_secs_f64();
    stop.store(true, Ordering::SeqCst);
    for thread in load {
        let _ = thread.join();
    }
    let _ = root.kill();
    let _ = root.wait();
    passes.sort_unstable();
    times.sort_unstable();
    let median_time = times.get(times.len() / 2);
    panic!(
        "MEASURED load {rate:.0} procs/s; passes median {} max {}; clean {} \
         (median time {median_time:?}, max {:?}); deadline {deadline}; reasons {why:?}",
        passes[passes.len() / 2],
        passes[passes.len() - 1],
        times.len(),
        times.last(),
    );
}
