// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a process under the run profile cannot reach: a loopback listener
//! (M9), this machine's own address (M9b), a path beside its home (M11) and
//! a process outside the sandbox (M10). Each row proves the program inside
//! ran and tried (`denied_with`), and has its control outside.

use std::net::{IpAddr, TcpListener, UdpSocket};
use std::process::{Child, Command, Stdio};

use super::super::{Rig, denied_with, err, required, rig};

/// `nc -v -z` to `host:port`, inside: it ran, tried and failed in its own
/// words, naming the port; the listener, if any, saw nothing.
fn nc_denied(rig: &Rig, host: &str, port: &str) -> String {
    let connect = ["/usr/bin/nc", "-v", "-z", "-w", "2", host, port];
    denied_with(rig, &connect, "nc", &[port])
}

/// The same `nc` outside, for the controls.
fn nc_outside(host: &str, port: &str) -> std::process::Output {
    Command::new("/usr/bin/nc")
        .args(["-v", "-z", "-w", "2", host, port])
        .output()
        .unwrap()
}

/// M9: the run profile has no network rule, so a connect to a listener on
/// loopback is refused; the listener sees no connection. Outside, the same
/// connect reaches it.
#[test]
fn m9_the_run_phase_cannot_reach_a_loopback_listener() {
    let rig = rig();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    nc_denied(&rig, "127.0.0.1", &port);
    assert!(
        listener.accept().is_err(),
        "the listener saw a connection from inside"
    );
    let outside = nc_outside("127.0.0.1", &port);
    assert!(outside.status.success(), "control: {}", err(&outside));
}

/// Kills "a package reads a cloud machine's credentials": the run phase's
/// connect to the metadata address is refused by the profile itself, in words
/// no missing or silent server gives, so the row means the same on any host.
#[test]
fn the_run_phase_cannot_reach_the_cloud_metadata_address() {
    let said = nc_denied(&rig(), "169.254.169.254", "80");
    assert!(said.contains("Operation not permitted"), "{said}");
}

/// This machine's own non-loopback address, found without sending anything:
/// a UDP socket "connected" to a documentation address only asks the route
/// table which local address it would use. `None` when there is no route.
fn own_address() -> Option<IpAddr> {
    let probe = UdpSocket::bind("0.0.0.0:0").ok()?;
    probe.connect("192.0.2.1:9").ok()?;
    let ip = probe.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

/// M9b: the same on this machine's own non-loopback address, which tells
/// "not allowed" from "nobody there" with no host off this machine: on a
/// closed port there, outside gets the kernel's "Connection refused" and
/// inside the connect is stopped before any answer; a listener there is
/// reached from outside and sees nothing from inside. A machine with no
/// such address skips this row (a failure in required mode); M9 still
/// covers the rule.
#[test]
fn m9b_the_run_phase_cannot_reach_its_own_address() {
    let rig = rig();
    let Some(ip) = own_address() else {
        // Required mode (CI) fails here instead of passing by not running.
        required::skip_or_fail("a non-loopback address on this machine (M9 covers the rule)");
        return;
    };
    let host = ip.to_string();
    // A port that was free a moment ago: bound, read, closed at once.
    let closed = TcpListener::bind((ip, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
        .to_string();
    let nobody = err(&nc_outside(&host, &closed));
    assert!(nobody.contains("Connection refused"), "control: {nobody}");
    let said = nc_denied(&rig, &host, &closed);
    assert!(
        !said.contains("Connection refused"),
        "inside got an answer: {said}"
    );

    let listener = TcpListener::bind((ip, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let open = listener.local_addr().unwrap().port().to_string();
    nc_denied(&rig, &host, &open);
    assert!(
        listener.accept().is_err(),
        "the listener saw a connection from inside"
    );
    let outside = nc_outside(&host, &open);
    assert!(outside.status.success(), "control: {}", err(&outside));
}

/// M11: a write outside the home, beside it, is refused in `touch`'s own
/// words naming the path, and leaves no file; outside, the same write works.
#[test]
fn m11_the_run_phase_cannot_write_outside_its_home() {
    let rig = rig();
    let beside = rig.home.parent().unwrap().join("written-from-inside");
    let path = beside.to_str().unwrap();
    let said = denied_with(&rig, &["/usr/bin/touch", path], "touch", &[path]);
    assert!(said.contains("Operation not permitted"), "{said}");
    assert!(!beside.exists(), "the file exists");
    let outside = Command::new("/usr/bin/touch").arg(path).output().unwrap();
    assert!(outside.status.success(), "control: {}", err(&outside));
    assert!(beside.exists(), "the control wrote nothing");
}

/// A process outside the sandbox, ended and reaped on every path out.
struct Outsider(Child);

impl Drop for Outsider {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// M10: signals reach only the same sandbox, so even a liveness probe
/// (`kill -0`) of a process outside is refused in `kill`'s own words naming
/// the pid; outside, the same probe of that process works.
#[test]
fn m10_the_run_phase_cannot_signal_a_process_outside() {
    let rig = rig();
    let sleeper = Command::new("/bin/sleep")
        .arg("60")
        .stdin(Stdio::null())
        .spawn() // spawn-check: not the gateway: the outside process the row signals
        .unwrap();
    let mut outsider = Outsider(sleeper);
    let pid = outsider.0.id().to_string();
    let probe = ["/bin/kill", "-0", pid.as_str()];
    let said = denied_with(&rig, &probe, "kill", &[pid.as_str()]);
    assert!(said.contains("Operation not permitted"), "{said}");
    let alive = outsider.0.try_wait().unwrap().is_none();
    assert!(alive, "the outsider ended");

    let outside = Command::new(probe[0]).args(&probe[1..]).output().unwrap();
    assert!(outside.status.success(), "control: {}", err(&outside));
    let _ = outsider.0.kill();
    let _ = outsider.0.wait();
}
