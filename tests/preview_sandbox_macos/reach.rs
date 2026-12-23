// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a process under the run profile cannot reach: a loopback listener
//! (M9), a closed port, which it cannot even ask (M9b), a path beside its
//! home (M11) and a process outside the sandbox (M10). Each with its
//! control outside.

use std::net::{IpAddr, TcpListener, UdpSocket};
use std::process::{Child, Command, Stdio};

use super::super::{err, inside, required, rig};

/// M9: the run profile has no network rule, so a connect to a listener on
/// loopback is refused; the listener sees no connection. Outside, the same
/// connect reaches it.
#[test]
fn m9_the_run_phase_cannot_reach_a_loopback_listener() {
    let rig = rig();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let connect = ["/usr/bin/nc", "-z", "-w", "2", "127.0.0.1", port.as_str()];

    let out = inside(&rig, &connect);
    assert!(!out.status.success(), "connected inside: {}", err(&out));
    let reached = listener.accept().is_ok();
    assert!(!reached, "the listener saw a connection from inside");

    let outside = Command::new(connect[0])
        .args(&connect[1..])
        .output()
        .unwrap();
    assert!(outside.status.success(), "control: {}", err(&outside));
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
    let ask = [
        "/usr/bin/nc",
        "-v",
        "-z",
        "-w",
        "2",
        host.as_str(),
        closed.as_str(),
    ];
    let outside = Command::new(ask[0]).args(&ask[1..]).output().unwrap();
    let nobody = err(&outside);
    assert!(nobody.contains("Connection refused"), "control: {nobody}");
    let out = inside(&rig, &ask);
    let said = err(&out);
    assert!(!out.status.success(), "connected inside: {said}");
    assert!(
        !said.contains("Connection refused"),
        "inside got an answer: {said}"
    );

    let listener = TcpListener::bind((ip, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let open = listener.local_addr().unwrap().port().to_string();
    let reach = ["/usr/bin/nc", "-z", "-w", "2", host.as_str(), open.as_str()];
    let out = inside(&rig, &reach);
    assert!(!out.status.success(), "connected inside: {}", err(&out));
    assert!(
        listener.accept().is_err(),
        "the listener saw a connection from inside"
    );
    let outside = Command::new(reach[0]).args(&reach[1..]).output().unwrap();
    assert!(outside.status.success(), "control: {}", err(&outside));
}

/// M11: a write outside the home, beside it, is refused and leaves no file;
/// outside, the same write works.
#[test]
fn m11_the_run_phase_cannot_write_outside_its_home() {
    let rig = rig();
    let beside = rig.home.parent().unwrap().join("written-from-inside");
    let write = ["/usr/bin/touch", beside.to_str().unwrap()];
    let out = inside(&rig, &write);
    let said = err(&out);
    assert!(!out.status.success(), "wrote outside the home: {said}");
    assert!(said.contains("Operation not permitted"), "{said}");
    assert!(!beside.exists(), "the file exists");
    let outside = Command::new(write[0]).args(&write[1..]).output().unwrap();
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
/// (`kill -0`) of a process outside is refused; outside, the same probe of
/// that process works.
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

    let out = inside(&rig, &probe);
    let said = err(&out);
    assert!(!out.status.success(), "signalled from inside: {said}");
    assert!(said.contains("Operation not permitted"), "{said}");
    assert!(
        outsider.0.try_wait().unwrap().is_none(),
        "the outsider ended"
    );

    let outside = Command::new(probe[0]).args(&probe[1..]).output().unwrap();
    assert!(outside.status.success(), "control: {}", err(&outside));
    let _ = outsider.0.kill();
    let _ = outsider.0.wait();
}
