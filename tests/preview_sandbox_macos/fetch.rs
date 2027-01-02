// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A fetch step through the shipped helper: its plan arrives on standard
//! input, its target finds nothing there, and the one place it can connect
//! is the proxy's port. A system tool stands in for npm, under the same
//! profile npm gets.

use std::io::Write as _;
use std::net::TcpListener;
use std::process::{Command, Output, Stdio};

use super::{Rig, err, helper_given, plan, rig};

/// `target` run by the helper as a fetch step whose proxy is at `port`.
fn fetching(rig: &Rig, port: u16, target: &[&str]) -> Output {
    let trust = rig.home.join(".trust");
    std::fs::create_dir_all(&trust).unwrap();
    let mut plan = plan(rig, target, &[], 30);
    plan["profile"]["proxy"] = port.into();
    plan["profile"]["trust"] = trust.to_str().unwrap().into();
    let home = tempfile::tempdir().unwrap();
    let mut child = helper_given("-", home.path(), "")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn() // spawn-check: waits for exit: wait_with_output below
        .unwrap();
    // Taken, written and dropped: the helper reads to the end of its input.
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(plan.to_string().as_bytes()).unwrap();
    drop(stdin);
    child.wait_with_output().unwrap()
}

/// Kills "npm can read what is left of the plan" and "npm waits on an open
/// input": `cat` reads its standard input to the end, which is at once.
#[test]
fn a_fetch_steps_target_finds_its_input_ended() {
    let out = fetching(&rig(), 9, &["/bin/cat"]);
    assert!(out.status.success(), "{}", err(&out));
    assert!(out.stdout.is_empty(), "{:?}", out.stdout);
}

/// The arguments of one connect with nothing sent, which gives up in 2 s.
fn connect<'a>(host: &'a str, port: &'a str) -> [&'a str; 7] {
    ["/usr/bin/nc", "-v", "-z", "-w", "2", host, port]
}

/// `host`:`port` is out of reach of a fetch step whose proxy is at `proxy`;
/// what `nc` said about it.
fn unreached(rig: &Rig, proxy: u16, host: &str, port: &str) -> String {
    let out = fetching(rig, proxy, &connect(host, port));
    let said = err(&out);
    assert!(!out.status.success(), "{host}:{port} was reached");
    assert!(said.contains("nc:"), "nc never ran: {said}");
    said
}

/// The same connect outside the sandbox works.
fn reached_outside(host: &str, port: &str) {
    let [nc, args @ ..] = connect(host, port);
    let out = Command::new(nc).args(args).output().unwrap();
    assert!(out.status.success(), "control {host}:{port}: {}", err(&out));
}

/// FETCH.6. Kills "the fetch profile opens loopback, or the network": the
/// proxy's port is reached, while a second port on either loopback address,
/// an address off this machine and a name lookup are each refused. The two
/// listeners are reached from outside, and saw nothing from inside.
#[test]
fn a_fetch_step_reaches_the_proxys_port_and_nothing_else() {
    let rig = rig();
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = proxy.local_addr().unwrap().port();
    let at_proxy = fetching(&rig, port, &connect("127.0.0.1", &port.to_string()));
    assert!(at_proxy.status.success(), "{}", err(&at_proxy));

    for host in ["127.0.0.1", "::1"] {
        let other = TcpListener::bind((host, 0)).unwrap();
        other.set_nonblocking(true).unwrap();
        let second = other.local_addr().unwrap().port().to_string();
        let said = unreached(&rig, port, host, &second);
        assert!(said.contains("Operation not permitted"), "{said}");
        assert!(other.accept().is_err(), "{host}: a connection came through");
        reached_outside(host, &second);
    }

    // A documentation address, and the one clouds serve a machine's
    // credentials from: whether or not anything answers there, only the
    // profile says no in these words.
    for (host, at) in [("192.0.2.1", "443"), ("169.254.169.254", "80")] {
        let said = unreached(&rig, port, host, at);
        assert!(said.contains("Operation not permitted"), "{host}: {said}");
    }

    // The proxy's own port by name: reached outside, so inside it is the
    // lookup that fails.
    let said = unreached(&rig, port, "localhost", &port.to_string());
    assert!(said.contains("getaddrinfo"), "{said}");
    reached_outside("localhost", &port.to_string());
}
