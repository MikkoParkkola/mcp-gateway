// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS front: one loopback port for the front's life (each row builds
//! its own front, and the holder's rows prove one front is kept), one fetch
//! slot, and every connection decided by the attached proxy's own service.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpStream;

use super::super::front::{Front, Holder};
use super::{GLOBAL, begin, connect_bytes, read_head, rig, status, tunnel_echoes};
use crate::preview_sandbox::Refusal;

fn front() -> Front {
    Front::bind().expect("the front binds its loopback pair")
}

fn far() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(60)
}

/// Connect to the front's IPv4 listener and send `bytes`.
async fn open(front: &Front, bytes: &[u8]) -> TcpStream {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, front.port()));
    let mut s = TcpStream::connect(addr)
        .await
        .expect("connect to the front");
    s.write_all(bytes).await.expect("write the request");
    s
}

/// The status the front's connection answers `bytes` with.
async fn answer(front: &Front, bytes: &[u8]) -> u16 {
    status(&read_head(&mut open(front, bytes).await).await)
}

/// Kills "every fetch binds its own front": the holder binds once, and every
/// later fetch gets that same front and port, which is what lets one fetch
/// profile rule name the port for the gateway's whole life.
#[tokio::test]
async fn the_holder_keeps_one_front_for_every_fetch() {
    let holder = Holder::new();
    let first = holder.get(Front::bind).await.expect("first bind");
    let port = first.port();
    let again = holder
        .get(|| panic!("a held front is bound again"))
        .await
        .expect("held");
    assert!(std::ptr::eq(first, again), "the same front");
    assert_eq!(again.port(), port);
}

/// Kills "a failed bind is kept": the fetch that met it is refused by name,
/// and the next fetch binds afresh.
#[tokio::test]
async fn a_failed_bind_is_not_kept() {
    let holder = Holder::new();
    let refused = holder
        .get(|| Err(std::io::Error::other("no port")))
        .await
        .map(|_| ())
        .expect_err("a failed bind refuses");
    assert_eq!(
        refused,
        Refusal::Step("opening the fetch proxy's loopback port (no port)".to_owned())
    );
    holder.get(Front::bind).await.expect("the next fetch binds");
}

#[tokio::test]
async fn the_attached_proxy_answers_every_request_through_the_front() {
    let rig = rig().await;
    let front = front();
    let cred = begin(&rig);
    let _held = front.attach(&rig.proxy, far()).await.expect("slot");
    let auth = cred.basic();

    let before = rig.proxy.served();
    let mut s = open(
        &front,
        &connect_bytes("registry.npmjs.org:443", Some(&auth)),
    )
    .await;
    assert_eq!(
        status(&read_head(&mut s).await),
        200,
        "an allowed name is tunnelled"
    );
    assert!(
        tunnel_echoes(&mut s).await,
        "the tunnel reaches the upstream"
    );
    assert_eq!(
        rig.proxy.served(),
        before + 1,
        "one connection, one hand-off"
    );

    assert_eq!(
        answer(&front, &connect_bytes("example.com:443", Some(&auth))).await,
        403,
        "a name off the list is refused"
    );
    assert_eq!(rig.proxy.served(), before + 2);

    *rig.interfaces.0.lock().expect("lock") = Some(vec![(GLOBAL, 32)]);
    assert_eq!(
        answer(
            &front,
            &connect_bytes("registry.npmjs.org:443", Some(&auth))
        )
        .await,
        403,
        "a name resolving to one of the host's own addresses is refused"
    );
    assert_eq!(rig.proxy.served(), before + 3);
}

#[tokio::test]
async fn with_nothing_attached_the_front_answers_407_and_keeps_its_port() {
    let rig = rig().await;
    let front = front();
    let port = front.port();
    assert_ne!(port, 0);
    for addr in front.local_addrs() {
        assert!(addr.ip().is_loopback(), "{addr} is not a loopback address");
        assert_eq!(addr.port(), port, "{addr} is not on the front's one port");
    }
    let cred = begin(&rig);
    let auth = cred.basic();
    let request = connect_bytes("registry.npmjs.org:443", Some(&auth));
    assert_eq!(answer(&front, &request).await, 407, "nothing attached yet");

    let held = front.attach(&rig.proxy, far()).await.expect("slot");
    assert_eq!(answer(&front, &request).await, 200);
    drop(held);

    assert_eq!(front.port(), port, "the port outlives the fetch");
    assert_eq!(answer(&front, &request).await, 407, "detached again");
    assert_eq!(
        rig.connect.dials().len(),
        1,
        "only the attached request dialled"
    );
    assert_eq!(rig.proxy.served(), 1, "a detached front hands nothing over");
}

#[tokio::test]
async fn one_fetch_at_a_time_holds_the_slot_on_one_port() {
    let (a, b) = (rig().await, rig().await);
    let front = front();
    let port = front.port();
    let first = front.attach(&a.proxy, far()).await.expect("first slot");
    let second = front.attach(&b.proxy, far());
    tokio::pin!(second);
    assert!(
        tokio::time::timeout(Duration::from_millis(300), &mut second)
            .await
            .is_err(),
        "the second fetch waits while the first holds the slot"
    );
    drop(first);
    let _second = tokio::time::timeout(Duration::from_secs(10), second)
        .await
        .expect("the second fetch proceeds once the first lets go")
        .expect("second slot");
    assert_eq!(front.port(), port, "both fetches use the one port");
}

#[tokio::test]
async fn a_fetch_still_waiting_at_its_deadline_is_refused_by_name() {
    let (a, b) = (rig().await, rig().await);
    let front = front();
    let _first = front.attach(&a.proxy, far()).await.expect("first slot");
    let soon = tokio::time::Instant::now() + Duration::from_millis(200);
    let Err(Refusal::Step(text)) = front.attach(&b.proxy, soon).await else {
        panic!("a fetch past its deadline must get a step refusal");
    };
    assert!(
        text.contains("waited for the fetch slot") && text.contains("another preview"),
        "the refusal must say it waited for a slot another preview held: {text}"
    );
}

#[tokio::test]
async fn an_idle_front_refuses_a_fetch_whose_time_has_already_run_out() {
    let (a, b) = (rig().await, rig().await);
    let front = front();
    let cred = begin(&a);
    let Err(Refusal::Step(text)) = front.attach(&a.proxy, tokio::time::Instant::now()).await else {
        panic!("a fetch whose deadline has passed must not attach");
    };
    assert!(
        text.contains("time ran out") && !text.contains("another preview"),
        "an idle slot is not blamed on another preview: {text}"
    );
    let request = connect_bytes("registry.npmjs.org:443", Some(&cred.basic()));
    assert_eq!(
        answer(&front, &request).await,
        407,
        "the refused fetch's proxy was never attached"
    );
    assert!(
        front.attach(&b.proxy, far()).await.is_ok(),
        "the refused fetch left the slot free"
    );
}

#[tokio::test]
async fn a_fetch_that_panics_frees_the_slot() {
    let (a, b) = (rig().await, rig().await);
    let front = front();
    let held = front.attach(&a.proxy, far()).await.expect("first slot");
    let soon = || tokio::time::Instant::now() + Duration::from_millis(200);
    assert!(
        front.attach(&b.proxy, soon()).await.is_err(),
        "the slot is held before the panic"
    );
    let crashed = tokio::spawn(async move {
        let _held = held;
        panic!("a fetch that fails while it holds the slot");
    })
    .await;
    assert!(crashed.is_err(), "the task panicked");
    assert!(
        front.attach(&b.proxy, far()).await.is_ok(),
        "the panicked fetch released the slot"
    );
}

#[tokio::test]
async fn detaching_shuts_tunnels_already_open_and_ends_the_credential() {
    let rig = rig().await;
    let front = front();
    let cred = begin(&rig);
    let held = front.attach(&rig.proxy, far()).await.expect("slot");
    let request = connect_bytes("registry.npmjs.org:443", Some(&cred.basic()));
    let mut tunnel = open(&front, &request).await;
    assert_eq!(status(&read_head(&mut tunnel).await), 200);
    assert!(tunnel_echoes(&mut tunnel).await, "the tunnel is open");
    drop(held);
    assert!(
        !tunnel_echoes(&mut tunnel).await,
        "a tunnel opened before the detach is shut by it"
    );
    assert!(
        rig.proxy.live_credential().is_none(),
        "the detached proxy's fetch has ended"
    );
}

/// IPv6 loopback works here, checked without the front: bind a listener.
fn ipv6_loopback_works() -> bool {
    std::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0)).is_ok()
}

#[tokio::test]
async fn where_ipv6_loopback_works_the_front_answers_on_it_too() {
    if !ipv6_loopback_works() {
        return;
    }
    let rig = rig().await;
    let front = front();
    let v6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, front.port()));
    assert!(
        front.local_addrs().contains(&v6),
        "no listener on [::1] at the front's port: {:?}",
        front.local_addrs()
    );
    let cred = begin(&rig);
    let _held = front.attach(&rig.proxy, far()).await.expect("slot");
    let mut s = TcpStream::connect(v6).await.expect("connect over IPv6");
    let request = connect_bytes("registry.npmjs.org:443", Some(&cred.basic()));
    s.write_all(&request).await.expect("write the request");
    assert_eq!(status(&read_head(&mut s).await), 200, "served over IPv6");
}

#[tokio::test]
async fn an_earlier_fetch_credential_is_refused_during_a_later_fetch() {
    let (a, b) = (rig().await, rig().await);
    let front = front();
    let old = begin(&a);
    drop(front.attach(&a.proxy, far()).await.expect("first slot"));
    let new = begin(&b);
    let _held = front.attach(&b.proxy, far()).await.expect("second slot");
    let old_request = connect_bytes("registry.npmjs.org:443", Some(&old.basic()));
    let new_request = connect_bytes("registry.npmjs.org:443", Some(&new.basic()));
    assert_eq!(
        answer(&front, &old_request).await,
        407,
        "the earlier credential"
    );
    assert_eq!(
        answer(&front, &new_request).await,
        200,
        "the live fetch's own"
    );
}
