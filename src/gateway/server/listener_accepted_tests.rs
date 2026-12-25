// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Compiled for tests only. A row cannot reach the server's end of its own
//! connection, so the listener announces what it left each socket with.

use std::net::SocketAddr;
use std::sync::LazyLock;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::sync::broadcast;

#[derive(Clone, Copy, Debug)]
struct Announced {
    server: SocketAddr,
    client: SocketAddr,
    at_once: bool,
}

/// Room for every connection the rows of one test process open at a time.
static ANNOUNCED: LazyLock<broadcast::Sender<Announced>> =
    LazyLock::new(|| broadcast::channel(4096).0);

pub(super) fn announce(socket: &TcpStream) {
    let read = || -> std::io::Result<Announced> {
        Ok(Announced {
            server: socket.local_addr()?,
            client: socket.peer_addr()?,
            at_once: socket.nodelay()?,
        })
    };
    if let Ok(announced) = read() {
        // Nobody listens in the rows that do not ask.
        let _ = ANNOUNCED.send(announced);
    }
}

/// Opens a connection to `listener` and tells whether its accepted socket was
/// left with `TCP_NODELAY`. Both ends must match: another row's connection may
/// come from the same client port.
pub(in crate::gateway::server) async fn left_with_nodelay(listener: SocketAddr) -> bool {
    let mut announced = ANNOUNCED.subscribe();
    let ours = TcpStream::connect(listener).await.expect("connects");
    let (server, client) = (
        ours.peer_addr().expect("a server end"),
        ours.local_addr().expect("a client end"),
    );
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let next = announced.recv().await.expect("the sender is static");
            if next.server == server && next.client == client {
                return next.at_once;
            }
        }
    })
    .await
    .expect("the listener accepts within the hang guard")
}
