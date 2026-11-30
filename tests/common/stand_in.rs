// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A loopback stand-in for a gateway. Every connection is counted; on each one
//! it reads one HTTP request, keeps its method, target, headers and body, and
//! then either sends the scripted answer or hangs up without a reply. Rows that
//! must see "nothing was sent" read the connection count, which also counts a
//! connection the client opened and abandoned.
#![allow(dead_code, reason = "each test crate uses part of the stand-in")]

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

/// One request as it arrived.
#[derive(Clone, Debug)]
pub struct Request {
    pub method: String,
    /// The path with its query, as sent.
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    /// The first header of this name, compared without case.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// What the stand-in does once it has read a request.
#[derive(Clone, Debug)]
pub enum Reply {
    /// Send this status with this JSON body.
    Answer(u16, String),
    /// Close the connection without answering: the reply is lost.
    HangUp,
}

/// What the stand-in saw by the time it was stopped.
#[derive(Debug)]
pub struct Seen {
    pub connections: usize,
    pub requests: Vec<Request>,
}

/// The listener: counts connections, keeps requests, answers as scripted.
pub struct StandIn {
    addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<Request>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl StandIn {
    /// Starts listening on a free loopback port; `reply` picks the answer to
    /// each request it reads.
    pub fn start(reply: impl Fn(&Request) -> Reply + Send + 'static) -> Self {
        let socket = TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
        let addr = socket.local_addr().expect("local address");
        let connections = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (counter, kept, stopping) = (
            Arc::clone(&connections),
            Arc::clone(&requests),
            Arc::clone(&stop),
        );
        let thread = std::thread::spawn(move || {
            while let Ok((conn, _)) = socket.accept() {
                if stopping.load(Ordering::SeqCst) {
                    break;
                }
                counter.fetch_add(1, Ordering::SeqCst);
                if let Some(request) = read_request(&conn) {
                    let answer = reply(&request);
                    kept.lock().expect("the request list").push(request);
                    if let Reply::Answer(status, body) = answer {
                        let _ = write_answer(&conn, status, &body);
                    }
                }
                drop(conn);
            }
        });
        Self {
            addr,
            connections,
            requests,
            stop,
            thread: Some(thread),
        }
    }

    /// A stand-in that hangs up on every request.
    pub fn hanging_up() -> Self {
        Self::start(|_| Reply::HangUp)
    }

    /// A stand-in that gives every request the same answer.
    pub fn answering(status: u16, body: &str) -> Self {
        let body = body.to_owned();
        Self::start(move |_| Reply::Answer(status, body.clone()))
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Stops listening and returns what arrived.
    pub fn finish(mut self) -> Seen {
        self.stop.store(true, Ordering::SeqCst);
        let _wake = TcpStream::connect(self.addr);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let requests = std::mem::take(&mut *self.requests.lock().expect("the request list"));
        Seen {
            connections: self.connections.load(Ordering::SeqCst),
            requests,
        }
    }
}

/// Reads the request line, the headers and a `Content-Length` body. A client
/// that sends nothing within the bound counts as a connection with no request.
fn read_request(conn: &TcpStream) -> Option<Request> {
    // limit-under-test (a loopback client writes its request at once): a peer silent this long sent nothing.
    conn.set_read_timeout(Some(Duration::from_secs(10))).ok()?;
    let mut reader = BufReader::new(conn);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let mut parts = line.split_whitespace();
    let (method, target) = (parts.next()?.to_owned(), parts.next()?.to_owned());
    let mut headers = Vec::new();
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header).ok()? == 0 || header.trim_end().is_empty() {
            break;
        }
        if let Some((name, value)) = header.trim_end().split_once(':') {
            headers.push((name.trim().to_owned(), value.trim().to_owned()));
        }
    }
    let length = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = vec![0; length];
    reader.read_exact(&mut body).ok()?;
    Some(Request {
        method,
        target,
        headers,
        body,
    })
}

/// Sends `status` with `body` as JSON and asks the client to close.
fn write_answer(mut conn: &TcpStream, status: u16, body: &str) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status} Stand-in\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    conn.write_all(head.as_bytes())?;
    conn.write_all(body.as_bytes())?;
    conn.flush()
}
