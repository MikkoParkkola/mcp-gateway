// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! One keep-alive HTTP/1.1 connection that costs the machine as little as
//! possible: the load generator shares its cores with the gateway it times.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Where the calls go and what every request carries.
#[derive(Clone)]
pub struct Target {
    /// `host:port`.
    pub address: String,
    path: String,
    headers: String,
}

impl Target {
    /// Reads `http://host:port/path`; `headers` are full `Name: value` lines.
    pub fn new<'a>(
        url: &str,
        protocol: &str,
        headers: impl Iterator<Item = &'a str>,
    ) -> Result<Self, String> {
        let rest = url
            .strip_prefix("http://")
            .ok_or("--url must start with http://")?;
        let (address, path) = rest
            .split_once('/')
            .map_or((rest, "/".to_owned()), |(a, p)| (a, format!("/{p}")));
        let mut lines = format!(
            "Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\nMCP-Protocol-Version: {protocol}\r\n"
        );
        for header in headers {
            lines.push_str(header);
            lines.push_str("\r\n");
        }
        Ok(Self {
            address: address.to_owned(),
            path,
            headers: lines,
        })
    }

    /// Adds a header every later request carries.
    pub fn add_header(&mut self, name: &str, value: &str) {
        for part in [name, ": ", value, "\r\n"] {
            self.headers.push_str(part);
        }
    }
}

/// An answer's status, the session it names, and where its body is.
pub struct Answer {
    /// HTTP status code.
    pub status: u16,
    /// `Mcp-Session-Id`, when the answer sets one.
    pub session: Option<String>,
}

/// An open connection and its buffers, reused for every call.
pub struct Connection {
    stream: TcpStream,
    out: Vec<u8>,
    raw: Vec<u8>,
    /// Body of the last answer, with any chunk framing removed.
    pub body: Vec<u8>,
}

impl Connection {
    /// Connects without Nagle's delay.
    pub async fn open(address: &str) -> std::io::Result<Self> {
        let stream = TcpStream::connect(address).await?;
        stream.set_nodelay(true)?;
        Ok(Self {
            stream,
            out: Vec::with_capacity(4096),
            raw: Vec::with_capacity(16 * 1024),
            body: Vec::with_capacity(16 * 1024),
        })
    }

    /// Posts `body` and reads the whole answer into [`Self::body`].
    pub async fn post(&mut self, target: &Target, body: &str) -> Result<Answer, String> {
        use std::io::Write as _;
        self.out.clear();
        let _ = write!(
            self.out,
            "POST {} HTTP/1.1\r\nHost: {}\r\n{}Content-Length: {}\r\n\r\n{body}",
            target.path,
            target.address,
            target.headers,
            body.len()
        );
        let sent = self.stream.write_all(&self.out).await;
        sent.map_err(|e| format!("send: {e}"))?;
        self.read_answer().await
    }

    async fn read_answer(&mut self) -> Result<Answer, String> {
        self.raw.clear();
        self.body.clear();
        let head_end = loop {
            if let Some(at) = find(&self.raw, b"\r\n\r\n", 0) {
                break at + 4;
            }
            self.fill().await?;
        };
        let head = String::from_utf8_lossy(&self.raw[..head_end]).into_owned();
        let status = head
            .split(' ')
            .nth(1)
            .and_then(|code| code.parse().ok())
            .ok_or("answer without a status")?;
        let field = |name: &str| {
            head.lines().find_map(|line| {
                let (key, value) = line.split_once(':')?;
                key.eq_ignore_ascii_case(name).then(|| value.trim())
            })
        };
        let session = field("mcp-session-id").map(ToOwned::to_owned);
        if field("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
            self.read_chunks(head_end).await?;
        } else {
            let length: usize = field("content-length")
                .map_or(Ok(0), str::parse)
                .map_err(|_| "bad content-length")?;
            while self.raw.len() < head_end + length {
                self.fill().await?;
            }
            self.body
                .extend_from_slice(&self.raw[head_end..head_end + length]);
        }
        Ok(Answer { status, session })
    }

    async fn read_chunks(&mut self, mut at: usize) -> Result<(), String> {
        loop {
            let line_end = loop {
                if let Some(end) = find(&self.raw, b"\r\n", at) {
                    break end;
                }
                self.fill().await?;
            };
            let size = std::str::from_utf8(&self.raw[at..line_end])
                .ok()
                .and_then(|text| text.split(';').next())
                .and_then(|text| usize::from_str_radix(text.trim(), 16).ok())
                .ok_or("bad chunk size")?;
            let start = line_end + 2;
            while self.raw.len() < start + size + 2 {
                self.fill().await?;
            }
            self.body.extend_from_slice(&self.raw[start..start + size]);
            at = start + size + 2;
            if size == 0 {
                return Ok(());
            }
        }
    }

    async fn fill(&mut self) -> Result<(), String> {
        match self.stream.read_buf(&mut self.raw).await {
            Ok(0) => Err("connection closed mid-answer".to_owned()),
            Ok(_) => Ok(()),
            Err(e) => Err(format!("read: {e}")),
        }
    }
}

/// Where `needle` first starts in `hay` at or after `from`.
pub fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    let at = memchr::memmem::find(hay.get(from..)?, needle)?;
    Some(at + from)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn answered_with(reply: &'static str) -> (Result<Answer, String>, String) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut seen = [0_u8; 4096];
            let _ = stream.read(&mut seen).await.unwrap();
            // Two writes, so the reader meets a split answer.
            let (left, right) = reply.split_at(reply.len() / 2);
            stream.write_all(left.as_bytes()).await.unwrap();
            stream.flush().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            stream.write_all(right.as_bytes()).await.unwrap();
        });
        let target = Target::new(&format!("http://{address}/mcp"), "x", std::iter::empty());
        let mut connection = Connection::open(&address).await.unwrap();
        let answer = connection.post(&target.unwrap(), "{}").await;
        server.await.unwrap();
        let body = String::from_utf8_lossy(&connection.body).into_owned();
        (answer, body)
    }

    #[tokio::test]
    async fn a_chunked_answer_is_joined_and_its_session_kept() {
        let (answer, body) = answered_with(
            "HTTP/1.1 200 OK\r\nmcp-session-id: s1\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
        )
        .await;
        let answer = answer.unwrap();
        assert_eq!((answer.status, body.as_str()), (200, "hello world"));
        assert_eq!(answer.session.as_deref(), Some("s1"));
    }

    #[tokio::test]
    async fn a_sized_answer_is_read_to_its_length() {
        let (answer, body) =
            answered_with("HTTP/1.1 503 Busy\r\nContent-Length: 4\r\n\r\nbusy").await;
        assert_eq!((answer.unwrap().status, body.as_str()), (503, "busy"));
    }
}
