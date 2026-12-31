// HTTP/1 relaying: message heads are parsed, bodies are streamed as they come.
use anyhow::Result;
use std::io;
use std::sync::Mutex;
use std::time::Duration;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadHalf,
    WriteHalf,
};
use tokio::time::Instant;

const MAX_HEAD_BYTES: usize = 64 * 1024;
const BUFFER_BYTES: usize = 64 * 1024;

pub trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

/// A connection whose buffered bytes are never lost between two steps.
pub struct Conn {
    pub reader: BufReader<ReadHalf<Box<dyn Io>>>,
    pub writer: WriteHalf<Box<dyn Io>>,
}

impl Conn {
    pub fn new(stream: impl Io + 'static) -> Self {
        let (reader, writer) = tokio::io::split(Box::new(stream) as Box<dyn Io>);
        Conn {
            reader: BufReader::with_capacity(BUFFER_BYTES, reader),
            writer,
        }
    }
}

/// Start line and headers. Bytes map one to one to chars (Latin-1), so that
/// non-ASCII header values are forwarded unchanged.
#[derive(Debug)]
pub struct Head {
    pub start_line: String,
    pub headers: Vec<(String, String)>,
}

impl Head {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn status(&self) -> Option<u16> {
        self.start_line.split_whitespace().nth(1)?.parse().ok()
    }

    /// Removes the headers that only concern one connection.
    pub fn strip_hop_by_hop(&mut self) {
        let named: Vec<String> = self
            .get_all("connection")
            .flat_map(|value| value.split(','))
            .map(|name| name.trim().to_ascii_lowercase())
            .collect();
        self.headers.retain(|(key, _)| {
            let key = key.to_ascii_lowercase();
            // The framing headers are kept: bodies are relayed as they are.
            let framing = matches!(key.as_str(), "transfer-encoding" | "content-length");
            let hop = matches!(
                key.as_str(),
                "connection"
                    | "proxy-connection"
                    | "keep-alive"
                    | "proxy-authorization"
                    | "te"
                    | "upgrade"
            );
            framing || (!hop && !named.contains(&key))
        });
    }

    pub fn is_chunked(&self) -> bool {
        self.get_all("transfer-encoding")
            .any(|value| value.to_ascii_lowercase().contains("chunked"))
    }

    fn content_length(&self) -> Result<Option<u64>> {
        self.get("content-length")
            .map(|value| {
                value
                    .parse()
                    .map_err(|_| anyhow::anyhow!("Invalid Content-Length: {}", value))
            })
            .transpose()
    }

    pub fn request_framing(&self) -> Result<Framing> {
        if self.is_chunked() {
            return Ok(Framing::Chunked);
        }
        Ok(Framing::Length(self.content_length()?.unwrap_or(0)))
    }

    pub fn response_framing(&self, head_request: bool) -> Result<Framing> {
        if head_request || matches!(self.status(), Some(100..=199 | 204 | 304)) {
            return Ok(Framing::Length(0));
        }
        if self.is_chunked() {
            return Ok(Framing::Chunked);
        }
        Ok(self
            .content_length()?
            .map_or(Framing::UntilClose, Framing::Length))
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut text = format!("{}\r\n", self.start_line);
        for (key, value) in &self.headers {
            text.push_str(&format!("{}: {}\r\n", key, value));
        }
        text.push_str("\r\n");
        text.chars().map(|c| c as u8).collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    Length(u64),
    Chunked,
    UntilClose,
}

/// Remembers when bytes last moved, to detect stalled transfers without
/// limiting the total duration of a long one.
pub struct Activity(Mutex<Instant>);

impl Activity {
    pub fn new() -> Self {
        Activity(Mutex::new(Instant::now()))
    }

    fn touch(&self) {
        *self.0.lock().unwrap() = Instant::now();
    }

    /// Completes once nothing has moved for `limit`.
    pub async fn idle_for(&self, limit: Duration) {
        loop {
            let deadline = *self.0.lock().unwrap() + limit;
            if deadline <= Instant::now() {
                return;
            }
            tokio::time::sleep_until(deadline).await;
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CopyError {
    #[error("read error: {0}")]
    Read(io::Error),
    #[error("write error: {0}")]
    Write(io::Error),
}

async fn read_line<R: AsyncBufRead + Unpin>(reader: &mut R, limit: usize) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(line);
        }
        let end = available.iter().position(|&b| b == b'\n').map(|p| p + 1);
        let used = end.unwrap_or(available.len());
        if line.len() + used > limit {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
        }
        line.extend_from_slice(&available[..used]);
        reader.consume(used);
        if end.is_some() {
            return Ok(line);
        }
    }
}

/// Reads a message head. `None` means the peer closed without sending one.
pub async fn read_head<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<Option<Head>> {
    let mut start_line = None;
    let mut headers = Vec::new();
    let mut size = 0;

    loop {
        let raw = read_line(reader, MAX_HEAD_BYTES).await?;
        if raw.is_empty() && start_line.is_none() {
            return Ok(None);
        }
        if raw.last() != Some(&b'\n') {
            anyhow::bail!("Connection closed before end of headers");
        }
        size += raw.len();
        if size > MAX_HEAD_BYTES {
            anyhow::bail!("HTTP headers too large");
        }

        let line: String = raw.iter().map(|&b| b as char).collect();
        let line = line.trim_end_matches(['\r', '\n']);
        match (line.is_empty(), start_line.is_some()) {
            // Tolerate blank lines before the start line
            (true, false) => {}
            (true, true) => break,
            (false, false) => start_line = Some(line.to_string()),
            (false, true) => {
                if let Some((key, value)) = line.split_once(':') {
                    headers.push((key.trim().to_string(), value.trim().to_string()));
                }
            }
        }
    }

    Ok(start_line.map(|start_line| Head { start_line, headers }))
}

async fn write<W: AsyncWrite + Unpin>(writer: &mut W, bytes: &[u8]) -> Result<(), CopyError> {
    writer.write_all(bytes).await.map_err(CopyError::Write)
}

/// Copies `length` bytes, or everything until the end of the stream.
async fn copy_bytes<R, W>(
    reader: &mut R,
    writer: &mut W,
    length: Option<u64>,
    activity: &Activity,
) -> Result<(), CopyError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut left = length;
    while left != Some(0) {
        let available = reader.fill_buf().await.map_err(CopyError::Read)?;
        if available.is_empty() {
            return match left {
                None => Ok(()),
                Some(_) => Err(CopyError::Read(io::ErrorKind::UnexpectedEof.into())),
            };
        }
        let used = left.map_or(available.len(), |n| n.min(available.len() as u64) as usize);
        activity.touch();
        write(writer, &available[..used]).await?;
        activity.touch();
        reader.consume(used);
        left = left.map(|n| n - used as u64);
    }
    Ok(())
}

/// Copies one message body without decoding it or keeping it in memory.
pub async fn copy_body<R, W>(
    reader: &mut R,
    writer: &mut W,
    framing: Framing,
    activity: &Activity,
) -> Result<(), CopyError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    match framing {
        Framing::Length(length) => copy_bytes(reader, writer, Some(length), activity).await?,
        Framing::UntilClose => copy_bytes(reader, writer, None, activity).await?,
        Framing::Chunked => loop {
            let line = read_line(reader, 8 * 1024).await.map_err(CopyError::Read)?;
            let size = parse_chunk_size(&line).ok_or_else(|| {
                CopyError::Read(io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))
            })?;
            write(writer, &line).await?;

            if size > 0 {
                // The chunk is followed by CRLF
                copy_bytes(reader, writer, Some(size), activity).await?;
                let end = read_line(reader, 2).await.map_err(CopyError::Read)?;
                if end != b"\r\n" {
                    return Err(CopyError::Read(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid chunk terminator",
                    )));
                }
                write(writer, &end).await?;
                continue;
            }

            // Trailers, up to the blank line
            loop {
                let line = read_line(reader, 8 * 1024).await.map_err(CopyError::Read)?;
                if line.last() != Some(&b'\n') {
                    return Err(CopyError::Read(io::ErrorKind::UnexpectedEof.into()));
                }
                write(writer, &line).await?;
                if line == b"\r\n" || line == b"\n" {
                    break;
                }
            }
            break;
        },
    }
    writer.flush().await.map_err(CopyError::Write)
}

fn parse_chunk_size(line: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(line).ok()?.strip_suffix('\n')?;
    let digits = text.split(';').next()?.trim();
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(digits, 16).ok()
}

/// Copies until the end of the stream, then closes the other side for writing.
pub async fn pump<R, W>(reader: &mut R, writer: &mut W, activity: &Activity) -> Result<(), CopyError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    copy_bytes(reader, writer, None, activity).await?;
    writer.shutdown().await.map_err(CopyError::Write)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn copy(raw: &[u8]) -> (Result<(), CopyError>, Vec<u8>, Vec<u8>) {
        let mut reader = raw;
        let mut out = Vec::new();
        let result = copy_body(&mut reader, &mut out, Framing::Chunked, &Activity::new()).await;
        (result, out, reader.to_vec())
    }

    #[tokio::test]
    async fn chunked_body_is_copied_and_stops_at_its_end() {
        let body = b"5;foo=bar\r\nHello\r\n6\r\n World\r\n0\r\nX-Test: ok\r\n\r\n";
        let raw = [&body[..], b"NEXT"].concat();
        let (result, out, rest) = copy(&raw).await;
        result.unwrap();
        assert_eq!(out, body);
        assert_eq!(rest, b"NEXT");
    }

    #[tokio::test]
    async fn broken_chunked_bodies_are_errors() {
        for raw in [&b"4\r\nWiki\r\n5\r\nped"[..], b"4\r\nWikiXX0\r\n\r\n", b"-1\r\n", b"\r\n", b"0\r\n"] {
            assert!(copy(raw).await.0.is_err(), "{:?}", raw);
        }
    }

    #[tokio::test]
    async fn heads_keep_unusual_bytes_and_lose_hop_by_hop_headers() {
        let raw = b"GET / HTTP/1.1\r\nConnection: X-Hop, close\r\nX-Hop: 1\r\nX-Name: \xe9\r\nProxy-Authorization: Basic eA==\r\n\r\n";
        let mut head = read_head(&mut &raw[..]).await.unwrap().unwrap();
        head.strip_hop_by_hop();
        assert_eq!(head.encode(), b"GET / HTTP/1.1\r\nX-Name: \xe9\r\n\r\n");
    }
}
