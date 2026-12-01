//! `zidro mcp [--port <port>]`: an MCP server on stdin and stdout for
//! clients that start local commands, such as Claude Desktop. It forwards
//! every message to the server in the running Zidro window, so it shares
//! that window's session.
//!
//! When Zidro isn't running (or its server is off) it still answers, so the
//! client can connect: the tools are listed and every call says what to do.

use std::io::{BufRead, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use super::{Settings, protocol, tools};

const OFFLINE: &str = "Zidro is not reachable. Start Zidro and turn on \"MCP server\" in its settings \
(gear icon, top right); then call the tool again.";

/// Runs until stdin closes and returns the exit code.
pub fn run(args: &[String]) -> i32 {
    let mut port = std::env::var("ZIDRO_MCP_PORT").ok().and_then(|p| p.parse().ok());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--port" | "-p" => port = it.next().and_then(|p| p.parse().ok()),
            "--help" | "-h" => {
                eprintln!("zidro mcp [--port <port>]: an MCP server on stdio, for Claude Desktop and other clients");
                return 0;
            }
            _ => {}
        }
    }
    let port = port.unwrap_or_else(|| Settings::load().port);

    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let answer = match post(port, &line) {
            Ok(body) => body,
            Err(_) => offline(&line),
        };
        let answer = answer.trim();
        if !answer.is_empty() {
            // One message per line: the server's JSON never contains raw newlines.
            if writeln!(stdout, "{answer}").and_then(|_| stdout.flush()).is_err() {
                break;
            }
        }
    }
    0
}

/// The answer when the window can't be reached.
fn offline(line: &str) -> String {
    let call = |_: &str, _: &serde_json::Map<String, serde_json::Value>| Ok(tools::result(OFFLINE.to_owned(), true));
    protocol::handle_text(line, &call).map(|v| v.to_string()).unwrap_or_default()
}

/// Sends one message to the app's server and returns the response body;
/// empty for notifications.
pub fn post(port: u16, body: &str) -> std::io::Result<String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    write!(
        stream,
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\n\
         Accept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    stream.flush()?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    parse_response(&raw)
}

/// The body of an HTTP response: 2xx only, chunked or not.
pub fn parse_response(raw: &[u8]) -> std::io::Result<String> {
    let bad = |what: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, what.to_owned());
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| bad("no HTTP header"))?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let mut body = raw[split + 4..].to_vec();
    let status: u16 = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).ok_or_else(|| bad("no status"))?;
    let chunked = head.lines().any(|l| {
        let l = l.to_ascii_lowercase();
        l.starts_with("transfer-encoding:") && l.contains("chunked")
    });
    if chunked {
        body = dechunk(&body).ok_or_else(|| bad("bad chunked body"))?;
    }
    let text = String::from_utf8(body).map_err(|_| bad("body is not UTF-8"))?;
    if !(200..300).contains(&status) {
        return Err(std::io::Error::other(format!("HTTP {status}: {text}")));
    }
    Ok(text)
}

fn dechunk(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let end = data.windows(2).position(|w| w == b"\r\n")?;
        let size_text = std::str::from_utf8(&data[..end]).ok()?;
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        data = &data[end + 2..];
        if size == 0 {
            return Some(out);
        }
        out.extend_from_slice(data.get(..size)?);
        data = data.get(size + 2..)?;
    }
}
