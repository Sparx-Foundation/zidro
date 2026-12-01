//! The streamable HTTP transport, reduced to what a local tool server needs:
//! `POST /mcp` with one JSON-RPC message (or a batch) answers with JSON.
//! There is no event stream; the server never sends requests of its own.
//!
//! It only listens on 127.0.0.1 and refuses requests from web pages (by
//! their `Origin`) and from other host names (DNS rebinding), so that a
//! website open in a browser can't reach it.

use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use tiny_http::{Header, Method, Request, Response};

use super::protocol;
use super::tools::Tools;

/// Largest request body: scripts can be long, but not this long.
const MAX_BODY: u64 = 16 * 1024 * 1024;

pub struct Server {
    pub port: u16,
    http: Arc<tiny_http::Server>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Server {
    pub fn start(port: u16, tools: Arc<Tools>) -> Result<Server, String> {
        let http = tiny_http::Server::http(("127.0.0.1", port)).map_err(|e| e.to_string())?;
        // Port 0 picks a free one (tests).
        let port = http.server_addr().to_ip().map_or(port, |a| a.port());
        let http = Arc::new(http);
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let (http, stop) = (http.clone(), stop.clone());
            std::thread::Builder::new()
                .name("mcp server".into())
                .spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        match http.recv_timeout(Duration::from_millis(250)) {
                            Ok(Some(request)) => {
                                let tools = tools.clone();
                                // A scan or a script can take a while; other calls shouldn't wait for it.
                                let _ = std::thread::Builder::new()
                                    .name("mcp request".into())
                                    .spawn(move || serve(request, port, &tools));
                            }
                            Ok(None) => {}
                            Err(_) => break,
                        }
                    }
                })
                .map_err(|e| e.to_string())?
        };
        Ok(Server { port, http, stop, thread: Some(thread) })
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.http.unblock();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn header<'a>(request: &'a Request, name: &'static str) -> Option<&'a str> {
    request.headers().iter().find(|h| h.field.equiv(name)).map(|h| h.value.as_str())
}

/// What to answer, before the body is read.
pub fn check(
    method: &str,
    url: &str,
    host: Option<&str>,
    origin: Option<&str>,
    content_type: Option<&str>,
    port: u16,
) -> Result<(), (u16, &'static str)> {
    let path = url.split('?').next().unwrap_or(url);
    if path != "/mcp" && path != "/" {
        return Err((404, "not found: the MCP endpoint is /mcp"));
    }
    if !host.is_some_and(|h| is_local_host(h, port)) {
        return Err((403, "forbidden: wrong Host"));
    }
    if origin.is_some_and(|o| !is_local_origin(o)) {
        return Err((403, "forbidden: requests from web pages are not allowed"));
    }
    match method {
        "POST" => {}
        // No server-sent event stream: the spec's answer for GET is 405.
        _ => return Err((405, "method not allowed: use POST")),
    }
    // Also keeps browsers from sending a "simple" cross-site POST.
    if !content_type
        .is_some_and(|c| c.split(';').next().is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json")))
    {
        return Err((415, "unsupported media type: send application/json"));
    }
    Ok(())
}

/// `127.0.0.1:<port>`, `localhost:<port>` or `[::1]:<port>`.
fn is_local_host(host: &str, port: u16) -> bool {
    let host = host.trim().to_ascii_lowercase();
    let (name, p) = match host.rsplit_once(':') {
        Some((n, p)) if !n.is_empty() && !p.contains(']') => (n.to_owned(), Some(p.to_owned())),
        _ => (host.clone(), None),
    };
    let local = matches!(name.as_str(), "127.0.0.1" | "localhost" | "[::1]");
    local && p.is_none_or(|p| p == port.to_string())
}

/// An `Origin` of a page served from this machine.
fn is_local_origin(origin: &str) -> bool {
    let o = origin.trim().to_ascii_lowercase();
    let Some(rest) = o.strip_prefix("http://").or_else(|| o.strip_prefix("https://")) else { return false };
    let host = rest.split('/').next().unwrap_or(rest);
    let name = match host.rsplit_once(':') {
        Some((n, p)) if p.chars().all(|c| c.is_ascii_digit()) => n,
        _ => host,
    };
    matches!(name, "127.0.0.1" | "localhost" | "[::1]")
}

fn json_header() -> Header {
    Header::from_bytes("Content-Type", "application/json").expect("valid header")
}

fn serve(mut request: Request, port: u16, tools: &Tools) {
    let method = match request.method() {
        Method::Post => "POST",
        Method::Get => "GET",
        Method::Delete => "DELETE",
        _ => "OTHER",
    };
    let checked = check(
        method,
        request.url(),
        header(&request, "Host"),
        header(&request, "Origin"),
        header(&request, "Content-Type"),
        port,
    );
    if let Err((status, text)) = checked {
        let mut response = Response::from_string(text).with_status_code(status);
        if status == 405 {
            response = response.with_header(Header::from_bytes("Allow", "POST").expect("valid header"));
        }
        let _ = request.respond(response);
        return;
    }
    let mut body = String::new();
    if request.as_reader().take(MAX_BODY).read_to_string(&mut body).is_err() {
        let _ = request.respond(Response::from_string("the body must be UTF-8 JSON").with_status_code(400));
        return;
    }
    let call = |name: &str, args: &serde_json::Map<String, serde_json::Value>| tools.call(name, args);
    let _ = match protocol::handle_text(&body, &call) {
        Some(answer) => request.respond(Response::from_string(answer.to_string()).with_header(json_header())),
        // Only notifications or responses: accepted, nothing to say.
        None => request.respond(Response::empty(202)),
    };
}
