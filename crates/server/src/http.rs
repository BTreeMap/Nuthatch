//! HTTP/1.1 requests in, responses out. One buffer each way, no copies between.

use crate::file;
use httparse::{EMPTY_HEADER, Status};

const MAX_HEAD: usize = 16 << 10;
/// Without a valid token. Sign-in and join requests are small.
pub const MAX_OPEN_BODY: usize = 64 << 10;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Method {
    Get,
    Post,
    Put,
    Delete,
    Options,
}

/// Headers the server reads, borrowed from the read buffer.
#[derive(Default)]
pub struct Headers<'a> {
    /// what follows `Bearer `
    pub token: &'a [u8],
    pub origin: &'a [u8],
    pub device_type: &'a [u8],
    pub if_none_match: &'a [u8],
    /// `Sec-WebSocket-Key` of an upgrade
    pub socket_key: &'a [u8],
    /// a file, in a body too large to wait for
    form: bool,
}

pub struct Request<'a> {
    pub method: Method,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: Headers<'a>,
    pub body: &'a [u8],
    pub close: bool,
}

pub enum Parsed<'a> {
    /// `total` bytes make this request, zero while unknown
    Partial {
        total: usize,
        token: &'a [u8],
        expects: bool,
    },
    Whole(Request<'a>, usize),
    /// A form, once its head is there. The body begins after `head` bytes and has `length`.
    Form {
        request: Request<'a>,
        head: usize,
        length: usize,
        expects: bool,
    },
    /// refused; the connection closes after this status
    Bad(u16),
}

/// `most`: bytes the body may have, unless it is a form.
pub fn parse(buf: &[u8], most: usize) -> Parsed<'_> {
    let mut slots = [EMPTY_HEADER; 64];
    let mut raw = httparse::Request::new(&mut slots);
    let head = match raw.parse(buf) {
        Ok(Status::Complete(n)) if n <= MAX_HEAD => n,
        Ok(Status::Partial) if buf.len() < MAX_HEAD => {
            return Parsed::Partial { total: 0, token: &[], expects: false };
        }
        Ok(_) | Err(httparse::Error::TooManyHeaders) => return Parsed::Bad(431),
        Err(_) => return Parsed::Bad(400),
    };
    let method = match raw.method {
        Some("GET" | "HEAD") => Method::Get,
        Some("POST") => Method::Post,
        Some("PUT") => Method::Put,
        Some("DELETE") => Method::Delete,
        Some("OPTIONS") => Method::Options,
        _ => return Parsed::Bad(405),
    };
    // a HEAD answered with a body would put the connection out of step
    let mut close = raw.version == Some(0) || raw.method == Some("HEAD");
    let mut length: Option<usize> = None;
    let mut expects = false;
    let mut h = Headers::default();
    for header in raw.headers.iter() {
        let v = header.value;
        let is = |name: &str| header.name.eq_ignore_ascii_case(name);
        match header.name.len() {
            6 if is("origin") => h.origin = v,
            6 if is("expect") => expects = v.eq_ignore_ascii_case(b"100-continue"),
            10 if is("connection") => close |= v.eq_ignore_ascii_case(b"close"),
            11 if is("device-type") => h.device_type = v,
            12 if is("content-type") => {
                h.form = v.len() >= 19 && v[..19].eq_ignore_ascii_case(b"multipart/form-data");
            }
            13 if is("authorization") => {
                if v.len() > 7 && v[..7].eq_ignore_ascii_case(b"bearer ") {
                    h.token = &v[7..];
                }
            }
            13 if is("if-none-match") => h.if_none_match = v,
            14 if is("content-length") => {
                let n = std::str::from_utf8(v).ok().filter(|v| v.bytes().all(|b| b.is_ascii_digit()));
                match n.and_then(|v| v.parse().ok()) {
                    // two lengths, or an unreadable one: proxies might not agree where the request ends
                    Some(n) if length.is_none() => length = Some(n),
                    _ => return Parsed::Bad(400),
                }
            }
            17 if is("sec-websocket-key") => h.socket_key = v,
            17 if is("transfer-encoding") => return Parsed::Bad(411),
            _ => {}
        }
    }
    let length = length.unwrap_or(0);
    // a form has a little around its file
    if length > if h.form { file::LARGEST + (64 << 10) } else { most } {
        return Parsed::Bad(413);
    }
    let total = head + length;
    let target = raw.path.unwrap_or("/");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if h.form {
        let request = Request { method, path, query, headers: h, body: &[], close };
        return Parsed::Form { request, head, length, expects: expects && buf.len() == head };
    }
    if buf.len() < total {
        return Parsed::Partial { total, token: h.token, expects };
    }
    Parsed::Whole(Request { method, path, query, headers: h, body: &buf[head..total], close }, total)
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "200 OK",
        204 => "204 No Content",
        302 => "302 Found",
        304 => "304 Not Modified",
        400 => "400 Bad Request",
        401 => "401 Unauthorized",
        403 => "403 Forbidden",
        404 => "404 Not Found",
        405 => "405 Method Not Allowed",
        411 => "411 Length Required",
        413 => "413 Content Too Large",
        429 => "429 Too Many Requests",
        431 => "431 Request Header Fields Too Large",
        503 => "503 Service Unavailable",
        _ => "500 Internal Server Error",
    }
}

/// Writes one response into a connection's buffer. The body is written in place, after a length
/// field wide enough for any body; the digits go in at the end.
pub struct Reply<'a> {
    pub out: &'a mut Vec<u8>,
    /// origin of an app outside a browser extension, answered with CORS headers
    pub origin: Option<&'static str>,
    pub close: bool,
}

impl<'a> Reply<'a> {
    pub fn new(out: &'a mut Vec<u8>, origin: Option<&'static str>, close: bool) -> Self {
        Reply { out, origin, close }
    }

    fn head(&mut self, status: u16, kind: &str, extra: &[&str]) -> usize {
        let out = &mut *self.out;
        out.extend_from_slice(b"HTTP/1.1 ");
        out.extend_from_slice(reason(status).as_bytes());
        if !kind.is_empty() {
            out.extend_from_slice(b"\r\ncontent-type: ");
            out.extend_from_slice(kind.as_bytes());
        }
        if let Some(origin) = self.origin {
            out.extend_from_slice(
                b"\r\naccess-control-allow-credentials: true\r\naccess-control-allow-origin: ",
            );
            out.extend_from_slice(origin.as_bytes());
        }
        if self.close {
            out.extend_from_slice(b"\r\nconnection: close");
        }
        for line in extra {
            out.extend_from_slice(b"\r\n");
            out.extend_from_slice(line.as_bytes());
        }
        if matches!(status, 204 | 304) {
            out.extend_from_slice(b"\r\n\r\n");
            return out.len();
        }
        out.extend_from_slice(b"\r\ncontent-length:           \r\n\r\n");
        out.len()
    }

    /// Writes the length of the body, which starts at `body`.
    fn length(&mut self, body: usize, mut n: usize) {
        let mut at = body - 5;
        loop {
            self.out[at] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
            at -= 1;
        }
    }

    pub fn write(&mut self, status: u16, kind: &str, extra: &[&str], body: impl FnOnce(&mut Vec<u8>)) {
        let at = self.head(status, kind, extra);
        body(self.out);
        self.length(at, self.out.len() - at);
    }

    /// The head of a file whose `length` bytes follow by and by. A browser must not take it for a page.
    pub fn file(&mut self, length: usize) {
        let extra = ["cache-control: no-store", "x-content-type-options: nosniff"];
        let at = self.head(200, "application/octet-stream", &extra);
        self.length(at, length);
    }

    /// Vault data and tokens: nobody on the way may keep a copy.
    pub fn json(&mut self, body: impl FnOnce(&mut Vec<u8>)) {
        self.write(200, "application/json; charset=utf-8", &["cache-control: no-store"], body);
    }

    pub fn empty(&mut self) {
        self.write(200, "", &["cache-control: no-store"], |_| {});
    }

    pub fn bare(&mut self, status: u16, extra: &[&str]) {
        self.head(status, "", extra);
    }

    /// The error shape every app reads.
    pub fn error(&mut self, status: u16, message: &str) {
        self.write(status, "application/json; charset=utf-8", &["cache-control: no-store"], |out| {
            let text = serde_json::to_string(message).expect("strings serialize");
            for part in [
                r#"{"error":"invalid_grant","error_description":"#,
                &text,
                r#","message":"#,
                &text,
                r#","errorModel":{"message":"#,
                &text,
                r#","object":"error"},"validationErrors":{"":["#,
                &text,
                r#"]},"object":"error"}"#,
            ] {
                out.extend_from_slice(part.as_bytes());
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn whole(text: &str) -> (Request<'_>, usize) {
        match parse(text.as_bytes(), 1 << 20) {
            Parsed::Whole(r, n) => (r, n),
            Parsed::Partial { .. } | Parsed::Form { .. } => panic!("partial"),
            Parsed::Bad(s) => panic!("bad {s}"),
        }
    }

    fn bad(text: &str) -> u16 {
        match parse(text.as_bytes(), 1 << 20) {
            Parsed::Bad(s) => s,
            _ => panic!("accepted"),
        }
    }

    #[test]
    fn reads_a_request_and_leaves_the_next() {
        let text = "PUT /api/x?a=b HTTP/1.1\r\nAuthorization: bearer tok\r\nContent-Length: 2\r\n\r\nhiGET /";
        let (r, n) = whole(text);
        assert_eq!((r.method, r.path, r.query, r.headers.token), (Method::Put, "/api/x", "a=b", &b"tok"[..]));
        assert_eq!((r.body, n), (&b"hi"[..], text.len() - 5));
    }

    #[test]
    fn partial_body_says_how_much_is_needed() {
        let text = "POST / HTTP/1.1\r\nAuthorization: Bearer t\r\nExpect: 100-continue\r\nContent-Length: 9\r\n\r\nhi";
        match parse(text.as_bytes(), 1 << 20) {
            Parsed::Partial { total, token, expects } => {
                assert_eq!((total, token, expects), (text.len() + 7, &b"t"[..], true));
            }
            _ => panic!(),
        }
    }

    #[test]
    fn refuses_what_proxies_may_read_differently() {
        assert_eq!(bad("POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nhi"), 400);
        assert_eq!(bad("POST / HTTP/1.1\r\nContent-Length: +2\r\n\r\nhi"), 400);
        assert_eq!(bad("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"), 411);
        assert_eq!(bad("POST / HTTP/1.1\r\nContent-Length: 99999999999\r\n\r\n"), 413);
        assert_eq!(bad("TRACE / HTTP/1.1\r\n\r\n"), 405);
        assert_eq!(bad(&format!("GET / HTTP/1.1\r\nx: {}\r\n\r\n", "y".repeat(MAX_HEAD))), 431);
    }

    #[test]
    fn length_field_holds_the_body_length() {
        for n in [0, 9, 10, 12_345] {
            let mut out = Vec::new();
            Reply::new(&mut out, None, false).json(|b| b.resize(b.len() + n, b'x'));
            let text = String::from_utf8(out).unwrap();
            let (head, body) = text.split_once("\r\n\r\n").unwrap();
            let length = head.lines().find_map(|l| l.strip_prefix("content-length:")).unwrap();
            assert_eq!((length.trim().parse(), body.len()), (Ok(n), n));
        }
    }
}
