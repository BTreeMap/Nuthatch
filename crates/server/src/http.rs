//! What this server reads of a request, and the shapes of its answers.

use crate::file;
pub use nuthatch_http::request::Method;
use nuthatch_http::request::{self, Head};
use nuthatch_http::response::Response;

/// Without valid token.
pub const MAX_OPEN_BODY: usize = 64 << 10;

#[derive(Default)]
pub struct Headers<'a> {
    /// behind `Bearer `
    pub token: &'a [u8],
    pub origin: &'a [u8],
    pub device_type: &'a [u8],
    /// app's own version, `2026.11.2`
    pub version: &'a [u8],
    pub if_none_match: &'a [u8],
    pub socket_key: &'a [u8],
    /// file, in body too large to wait for
    form: bool,
}

impl<'a> Headers<'a> {
    fn take(&mut self, name: &str, value: &'a [u8]) {
        // spelled as Cloudflare's tunnel does: then one quick comparison is enough
        let same = |a: &[u8], b: &[u8]| a == b || a.eq_ignore_ascii_case(b);
        let is = |known: &str| same(name.as_bytes(), known.as_bytes());
        let starts = |with: &[u8]| value.get(..with.len()).is_some_and(|v| same(v, with));
        match name.len() {
            6 if is("Origin") => self.origin = value,
            11 if is("Device-Type") => self.device_type = value,
            12 if is("Content-Type") => self.form = starts(b"multipart/form-data"),
            13 if is("Authorization") && starts(b"Bearer ") => self.token = &value[7..],
            13 if is("If-None-Match") => self.if_none_match = value,
            17 if is("Sec-Websocket-Key") => self.socket_key = value,
            24 if is("Bitwarden-Client-Version") => self.version = value,
            _ => {}
        }
    }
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
    /// `total` zero: unknown yet
    Partial {
        total: usize,
        token: &'a [u8],
        expects: bool,
    },
    Whole(Request<'a>, usize),
    /// Body begins after `head` bytes.
    Form {
        request: Request<'a>,
        head: usize,
        length: usize,
        expects: bool,
    },
    /// connection closes after this status
    Bad(u16),
}

/// `most`: bytes of body, unless form.
pub fn parse(buf: &[u8], most: usize) -> Parsed<'_> {
    let mut headers = Headers::default();
    let head = match request::parse(buf, |name, value| headers.take(name, value)) {
        request::Parsed::Whole(head) => head,
        request::Parsed::Partial => return Parsed::Partial { total: 0, token: &[], expects: false },
        request::Parsed::Bad(status) => return Parsed::Bad(status),
    };
    let Head { method, path, query, head_len, body_len, close, expects_continue: expects } = head;
    // form has a little around its file
    if body_len > if headers.form { file::LARGEST + (64 << 10) } else { most } {
        return Parsed::Bad(413);
    }
    if headers.form {
        let request = Request { method, path, query, headers, body: &[], close };
        return Parsed::Form {
            request,
            head: head_len,
            length: body_len,
            expects: expects && buf.len() == head_len,
        };
    }
    let total = head_len + body_len;
    match buf.get(head_len..total) {
        Some(body) => Parsed::Whole(Request { method, path, query, headers, body, close }, total),
        None => Parsed::Partial { total, token: headers.token, expects },
    }
}

/// How any answer to a request has to leave.
#[derive(Clone, Copy)]
pub struct Manner {
    /// app outside browser extension: gets CORS headers
    pub origin: Option<&'static str>,
    pub close: bool,
}

impl Manner {
    /// To request that was not read to its end.
    pub const LAST: Manner = Manner { origin: None, close: true };
}

const JSON: &str = "application/json; charset=utf-8";
/// Vault data and tokens: nobody on the way may keep a copy.
const PRIVATE: &[&str] = &["cache-control: no-store"];

pub struct Reply<'a> {
    pub out: &'a mut Vec<u8>,
    manner: Manner,
}

impl<'a> Reply<'a> {
    pub fn new(out: &'a mut Vec<u8>, manner: Manner) -> Self {
        Reply { out, manner }
    }

    fn start(&mut self, status: u16, kind: &str, extra: &[&str]) -> Response<'_> {
        let mut response = Response::new(self.out, status);
        if !kind.is_empty() {
            response = response.field(&["content-type: ", kind]);
        }
        if let Some(origin) = self.manner.origin {
            response = response
                .field(&["access-control-allow-credentials: true"])
                .field(&["access-control-allow-origin: ", origin]);
        }
        if self.manner.close {
            response = response.field(&["connection: close"]);
        }
        extra.iter().fold(response, |response, field| response.field(&[field]))
    }

    pub fn write(&mut self, status: u16, kind: &str, extra: &[&str], body: impl FnOnce(&mut Vec<u8>)) {
        self.start(status, kind, extra).body(body);
    }

    /// `length` bytes follow by and by. Browser must not take it for page.
    pub fn file(&mut self, length: usize) {
        let extra = ["cache-control: no-store", "x-content-type-options: nosniff"];
        self.start(200, "application/octet-stream", &extra).body_len(length);
    }

    pub fn json(&mut self, body: impl FnOnce(&mut Vec<u8>)) {
        self.write(200, JSON, PRIVATE, body);
    }

    pub fn empty(&mut self) {
        self.write(200, "", PRIVATE, |_| {});
    }

    /// Status without body.
    pub fn bare(&mut self, status: u16, extra: &[&str]) {
        self.start(status, "", extra).bare();
    }

    pub fn error(&mut self, status: u16, message: &str) {
        self.refuse(status, "refused", message);
    }

    /// As in OAuth. Every app deletes its vault on it, and on no other answer: only for session whose end is on record.
    pub fn ended(&mut self, message: &str) {
        self.refuse(400, "invalid_grant", message);
    }

    /// Shape every app reads.
    fn refuse(&mut self, status: u16, error: &str, message: &str) {
        self.write(status, JSON, PRIVATE, |out| {
            let text = serde_json::to_string(message).expect("strings serialize");
            for part in [
                r#"{"error":""#,
                error,
                r#"","error_description":"#,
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

    #[test]
    fn reads_a_request_and_leaves_the_next() {
        let text = "PUT /api/x?a=b HTTP/1.1\r\nAuthorization: bearer tok\r\nContent-Length: 2\r\n\r\nhiGET /";
        let Parsed::Whole(r, n) = parse(text.as_bytes(), 2) else { panic!() };
        assert_eq!((r.method, r.path, r.query, r.headers.token), (Method::Put, "/api/x", "a=b", &b"tok"[..]));
        assert_eq!((r.body, n), (&b"hi"[..], text.len() - 5));
        assert!(matches!(parse(text.as_bytes(), 1), Parsed::Bad(413)));
    }

    #[test]
    fn partial_body_says_how_much_is_needed() {
        let text = "POST / HTTP/1.1\r\nAuthorization: Bearer t\r\nExpect: 100-continue\r\nContent-Length: 9\r\n\r\nhi";
        let Parsed::Partial { total, token, expects } = parse(text.as_bytes(), 9) else { panic!() };
        assert_eq!((total, token, expects), (text.len() + 7, &b"t"[..], true));
    }

    #[test]
    fn a_form_need_not_be_there() {
        let text = "POST / HTTP/1.1\r\nContent-Type: Multipart/Form-Data; boundary=x\r\nContent-Length: 99\r\n\r\n--x";
        let Parsed::Form { head, length, .. } = parse(text.as_bytes(), 9) else { panic!() };
        assert_eq!((head, length), (text.len() - 3, 99));
    }

    #[test]
    fn a_form_is_a_little_larger_than_its_file() {
        let form = |length: usize| {
            format!(
                "POST / HTTP/1.1\r\nContent-Type: multipart/form-data\r\nContent-Length: {length}\r\n\r\n"
            )
        };
        let most = file::LARGEST + 65_536;
        assert!(matches!(parse(form(most).as_bytes(), 9), Parsed::Form { .. }));
        assert!(matches!(parse(form(most + 1).as_bytes(), 9), Parsed::Bad(413)));
    }

    #[test]
    fn a_header_counts_by_its_whole_name() {
        let mut text = "GET / HTTP/1.1\r\n".to_owned();
        for (name, value) in [
            ("Origin", "o"),
            ("Device-Type", "d"),
            ("Content-Type", "multipart/form-data"),
            ("Authorization", "Bearer t"),
            ("If-None-Match", "n"),
            ("Sec-Websocket-Key", "k"),
            ("Bitwarden-Client-Version", "v"),
        ] {
            // behind it one of the same length
            text += &format!("{name}: {value}\r\n{}x: Bearer x\r\n", &name[..name.len() - 1]);
        }
        text += "\r\n";
        let Parsed::Form { request, .. } = parse(text.as_bytes(), 0) else { panic!() };
        let h = request.headers;
        let all = [h.origin, h.device_type, h.token, h.if_none_match, h.socket_key, h.version];
        assert_eq!(all, [b"o", b"d", b"t", b"n", b"k", b"v"]);
    }
}
