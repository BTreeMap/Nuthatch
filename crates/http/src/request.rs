//! Request up to its body. What connection needs is read here: where request ends, and whether another may follow.
//! All other fields go to caller, one by one.

use httparse::{Error, Status};
use std::mem::MaybeUninit;

/// bytes
const MOST: usize = 16 << 10;
const FIELDS: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Method {
    Get,
    Post,
    Put,
    Delete,
    Options,
}

#[derive(PartialEq, Eq, Debug)]
pub struct Head<'a> {
    pub method: Method,
    pub path: &'a str,
    pub query: &'a str,
    /// bytes up to body
    pub head_len: usize,
    pub body_len: usize,
    /// no request may follow
    pub close: bool,
    /// body comes only after `100 Continue`
    pub expects_continue: bool,
}

#[derive(PartialEq, Eq, Debug)]
pub enum Parsed<'a> {
    /// rest has to come
    Partial,
    Whole(Head<'a>),
    /// connection closes after this status
    Bad(u16),
}

/// `field`: name in any case, value.
pub fn parse<'a>(buf: &'a [u8], mut field: impl FnMut(&'a str, &'a [u8])) -> Parsed<'a> {
    let mut slots = [const { MaybeUninit::uninit() }; FIELDS];
    let mut raw = httparse::Request::new(&mut []);
    let head_len = match raw.parse_with_uninit_headers(buf, &mut slots) {
        Ok(Status::Complete(n)) if n <= MOST => n,
        Ok(Status::Partial) if buf.len() < MOST => return Parsed::Partial,
        Ok(_) | Err(Error::TooManyHeaders) => return Parsed::Bad(431),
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
    // HEAD answered with body would put connection out of step
    let mut close = raw.version == Some(0) || raw.method == Some("HEAD");
    let mut expects_continue = false;
    let mut body_len = None;
    for header in raw.headers.iter() {
        let (name, value) = (header.name, header.value);
        match name.len() {
            6 if name.eq_ignore_ascii_case("expect") => {
                expects_continue = value.eq_ignore_ascii_case(b"100-continue");
            }
            10 if name.eq_ignore_ascii_case("connection") => {
                close |= value.split(|b| *b == b',').any(|v| v.trim_ascii().eq_ignore_ascii_case(b"close"));
            }
            // two lengths or an unreadable one: proxies might not agree where request ends
            14 if name.eq_ignore_ascii_case("content-length") => match (number(value), body_len) {
                (Some(n), None) => body_len = Some(n),
                _ => return Parsed::Bad(400),
            },
            17 if name.eq_ignore_ascii_case("transfer-encoding") => return Parsed::Bad(411),
            _ => field(name, value),
        }
    }
    let target = raw.path.unwrap_or("/");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    Parsed::Whole(Head {
        method,
        path,
        query,
        head_len,
        body_len: body_len.unwrap_or(0),
        close,
        expects_continue,
    })
}

/// Digits only: `+5` is a number to some.
fn number(value: &[u8]) -> Option<usize> {
    let digits = str::from_utf8(value).ok()?;
    if digits.bytes().all(|b| b.is_ascii_digit()) { digits.parse().ok() } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(text: &str) -> Vec<(String, String)> {
        let mut all = Vec::new();
        let parsed = parse(text.as_bytes(), |name, value| {
            all.push((name.to_owned(), String::from_utf8_lossy(value).into_owned()));
        });
        assert!(matches!(parsed, Parsed::Whole(_)), "{parsed:?}");
        all
    }

    fn status(text: &str) -> u16 {
        match parse(text.as_bytes(), |_, _| {}) {
            Parsed::Bad(status) => status,
            other => panic!("{text:?}: {other:?}"),
        }
    }

    const REQUEST: &str = "PUT /api/x?a=b?c HTTP/1.1\r\nHost: x\r\nOrigin: file://\r\nexpect: 100-Continue\r\n\
                           X-Empty:\r\nContent-Length: 12\r\n\r\n";

    #[test]
    fn a_head_says_where_the_body_is() {
        let Parsed::Whole(head) = parse(REQUEST.as_bytes(), |_, _| {}) else { panic!() };
        assert_eq!((head.method, head.path, head.query), (Method::Put, "/api/x", "a=b?c"));
        assert_eq!(
            (head.head_len, head.body_len, head.close, head.expects_continue),
            (REQUEST.len(), 12, false, true)
        );
    }

    #[test]
    fn fields_about_the_connection_stay_here() {
        let all = fields(REQUEST);
        let all: Vec<_> = all.iter().map(|(name, value)| (&**name, &**value)).collect();
        assert_eq!(all, [("Host", "x"), ("Origin", "file://"), ("X-Empty", "")]);
    }

    #[test]
    fn any_part_of_a_head_waits_for_the_rest() {
        for n in 0..REQUEST.len() {
            assert_eq!(parse(&REQUEST.as_bytes()[..n], |_, _| {}), Parsed::Partial, "{n}");
        }
    }

    #[test]
    fn the_last_request_is_known() {
        for (line, last) in [
            ("GET / HTTP/1.1", false),
            ("GET / HTTP/1.0", true),
            ("HEAD / HTTP/1.1", true),
            ("GET / HTTP/1.1\r\nConnection: Close", true),
            ("GET / HTTP/1.1\r\nConnection: upgrade, close", true),
            ("GET / HTTP/1.1\r\nConnection: keep-alive", false),
        ] {
            let text = format!("{line}\r\n\r\n");
            let Parsed::Whole(head) = parse(text.as_bytes(), |_, _| {}) else { panic!() };
            assert_eq!(head.close, last, "{line}");
        }
    }

    #[test]
    fn what_proxies_may_read_differently_is_refused() {
        let post = |fields: &str| status(&format!("POST / HTTP/1.1\r\n{fields}\r\n\r\n"));
        assert_eq!(post("Content-Length: 1\r\nContent-Length: 1"), 400);
        for length in ["+2", "-2", "2, 2", "0x2", "2 2", "", "99999999999999999999999"] {
            assert_eq!(post(&format!("Content-Length: {length}")), 400, "{length}");
        }
        assert_eq!(post("Content-Length : 2"), 400);
        assert_eq!(post("X: a\r\n Content-Length: 2"), 400);
        assert_eq!(post("X: a\rContent-Length: 2"), 400);
        assert_eq!(post("X: a\0"), 400);
        assert_eq!(post("Transfer-Encoding: chunked"), 411);
        assert_eq!(post("Content-Length: 2\r\ntransfer-encoding: identity"), 411);
    }

    #[test]
    fn too_much_is_refused_before_it_is_all_there() {
        let long = format!("GET / HTTP/1.1\r\nx: {}", "y".repeat(MOST));
        assert_eq!(status(&long), 431);
        assert_eq!(status(&format!("{long}\r\n\r\n")), 431);
        assert_eq!(status(&format!("GET / HTTP/1.1\r\n{}\r\n", "x: y\r\n".repeat(FIELDS + 1))), 431);
        assert_eq!(status("TRACE / HTTP/1.1\r\n\r\n"), 405);
        assert_eq!(status("\x16\x03\x01"), 400);
    }
}
