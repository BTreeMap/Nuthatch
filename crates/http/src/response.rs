//! Response, written at the end of a buffer that may hold others. Body is written in place, so nothing is copied
//! and its length is known last: length field is wide enough for any, digits go in at the end.

/// Consumed by what ends its head.
#[must_use]
pub struct Response<'a> {
    out: &'a mut Vec<u8>,
}

/// Ten digits and end of head. Spaces in front of a value mean nothing.
const LENGTH: &[u8] = b"\r\ncontent-length:           \r\n\r\n";
const DIGITS: usize = 10;

impl<'a> Response<'a> {
    pub fn new(out: &'a mut Vec<u8>, status: u16) -> Response<'a> {
        out.extend_from_slice(b"HTTP/1.1 ");
        out.extend_from_slice(reason(status).as_bytes());
        Response { out }
    }

    /// `name: value`, in parts.
    pub fn field(self, parts: &[&str]) -> Response<'a> {
        self.out.extend_from_slice(b"\r\n");
        for part in parts {
            self.out.extend_from_slice(part.as_bytes());
        }
        self
    }

    /// For status that has no body: 101, 204, 304.
    pub fn bare(self) {
        self.out.extend_from_slice(b"\r\n\r\n");
    }

    pub fn body(self, write: impl FnOnce(&mut Vec<u8>)) {
        self.out.extend_from_slice(LENGTH);
        let start = self.out.len();
        write(self.out);
        let n = self.out.len() - start;
        set_length(&mut self.out[..start], n);
    }

    /// Caller writes body of `n` bytes, by and by.
    pub fn body_len(self, n: usize) {
        self.out.extend_from_slice(LENGTH);
        set_length(self.out, n);
    }
}

/// In `head`, which ends with `LENGTH`.
fn set_length(head: &mut [u8], mut n: usize) {
    let end = head.len() - b"\r\n\r\n".len();
    for digit in head[end - DIGITS..end].iter_mut().rev() {
        *digit = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            return;
        }
    }
    unreachable!("no body is this long");
}

fn reason(status: u16) -> &'static str {
    match status {
        101 => "101 Switching Protocols",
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_response_goes_behind_what_is_there() {
        let mut out = b"before".to_vec();
        Response::new(&mut out, 200)
            .field(&["x: ", "y"])
            .field(&["z: 1"])
            .body(|out| out.extend_from_slice(b"hi"));
        Response::new(&mut out, 304).field(&["etag: 1"]).bare();
        let expected = "beforeHTTP/1.1 200 OK\r\nx: y\r\nz: 1\r\ncontent-length:          2\r\n\r\nhi\
                        HTTP/1.1 304 Not Modified\r\netag: 1\r\n\r\n";
        assert_eq!(String::from_utf8(out).unwrap(), expected);
    }

    #[test]
    fn the_length_is_that_of_the_body() {
        for n in [0, 9, 10, 12_345, 1_234_567_890] {
            let mut out = Vec::new();
            if n < 100_000 {
                Response::new(&mut out, 200).body(|out| out.resize(out.len() + n, b'x'));
            } else {
                Response::new(&mut out, 200).body_len(n);
            }
            let mut slots = [httparse::EMPTY_HEADER; 4];
            let mut read = httparse::Response::new(&mut slots);
            let head = read.parse(&out).unwrap().unwrap();
            assert_eq!(str::from_utf8(read.headers[0].value).unwrap().parse(), Ok(n));
            assert!(out.len() - head == n || out.len() == head);
        }
    }
}
