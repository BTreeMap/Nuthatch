//! The file in a `multipart/form-data` body, as it arrives.

use memchr::memmem::find;

/// Longest line between parts, by RFC 2046, with the line break before it.
const MARK: usize = 2 + 72;
/// The apps' only header with something in it is the file's encrypted name.
const HEAD: usize = 8 << 10;

enum At {
    /// the first line, which is the mark between parts
    Start,
    Head,
    Body {
        wanted: bool,
    },
    /// right behind a mark
    Mark,
    End,
}

pub struct Form {
    at: At,
    /// line break, then the first line
    mark: Vec<u8>,
    found: bool,
}

/// Not a form, or one without a file.
#[derive(Debug, PartialEq)]
pub struct Malformed;

impl Form {
    pub fn new() -> Form {
        Form { at: At::Start, mark: b"\r\n".to_vec(), found: false }
    }

    /// Moves bytes of the file from `input` to `out`, at most `room`. Returns how much of `input` is done with; the
    /// rest has to come again, with more behind it. `last`: nothing comes behind it.
    pub fn read(
        &mut self,
        input: &[u8],
        last: bool,
        out: &mut Vec<u8>,
        mut room: usize,
    ) -> Result<usize, Malformed> {
        let mut used = 0;
        loop {
            let rest = &input[used..];
            match self.at {
                At::Start => match find(&rest[..rest.len().min(MARK)], b"\r\n") {
                    Some(n) if rest.starts_with(b"--") => {
                        self.mark.extend_from_slice(&rest[..n]);
                        self.at = At::Head;
                        // an empty head starts with the end of this line
                        used += n;
                    }
                    None if rest.len() < MARK && !last => return Ok(used),
                    _ => return Err(Malformed),
                },
                At::Head => match find(&rest[..rest.len().min(HEAD)], b"\r\n\r\n") {
                    Some(n) => {
                        // the first field called `data`: every app names it so
                        let wanted = !self.found && find(&rest[..n], b"name=\"data\"").is_some();
                        self.found |= wanted;
                        self.at = At::Body { wanted };
                        used += n + 4;
                    }
                    None if rest.len() < HEAD && !last => return Ok(used),
                    None => return Err(Malformed),
                },
                At::Body { wanted } => {
                    let most = if wanted { room } else { rest.len() };
                    let mark = find(&rest[..rest.len().min(most + self.mark.len())], &self.mark);
                    // the end of what is there may be the start of the mark
                    let n = mark.unwrap_or((rest.len() + 1).saturating_sub(self.mark.len()).min(most));
                    if wanted {
                        out.extend_from_slice(&rest[..n]);
                        room -= n;
                    }
                    used += n;
                    if mark.is_some() {
                        used += self.mark.len();
                        self.at = At::Mark;
                    } else if last && !(wanted && room == 0) {
                        return Err(Malformed);
                    } else {
                        return Ok(used);
                    }
                }
                At::Mark => match rest {
                    [b'-', b'-', ..] => self.at = At::End,
                    [b'\r', b'\n', ..] => self.at = At::Head,
                    [] | [b'-' | b'\r'] if !last => return Ok(used),
                    _ => return Err(Malformed),
                },
                At::End if self.found => return Ok(input.len()),
                At::End => return Err(Malformed),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Feeds a body in pieces of `step` bytes, as the loop does, and takes the file out in `room`s.
    fn read(body: &[u8], step: usize, room: usize) -> Result<Vec<u8>, Malformed> {
        let (mut form, mut input, mut all, mut fed) = (Form::new(), Vec::new(), Vec::new(), 0);
        loop {
            let n = step.min(body.len() - fed);
            input.extend_from_slice(&body[fed..fed + n]);
            fed += n;
            loop {
                let mut out = Vec::new();
                let used = form.read(&input, fed == body.len(), &mut out, room)?;
                assert!(out.len() <= room);
                input.drain(..used);
                all.extend_from_slice(&out);
                if out.len() < room {
                    break;
                }
            }
            if fed == body.len() {
                assert!(input.is_empty());
                return Ok(all);
            }
        }
    }

    fn body(parts: &[(&str, &[u8])], end: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, data) in parts {
            out.extend_from_slice(b"----x7\r\nContent-Disposition: form-data; name=\"");
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(
                b"\"; filename=\"2.a|b|c\"\r\nContent-Type: application/octet-stream\r\n\r\n",
            );
            out.extend_from_slice(data);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"----x7--");
        out.extend_from_slice(end.as_bytes());
        out
    }

    #[test]
    fn a_file_comes_out_whole_however_it_arrives() {
        // almost marks, inside and at the end
        let file = b"\r\n----x\r\n----x8\r\n\r\n----\r\n--\r".repeat(9);
        for (parts, end) in [
            (vec![("data", &file[..])], "\r\n"),
            (vec![("data", &file[..])], ""),
            (vec![("key", &b"2.k"[..]), ("data", &file[..]), ("more", &b"x"[..])], "\r\n"),
        ] {
            let body = body(&parts, end);
            for step in 1..body.len().min(200) {
                for room in [1, 7, 64, 4096] {
                    assert_eq!(read(&body, step, room).as_ref(), Ok(&file), "{step} {room}");
                }
            }
        }
        assert_eq!(read(&body(&[("data", b"")], "\r\n"), 5, 9), Ok(vec![]));
    }

    #[test]
    fn what_is_no_form_with_a_file_is_refused() {
        let whole = body(&[("data", b"abc")], "");
        for n in 0..whole.len() {
            assert_eq!(read(&whole[..n], 8, 64), Err(Malformed), "{n}");
        }
        assert_eq!(read(&body(&[("key", b"abc")], "\r\n"), 8, 64), Err(Malformed));
        assert_eq!(read(&[b'-'; 9000], 500, 64), Err(Malformed));
        assert_eq!(read(&[&b"--x\r\n"[..], &[b'a'; 9000]].concat(), 500, 64), Err(Malformed));
    }
}
