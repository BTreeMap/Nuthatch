//! One file through one connection, chunk by chunk: neither side makes server hold more than two.

use crate::app::{Refusal, UNREADABLE};
use crate::http::{Manner, Reply};
use crate::parts::{CHUNK, Name, PART};
use nuthatch_core::state::Claims;
use nuthatch_http::multipart::Form;
use nuthatch_postgres::Bytes;

/// Two chunks here, two on their way to or from PostgreSQL.
pub const ROOM: usize = 4 * CHUNK;

pub enum Transfer {
    Up(Upload),
    Down(Download),
}

pub const UNSAVED: Refusal = Refusal(500, "The server could not save this file. Try again.");
const MISSING: Refusal = Refusal(404, "This file is missing on the server.");

/// Whose, in which item, which file. Refusal: read all the same, answered at end.
pub type Purpose = Result<(Claims, u128, u128), Refusal>;

/// Refused form is read to its end: only then does every app listen.
pub struct Upload {
    pub purpose: Purpose,
    /// where contents go, also once purpose is lost. None: they are here, or refused
    pub name: Option<Name>,
    pub manner: Manner,
    form: Form,
    /// bytes of body still to come
    left: usize,
    pub chunk: Vec<u8>,
    /// bytes handed on to be saved
    size: usize,
    writing: bool,
}

pub enum Step {
    /// for more, or until last chunk is saved
    Wait,
    /// `chunk`, from this part on
    Save(Name, u32),
    Over,
}

impl Upload {
    pub fn new(purpose: Purpose, name: Option<Name>, manner: Manner, length: usize) -> Upload {
        let (form, chunk) = (Form::default(), Vec::new());
        Upload { purpose, name, manner, form, left: length, chunk, size: 0, writing: false }
    }

    pub fn step(&mut self, input: &mut Vec<u8>) -> Step {
        let mut n = input.len().min(self.left);
        if self.target().is_some() {
            let room = CHUNK - self.chunk.len();
            match self.form.read(&input[..n], n == self.left, &mut self.chunk, room) {
                Ok(used) => n = used,
                Err(_) => self.purpose = Err(UNREADABLE),
            }
        }
        input.drain(..n);
        self.left -= n;
        match self.target() {
            _ if self.writing => Step::Wait,
            Some(name) if self.full() || self.left == 0 && !self.chunk.is_empty() => {
                let first = (self.size / PART) as u32;
                self.size += self.chunk.len();
                self.writing = true;
                Step::Save(name, first)
            }
            _ if self.left == 0 => Step::Over,
            _ => Step::Wait,
        }
    }

    fn target(&self) -> Option<Name> {
        self.name.filter(|_| self.purpose.is_ok())
    }

    /// What is not saved needs no room.
    pub fn full(&self) -> bool {
        self.target().is_some() && self.chunk.len() == CHUNK
    }

    pub fn saved(&mut self, ok: bool) {
        self.writing = false;
        if !ok {
            self.purpose = Err(UNSAVED);
        }
    }

    /// Saved, or about to be.
    pub fn size(&self) -> usize {
        self.size
    }
}

pub struct Download {
    pub name: Name,
    pub manner: Manner,
    size: usize,
    /// bytes given to connection
    given: usize,
    reading: bool,
}

impl Download {
    pub fn new(name: Name, size: u64, manner: Manner) -> Download {
        Download { name, manner, size: size as usize, given: 0, reading: false }
    }

    /// Part to ask for, if it is time. `waiting`: bytes app has not taken yet.
    pub fn next(&mut self, waiting: usize) -> Option<u32> {
        let now = !self.reading && waiting < CHUNK;
        self.reading |= now;
        now.then_some((self.given / PART) as u32)
    }

    /// True: last one. Error after first chunk can only be shown by hanging up.
    pub fn give(&mut self, parts: Option<Vec<Bytes>>, out: &mut Vec<u8>) -> Result<bool, ()> {
        self.reading = false;
        let parts = parts.unwrap_or_default();
        let whole = parts.iter().map(Bytes::len).sum::<usize>() == CHUNK.min(self.size - self.given);
        if self.given == 0 {
            let mut re = Reply::new(out, self.manner);
            if !whole {
                re.error(MISSING.0, MISSING.1);
                return Ok(true);
            }
            re.file(self.size);
        }
        if !whole {
            return Err(());
        }
        for part in parts {
            self.given += part.len();
            out.extend_from_slice(&part);
        }
        Ok(self.given == self.size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuthatch_core::state::Client;

    #[test]
    fn an_upload_that_failed_is_read_to_its_end() {
        let claims = Claims { uid: 1, epoch: 0, exp: 0, client: Client::App { dev: 1 } };
        let head = b"--b\r\nContent-Disposition: form-data; name=\"data\"; filename=\"f\"\r\n\r\n";
        let body = [&head[..], &vec![7; 4 * CHUNK], b"\r\n--b--\r\n"].concat();
        let manner = Manner { origin: None, close: false };
        let mut up = Upload::new(Ok((claims, 1, 1)), Some(Name { owner: 1, file: 1 }), manner, body.len());
        let (now, later) = body.split_at(head.len() + 3 * CHUNK);
        let mut input = now.to_vec();
        assert!(matches!(up.step(&mut input), Step::Save(_, 0)));
        up.chunk.clear();
        assert!(matches!(up.step(&mut input), Step::Wait));
        assert!(up.full() && !input.is_empty());
        up.saved(false);
        assert!(!up.full());
        assert!(matches!(up.step(&mut input), Step::Wait));
        assert!(input.is_empty());
        input.extend_from_slice(later);
        assert!(matches!(up.step(&mut input), Step::Over));
    }

    #[test]
    fn a_download_asks_for_each_chunk_once() {
        let name = Name { owner: 1, file: 1 };
        let mut down = Download::new(name, CHUNK as u64 + 5, Manner { origin: None, close: false });
        let mut out = Vec::new();
        let part = |size| Bytes::from(vec![7; size]);
        assert_eq!(down.next(0), Some(0));
        assert_eq!(down.next(0), None, "it is on its way");
        assert_eq!(down.give(Some(vec![part(PART); CHUNK / PART]), &mut out), Ok(false));
        assert_eq!(down.next(CHUNK), None, "app has a whole one to take");
        assert_eq!(down.next(CHUNK - 1), Some((CHUNK / PART) as u32));
        assert_eq!(down.next(0), None, "it is on its way");
        assert_eq!(down.give(Some(vec![part(5)]), &mut out), Ok(true));
        assert!(out.ends_with(&[7; CHUNK + 5]));
    }
}
