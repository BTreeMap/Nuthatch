//! One file on its way through a connection, a chunk at a time: neither side can make the server hold more than two.

use crate::app::{Refusal, UNREADABLE};
use crate::form::Form;
use crate::http::Reply;
use crate::parts::{CHUNK, Name, PART};
use bytes::Bytes;
use nuthatch_core::state::Claims;

pub enum Transfer {
    Up(Upload),
    Down(Download),
}

/// How to answer once the transfer is over.
#[derive(Clone, Copy)]
pub struct Manner {
    pub origin: Option<&'static str>,
    pub close: bool,
}

const UNSAVED: Refusal = Refusal(500, "The server could not save this file. Try again.");
const MISSING: Refusal = Refusal(404, "The server no longer has the contents of this file.");

/// What a form is for, or why it is refused.
pub type Purpose = Result<(Claims, u128, Name), Refusal>;

/// A refused form is read to its end all the same: only then does every app listen.
pub struct Upload {
    pub purpose: Purpose,
    /// kept when the purpose is lost
    pub name: Option<Name>,
    pub manner: Manner,
    form: Form,
    /// bytes of the body still to come
    left: usize,
    pub chunk: Vec<u8>,
    /// bytes handed on to be saved
    size: usize,
    writing: bool,
}

pub enum Step {
    /// for more to come, or for the last chunk to be saved
    Wait,
    /// `chunk` is to be saved, from this part on
    Save(Name, u32),
    Over,
}

impl Upload {
    pub fn new(purpose: Purpose, manner: Manner, length: usize) -> Upload {
        let name = purpose.as_ref().ok().map(|(_, _, name)| *name);
        let (form, chunk) = (Form::new(), Vec::new());
        Upload { purpose, name, manner, form, left: length, chunk, size: 0, writing: false }
    }

    /// Takes in as much of `input` as there is room for.
    pub fn step(&mut self, input: &mut Vec<u8>) -> Step {
        let mut n = input.len().min(self.left);
        if self.purpose.is_ok() {
            let room = CHUNK - self.chunk.len();
            match self.form.read(&input[..n], n == self.left, &mut self.chunk, room) {
                Ok(used) => n = used,
                Err(_) => self.purpose = Err(UNREADABLE),
            }
        }
        input.drain(..n);
        self.left -= n;
        match &self.purpose {
            _ if self.writing => Step::Wait,
            Ok((_, _, name)) if self.full() || self.left == 0 && !self.chunk.is_empty() => {
                let first = (self.size / PART) as u32;
                self.size += self.chunk.len();
                self.writing = true;
                Step::Save(*name, first)
            }
            _ if self.left == 0 => Step::Over,
            _ => Step::Wait,
        }
    }

    /// No room for more.
    pub fn full(&self) -> bool {
        self.chunk.len() == CHUNK
    }

    pub fn saved(&mut self, ok: bool) {
        self.writing = false;
        if !ok {
            self.purpose = Err(UNSAVED);
        }
    }

    /// Bytes saved, or about to be.
    pub fn size(&self) -> usize {
        self.size
    }
}

pub struct Download {
    pub name: Name,
    pub manner: Manner,
    size: usize,
    /// bytes given to the connection
    given: usize,
    reading: bool,
}

impl Download {
    pub fn new(name: Name, size: u64, manner: Manner) -> Download {
        Download { name, manner, size: size as usize, given: 0, reading: false }
    }

    /// The part to ask for, if it is time. `waiting`: bytes the app has not taken yet.
    pub fn next(&mut self, waiting: usize) -> Option<u32> {
        let now = !self.reading && waiting < CHUNK;
        self.reading |= now;
        now.then_some((self.given / PART) as u32)
    }

    /// Passes a chunk on. True when that was the last. An error after the first chunk can only be shown by hanging
    /// up.
    pub fn give(&mut self, parts: Option<Vec<Bytes>>, out: &mut Vec<u8>) -> Result<bool, ()> {
        self.reading = false;
        let parts = parts.unwrap_or_default();
        let whole = parts.iter().map(Bytes::len).sum::<usize>() == CHUNK.min(self.size - self.given);
        if self.given == 0 {
            let mut re = Reply::new(out, self.manner.origin, self.manner.close);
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
