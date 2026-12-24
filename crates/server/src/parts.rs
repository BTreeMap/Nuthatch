//! Contents of attachments, row per part. Own connection: large file holds up no change.
//!
//! Written before log calls file whole, deleted after log dropped it. So a stop in between leaves only parts nobody asks for:
//! they go when user is next read.

use crate::store::connect;
use anyhow::Result;
use nuthatch_postgres::{Bytes, Nonblocking, Target};
use std::collections::VecDeque;

/// With its key one part fills a page.
pub const PART: usize = 8088;
/// Sent at once.
const BATCH: usize = 32;
pub const CHUNK: usize = PART * BATCH;

/// Number tells connection from later one in same place.
#[derive(Clone, Copy)]
pub struct Ticket {
    pub place: usize,
    pub number: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Name {
    pub owner: u128,
    pub file: u128,
}

enum Asked {
    Transfer(Ticket),
    Files(u128),
    Nothing,
}

pub struct Parts {
    pg: Nonblocking,
    /// in order of answers
    asked: VecDeque<Asked>,
}

pub enum Done {
    /// None after a write. `None`: refused.
    Transfer(Ticket, Option<Vec<Bytes>>),
    /// files of this owner that have parts
    Files(u128, Vec<u128>),
}

impl Parts {
    /// Only while log is locked.
    pub fn open(to: &Target) -> Result<Parts> {
        let mut pg = connect(to)?;
        pg.run("SET synchronous_commit = off")?;
        pg.run(
            "CREATE TABLE IF NOT EXISTS nuthatch_file (owner uuid, file uuid, part int, \
             data bytea STORAGE PLAIN NOT NULL, PRIMARY KEY (owner, file, part))",
        )?;
        pg.prepare(
            "write",
            &format!(
                "INSERT INTO nuthatch_file SELECT $1, $2, $3::int + i, substring($4::bytea FROM i * {PART} + 1 FOR {PART}) \
                 FROM generate_series(0, (length($4::bytea) - 1) / {PART}) i"
            ),
        )?;
        pg.prepare(
            "read",
            &format!(
                "SELECT data FROM nuthatch_file WHERE owner = $1 AND file = $2 AND part >= $3 AND part < $3 + {BATCH} \
                 ORDER BY part"
            ),
        )?;
        pg.prepare("erase", "DELETE FROM nuthatch_file WHERE owner = $1 AND file = $2")?;
        pg.prepare("files", "SELECT file FROM nuthatch_file WHERE owner = $1 AND part = 0")?;
        Ok(Parts { pg: pg.into_nonblocking()?, asked: VecDeque::new() })
    }

    pub fn pg(&self) -> &Nonblocking {
        &self.pg
    }

    /// Lost connection shows in `turn`.
    fn ask(&mut self, what: &str, values: &[&[&[u8]]], asked: Asked) {
        let _ = self.pg.ask(what, values).and_then(|()| self.pg.send());
        self.asked.push_back(asked);
    }

    /// `first`: number of first part in `chunk`.
    pub fn write(&mut self, ticket: Ticket, name: Name, first: u32, chunk: &[u8]) {
        let (owner, file) = (name.owner.to_be_bytes(), name.file.to_be_bytes());
        self.ask("write", &[&[&owner], &[&file], &[&first.to_be_bytes()], &[chunk]], Asked::Transfer(ticket));
    }

    pub fn read(&mut self, ticket: Ticket, name: Name, first: u32) {
        let (owner, file) = (name.owner.to_be_bytes(), name.file.to_be_bytes());
        self.ask("read", &[&[&owner], &[&file], &[&first.to_be_bytes()]], Asked::Transfer(ticket));
    }

    pub fn erase(&mut self, name: Name) {
        self.ask("erase", &[&[&name.owner.to_be_bytes()], &[&name.file.to_be_bytes()]], Asked::Nothing);
    }

    pub fn list(&mut self, owner: u128) {
        self.ask("files", &[&[&owner.to_be_bytes()]], Asked::Files(owner));
    }

    /// When socket is ready. Refused statement ends one transfer, lost connection is error.
    pub fn turn(&mut self) -> Result<Vec<Done>> {
        let mut all = Vec::new();
        self.pg.turn()?;
        while let Some(answer) = self.pg.answered()? {
            if let Err(why) = &answer {
                eprintln!("an attachment could not be saved or read. {why}");
            }
            // one value each
            let values = answer.ok().map(|done| done.flat_map(|outcome| outcome.rows).flatten());
            match self.asked.pop_front() {
                Some(Asked::Transfer(ticket)) => {
                    all.push(Done::Transfer(ticket, values.map(Iterator::collect)))
                }
                Some(Asked::Files(owner)) => {
                    let id = |id: Bytes| Ok(u128::from_be_bytes(id[..].try_into()?));
                    let files = values.into_iter().flatten().map(id).collect::<Result<_>>()?;
                    all.push(Done::Files(owner, files));
                }
                Some(Asked::Nothing) | None => {}
            }
        }
        Ok(all)
    }
}
