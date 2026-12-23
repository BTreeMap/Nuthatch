//! Contents of attachments, row per part. Own connection: large file holds up no change.
//!
//! Written before log calls file whole, deleted after log dropped it. So a stop in between leaves only parts nobody asks for:
//! those of users who left go at next start, others when user is next read.

use crate::pg::{Pg, Refused, Target};
use anyhow::{Result, bail};
use bytes::Bytes;
use nuthatch_core::engine::HEAD;
use postgres_protocol::message::backend::Message;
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
    pg: Pg,
    /// in order of answers
    asked: VecDeque<Asked>,
    rows: Vec<Bytes>,
    failed: bool,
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
        let mut pg = Pg::connect(to)?;
        pg.rows("SET synchronous_commit = off")?;
        pg.rows(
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
        pg.prepare("erase all", "DELETE FROM nuthatch_file WHERE owner = $1")?;
        pg.prepare("files", "SELECT file FROM nuthatch_file WHERE owner = $1 AND part = 0")?;
        // whoever left has one empty row. Goes from owner to owner, not from part to part
        pg.rows(&format!(
            "WITH RECURSIVE o AS ((SELECT owner FROM nuthatch_file ORDER BY owner LIMIT 1) UNION ALL \
             SELECT n.owner FROM o CROSS JOIN LATERAL \
             (SELECT owner FROM nuthatch_file f WHERE f.owner > o.owner ORDER BY owner LIMIT 1) n) \
             DELETE FROM nuthatch_file f USING o WHERE f.owner = o.owner \
             AND NOT EXISTS (SELECT FROM nuthatch_log l WHERE l.owner = o.owner AND length(l.body) > {HEAD})"
        ))?;
        pg.detach()?;
        Ok(Parts { pg, asked: VecDeque::new(), rows: Vec::new(), failed: false })
    }

    pub fn pg(&self) -> &Pg {
        &self.pg
    }

    /// Lost connection shows in `turn`.
    fn ask(&mut self, what: &str, values: &[&[&[u8]]], asked: Asked) {
        let _ = self.pg.bind(what, values).and_then(|()| self.pg.sync());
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

    /// No file: all of owner's.
    pub fn erase(&mut self, owner: u128, file: Option<u128>) {
        match file {
            Some(file) => {
                self.ask("erase", &[&[&owner.to_be_bytes()], &[&file.to_be_bytes()]], Asked::Nothing)
            }
            None => self.ask("erase all", &[&[&owner.to_be_bytes()]], Asked::Nothing),
        }
    }

    pub fn list(&mut self, owner: u128) {
        self.ask("files", &[&[&owner.to_be_bytes()]], Asked::Files(owner));
    }

    /// When socket is ready. Refused statement ends one transfer, lost connection is error.
    pub fn turn(&mut self) -> Result<Vec<Done>> {
        let mut done = Vec::new();
        self.pg.turn()?;
        while let Some(message) = self.pg.come()? {
            match message {
                Message::DataRow(row) => {
                    let all = row.buffer_bytes();
                    if let Some(Some(range)) = fallible_iterator::FallibleIterator::next(&mut row.ranges())? {
                        self.rows.push(all.slice(range));
                    }
                }
                Message::ErrorResponse(e) => {
                    self.failed = true;
                    eprintln!("an attachment could not be saved or read. {}", Refused::new(e.fields()));
                }
                Message::ReadyForQuery(_) => {
                    let Some(asked) = self.asked.pop_front() else {
                        bail!("PostgreSQL answered what it was not asked");
                    };
                    let rows = std::mem::take(&mut self.rows);
                    let failed = std::mem::take(&mut self.failed);
                    match asked {
                        Asked::Transfer(ticket) => {
                            done.push(Done::Transfer(ticket, (!failed).then_some(rows)))
                        }
                        Asked::Files(owner) => {
                            let id = |id: Bytes| Ok(u128::from_be_bytes(id[..].try_into()?));
                            done.push(Done::Files(owner, rows.into_iter().map(id).collect::<Result<_>>()?));
                        }
                        Asked::Nothing => {}
                    }
                }
                _ => {}
            }
        }
        Ok(done)
    }
}
