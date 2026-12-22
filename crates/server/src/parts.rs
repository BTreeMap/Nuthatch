//! Contents of attachments in PostgreSQL: one row per part, over a connection of its own, so that a large file does
//! not hold up a change.
//!
//! What a part belongs to is for the log to say. Parts are written before the log names their file whole, and
//! deleted after it has dropped it, so a stop in between leaves parts nobody asks for: `open` deletes them. This
//! connection does not wait for the disk. The log's next commit does, for all that PostgreSQL wrote before it.

use crate::pg::{Pg, Refused, Target};
use anyhow::{Result, bail};
use bytes::Bytes;
use postgres_protocol::message::backend::Message;
use std::collections::{HashSet, VecDeque};

/// Bytes in a part: with its key, one part fills a page.
pub const PART: usize = 8088;
/// Parts sent at once.
const BATCH: usize = 32;
/// Bytes sent at once.
pub const CHUNK: usize = PART * BATCH;

/// Which connection's transfer an answer is for. The number tells it from a later one in the same place.
#[derive(Clone, Copy)]
pub struct Ticket {
    pub place: usize,
    pub number: u64,
}

/// One user's file.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Name {
    pub owner: u128,
    pub file: u128,
}

pub struct Parts {
    pg: Pg,
    /// what was asked, in the order the answers come
    asked: VecDeque<Option<Ticket>>,
    rows: Vec<Bytes>,
    failed: bool,
}

/// PostgreSQL has finished with a transfer's request: the parts it asked for, none after a write. `None`: refused.
pub type Done = (Ticket, Option<Vec<Bytes>>);

impl Parts {
    /// Connects, and deletes what no file in `known` consists of, except of owners in `broken`: which files they have
    /// is not known. To be called only while the log is locked.
    pub fn open(to: &Target, known: &HashSet<Name>, broken: &[u128]) -> Result<Parts> {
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
        let mut parts = Parts { pg, asked: VecDeque::new(), rows: Vec::new(), failed: false };
        for row in parts.pg.rows("SELECT owner, file FROM nuthatch_file WHERE part = 0")? {
            let [owner, file] = [0, 1].map(|i| u128::from_be_bytes(row[i][..].try_into().expect("a uuid")));
            if !known.contains(&Name { owner, file }) && !broken.contains(&owner) {
                parts.pg.bind("erase", &[&[&owner.to_be_bytes()], &[&file.to_be_bytes()]])?;
                parts.pg.sync()?;
                parts.pg.finish()?;
            }
        }
        parts.pg.detach()?;
        Ok(parts)
    }

    pub fn pg(&self) -> &Pg {
        &self.pg
    }

    /// A lost connection shows in `turn`.
    fn ask(&mut self, what: &str, values: &[&[&[u8]]], ticket: Option<Ticket>) {
        let _ = self.pg.bind(what, values).and_then(|()| self.pg.sync());
        self.asked.push_back(ticket);
    }

    /// `first`: number of the first part in `chunk`.
    pub fn write(&mut self, ticket: Ticket, name: Name, first: u32, chunk: &[u8]) {
        let (owner, file) = (name.owner.to_be_bytes(), name.file.to_be_bytes());
        self.ask("write", &[&[&owner], &[&file], &[&first.to_be_bytes()], &[chunk]], Some(ticket));
    }

    pub fn read(&mut self, ticket: Ticket, name: Name, first: u32) {
        let (owner, file) = (name.owner.to_be_bytes(), name.file.to_be_bytes());
        self.ask("read", &[&[&owner], &[&file], &[&first.to_be_bytes()]], Some(ticket));
    }

    /// One file, or all of the owner's.
    pub fn erase(&mut self, owner: u128, file: Option<u128>) {
        match file {
            Some(file) => self.ask("erase", &[&[&owner.to_be_bytes()], &[&file.to_be_bytes()]], None),
            None => self.ask("erase all", &[&[&owner.to_be_bytes()]], None),
        }
    }

    /// Goes on when the socket is ready. A lost connection is an error; a refused statement ends one transfer.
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
                    let Some(ticket) = self.asked.pop_front() else {
                        bail!("PostgreSQL answered what it was not asked");
                    };
                    let rows = std::mem::take(&mut self.rows);
                    let failed = std::mem::take(&mut self.failed);
                    done.extend(ticket.map(|ticket| (ticket, (!failed).then_some(rows))));
                }
                _ => {}
            }
        }
        Ok(done)
    }
}
