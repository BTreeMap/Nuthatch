//! The log in PostgreSQL: one row per block, one commit per batch. Trusted: that a commit is reported only once it
//! will survive a power cut, and that the lock belongs to one session at a time.

use crate::pg::{Pg, Refused, Target, passes};
use anyhow::{Context, Result, anyhow, bail};
use nuthatch_core::engine::{Block, Engine, MAGIC, restart};
use postgres_protocol::message::backend::Message;
use std::time::Duration;

/// Garbage worth rewriting the log for.
const SLACK: u64 = 4 << 20;
/// A snapshot is one value, and PostgreSQL takes values up to 1 GiB.
const LARGEST: u64 = 512 << 20;

pub struct Db {
    pg: Pg,
    /// next block goes here
    end: u64,
    /// `end` right after the last snapshot
    base: u64,
    /// a commit is under way
    busy: bool,
}

impl Db {
    pub fn open(to: &Target) -> Result<(Db, Engine)> {
        let mut pg = patient(to)?;
        if pg.version < 18 {
            bail!("this server needs PostgreSQL 18 or later, and this is version {}", pg.version);
        }
        // Held as long as the session. No other server reads or writes the log meanwhile.
        const LOCK: i64 = i64::from_be_bytes(*b"nuthatch");
        if pg.rows(&format!("SELECT pg_try_advisory_lock({LOCK})"))?[0][0][..] != [1] {
            eprintln!("another server is using {to}; waiting for it to stop");
            pg.rows(&format!("SELECT pg_advisory_lock({LOCK})"))?;
        }
        if pg.rows("SELECT current_setting('fsync')")?[0][0][..] == *b"off" {
            eprintln!("warning: fsync is off in PostgreSQL. A power cut can lose or damage the data");
        }
        pg.rows(
            "CREATE TABLE IF NOT EXISTS nuthatch_log \
             (at bigint PRIMARY KEY, block bytea STORAGE EXTERNAL NOT NULL)",
        )?;
        pg.prepare("append", "INSERT INTO nuthatch_log VALUES ($1, $2)")?;
        pg.prepare("clear", "DELETE FROM nuthatch_log WHERE at >= $1")?;

        let mut rows = pg.rows("SELECT block FROM nuthatch_log ORDER BY at")?;
        if rows.is_empty() {
            pg.bind("append", &[&[&0u64.to_be_bytes()], &[&MAGIC]])?;
            pg.sync()?;
            pg.finish()?;
            rows = pg.rows("SELECT block FROM nuthatch_log")?;
        }
        let base = rows.iter().take(2).map(|row| row[0].len() as u64).sum();
        let log = rows.concat().concat();
        drop(rows);
        let engine = restart(&log).map_err(|at| match at {
            0 => anyhow!("this version of the server cannot read the table nuthatch_log in {to}"),
            _ => {
                anyhow!("the table nuthatch_log in {to} is damaged at offset {at}. Restore it from a backup")
            }
        })?;
        pg.detach()?;
        Ok((Db { pg, end: log.len() as u64, base, busy: false }, engine))
    }

    pub fn pg(&self) -> &Pg {
        &self.pg
    }

    pub fn busy(&self) -> bool {
        self.busy
    }

    pub fn end(&self) -> u64 {
        self.end
    }

    pub fn wants_compaction(&self) -> bool {
        self.end > 2 * self.base + SLACK && self.base < LARGEST
    }

    /// Starts to save a block. An error here or in `saved` means the state is ahead of the log: stop the process.
    pub fn append(&mut self, block: &Block) -> Result<()> {
        self.put(block)
    }

    /// Starts to save a snapshot in place of the log. Backups under way still see the old one whole.
    pub fn replace(&mut self, block: &Block) -> Result<()> {
        self.end = MAGIC.len() as u64;
        self.pg.bind("clear", &[&[&self.end.to_be_bytes()]])?;
        self.put(block)?;
        self.base = self.end;
        Ok(())
    }

    fn put(&mut self, block: &Block) -> Result<()> {
        self.pg.bind("append", &[&[&self.end.to_be_bytes()], &[&block.head, &block.payload]])?;
        self.pg.sync()?;
        self.end += (block.head.len() + block.payload.len()) as u64;
        self.busy = true;
        Ok(())
    }

    /// Goes on when the socket is ready. True once the commit under way is done.
    pub fn saved(&mut self) -> Result<bool> {
        self.pg.turn()?;
        let mut done = false;
        while let Some(message) = self.pg.come()? {
            match message {
                Message::ErrorResponse(e) => return Err(Refused::new(e.fields()).into()),
                Message::ReadyForQuery(_) => done = true,
                _ => {}
            }
        }
        if done && !std::mem::take(&mut self.busy) {
            bail!("PostgreSQL answered what it was not asked");
        }
        Ok(done)
    }
}

/// Connects, however long PostgreSQL takes to start.
pub fn patient(to: &Target) -> Result<Pg> {
    let mut said = false;
    loop {
        match Pg::connect(to) {
            Err(e) if passes(&e) => {
                if !said {
                    eprintln!("waiting for {to}: {e:#}");
                    said = true;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            result => return result.with_context(|| format!("cannot use {to}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets() {
        let read = |url| Target::parse(url).map(|t| format!("{}|{}|{t}", t.user, t.password));
        assert_eq!(read("postgres://a:b%40c@db:5433/x").unwrap(), "a|b@c|x at db:5433");
        assert_eq!(read("postgresql://a@[::1]/x").unwrap(), "a||x at ::1:5432");
        assert_eq!(read("postgres://a@[::1]:1/x").unwrap(), "a||x at ::1:1");
        assert_eq!(read("postgres://a@/x?host=/run/postgresql").unwrap(), "a||x at /run/postgresql:5432");
        for bad in ["mysql://a@b/x", "postgres://a@b", "postgres://b/x", "postgres://a@b/x?sslmode=require"] {
            assert_eq!(read(bad), None, "{bad}");
        }
    }
}
