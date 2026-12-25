//! This connection saves, `reader.rs` reads and folds over another.
//!
//! nuthatch_log      row per user and save, see `engine.rs`
//! nuthatch_address  email address, owner: only thing two users can meet in
//!
//! Row is saved only behind the row its writer knows, so writer with old copy saves nothing.
//! Trusted: reported commit survives power cut, lock belongs to one session at a time.

use crate::store::connect;
use crate::text::uuid_text;
use anyhow::{Result, bail};
use nuthatch_core::engine::{HEAD, Row};
use nuthatch_postgres::{Nonblocking, Session, Target};
use std::time::Duration;

const TABLES: [&str; 2] = [
    "CREATE TABLE IF NOT EXISTS nuthatch_log (owner uuid, version bigint, body bytea STORAGE EXTERNAL NOT NULL, \
     PRIMARY KEY (owner, version))",
    "CREATE TABLE IF NOT EXISTS nuthatch_address (email text PRIMARY KEY, owner uuid UNIQUE NOT NULL)",
];

/// Each does all or nothing, then says it touched no row.
const STATEMENTS: [(&str, &str); 2] = [
    // lock keeps row before from being folded away
    (
        "append",
        "INSERT INTO nuthatch_log SELECT owner, version + 1, $3 FROM nuthatch_log \
         WHERE owner = $1 AND version = $2::bigint - 1 FOR KEY SHARE ON CONFLICT DO NOTHING",
    ),
    (
        "join",
        "WITH a AS (INSERT INTO nuthatch_address VALUES ($4, $1) ON CONFLICT DO NOTHING RETURNING owner) \
         INSERT INTO nuthatch_log SELECT owner, $2, $3 FROM a",
    ),
];

const SNAPSHOT: (&str, &str) = (
    "snapshot",
    "WITH top AS (UPDATE nuthatch_log SET body = $4 WHERE owner = $1 AND version = $2 \
     AND substring(body FROM 1 FOR length($3::bytea)) = $3 RETURNING owner, version) \
     DELETE FROM nuthatch_log l USING top WHERE l.owner = top.owner AND l.version < top.version",
);

/// For connection that calls `snapshot`.
pub fn prepare_snapshot(pg: &mut Session) -> Result<()> {
    Ok(pg.prepare(SNAPSHOT.0, SNAPSHOT.1)?)
}

/// Asks to replace user's row that begins with `tip`, and all before it.
pub fn snapshot(pg: &mut Session, owner: u128, tip: &[u8], whole: &Row) -> Result<()> {
    let (id, version) = (owner.to_be_bytes(), whole.version.to_be_bytes());
    Ok(pg.ask(SNAPSHOT.0, &[&[&id], &[&version], &[tip], &[&whole.head, &whole.payload]])?)
}

pub struct Db {
    pg: Nonblocking,
    /// one at a time
    saving: bool,
    /// whose each statement of a save is
    owners: Vec<u128>,
}

impl Db {
    /// Waits until no other server uses database. Also returns number of accounts.
    pub fn open(to: &Target) -> Result<(Db, u64)> {
        let mut pg = connect(to)?;
        if pg.version() < 18 {
            bail!("this server needs PostgreSQL 18 or later, and this is version {}", pg.version());
        }
        lock(&mut pg, to)?;
        if pg.run("SELECT current_setting('fsync')")?[0][0][..] == *b"off" {
            eprintln!("warning: fsync is off in PostgreSQL. A power cut can lose or damage the data");
        }
        for table in TABLES {
            pg.run(table)?;
        }
        for (name, sql) in STATEMENTS {
            pg.prepare(name, sql)?;
        }
        let accounts = number(&pg.run("SELECT count(*) FROM nuthatch_address")?[0][0])?;
        Ok((Db { pg: pg.into_nonblocking()?, saving: false, owners: Vec::new() }, accounts))
    }

    pub fn pg(&self) -> &Nonblocking {
        &self.pg
    }

    pub fn busy(&self) -> bool {
        self.saving
    }

    /// `email`: for user who joins.
    pub fn append(&mut self, owner: u128, row: &Row, email: Option<&str>) -> Result<()> {
        let (id, version) = (owner.to_be_bytes(), row.version.to_be_bytes());
        let values: [&[&[u8]]; 3] = [&[&id], &[&version], &[&row.head, &row.payload]];
        self.owners.push(owner);
        match email {
            Some(email) => self.pg.ask("join", &[values[0], values[1], values[2], &[email.as_bytes()]])?,
            None => self.pg.ask("append", &values)?,
        }
        Ok(())
    }

    pub fn save(&mut self) -> Result<()> {
        self.saving = true;
        Ok(self.pg.send()?)
    }

    /// When socket is ready. Once save is done: its users, and whether each one's row is there. After an error connection
    /// is of no use.
    pub fn turn(&mut self) -> Result<Option<Vec<(u128, bool)>>> {
        self.pg.turn()?;
        let Some(answer) = self.pg.answered()? else { return Ok(None) };
        self.saving = false;
        let owners = self.owners.drain(..);
        let mut done = match answer {
            Ok(done) => done,
            Err(why) => {
                eprintln!("changes could not be saved. {why}");
                return Ok(Some(owners.map(|owner| (owner, false)).collect()));
            }
        };
        let is_there = |owner| {
            let there = done.next().is_some_and(|outcome| outcome.touched > 0);
            if !there {
                let who = uuid_text(owner);
                eprintln!(
                    "a change to the account {who} was not saved: its data is not as this server left it"
                );
            }
            (owner, there)
        };
        Ok(Some(owners.map(is_there).collect()))
    }
}

/// As long as session lasts. Lost session's lock is free only once all it began has happened or never will.
fn lock(pg: &mut Session, to: &Target) -> Result<()> {
    const LOCK: i64 = i64::from_be_bytes(*b"nuthatch");
    for _ in 0..20 {
        if pg.run(&format!("SELECT pg_try_advisory_lock({LOCK})"))?[0][0][..] == [1] {
            return Ok(());
        }
        // perhaps PostgreSQL has yet to notice that our last session is over
        std::thread::sleep(Duration::from_millis(50));
    }
    eprintln!("another server is using {to}; waiting for it to stop");
    pg.run(&format!("SELECT pg_advisory_lock({LOCK})"))?;
    Ok(())
}

pub fn number(b: &[u8]) -> Result<u64> {
    Ok(u64::try_from(i64::from_be_bytes(b.try_into()?))?)
}

const _: () = assert!(HEAD == 34, "how a row begins is part of the stored format");
