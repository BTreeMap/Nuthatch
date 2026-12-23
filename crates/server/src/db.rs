//! Users in PostgreSQL. This connection saves; `reader.rs` reads and folds over another.
//!
//! nuthatch_log      a row per user and save. What is in one, `engine.rs` says.
//! nuthatch_address  whose an email address is: the only thing two users could both change.
//!
//! A row is saved only behind the one its writer knows, so a writer with an old copy saves nothing. A snapshot takes
//! the place of the row it was made from, and only of that one. Trusted: that a commit is reported only once it will
//! survive a power cut, and that the lock belongs to one session at a time.

use crate::pg::{Pg, Refused, Target, touched};
use crate::text::uuid_text;
use anyhow::{Result, bail};
use nuthatch_core::engine::{HEAD, Row, Sealed};
use postgres_protocol::message::backend::Message;
use std::collections::VecDeque;
use std::time::Duration;

const TABLES: [&str; 2] = [
    "CREATE TABLE IF NOT EXISTS nuthatch_log (owner uuid, version bigint, body bytea STORAGE EXTERNAL NOT NULL, \
     PRIMARY KEY (owner, version))",
    "CREATE TABLE IF NOT EXISTS nuthatch_address (email text PRIMARY KEY, owner uuid UNIQUE NOT NULL)",
];

/// Each does all of its work or none, and then says that it touched no row.
const STATEMENTS: [(&str, &str); 4] = [
    // the lock keeps the row before from being folded away meanwhile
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
    (
        "leave",
        "WITH l AS (INSERT INTO nuthatch_log SELECT owner, version + 1, $3 FROM nuthatch_log \
         WHERE owner = $1 AND version = $2::bigint - 1 FOR KEY SHARE ON CONFLICT DO NOTHING RETURNING owner) \
         DELETE FROM nuthatch_address a USING l WHERE a.owner = l.owner",
    ),
    SNAPSHOT,
];

const SNAPSHOT: (&str, &str) = (
    "snapshot",
    "WITH top AS (UPDATE nuthatch_log SET body = $4 WHERE owner = $1 AND version = $2 \
     AND substring(body FROM 1 FOR length($3::bytea)) = $3 RETURNING owner, version) \
     DELETE FROM nuthatch_log l USING top WHERE l.owner = top.owner AND l.version < top.version",
);

/// For a connection that calls `snapshot`.
pub fn prepare_snapshot(pg: &mut Pg) -> Result<()> {
    pg.prepare(SNAPSHOT.0, SNAPSHOT.1)
}

/// Puts `whole` in the place of the user's row that begins with `tip`, and of all before it.
pub fn snapshot(pg: &mut Pg, owner: u128, tip: &[u8], whole: &Row) -> Result<()> {
    let (id, version) = (owner.to_be_bytes(), whole.version.to_be_bytes());
    pg.bind(SNAPSHOT.0, &[&[&id], &[&version], &[tip], &[&whole.head, &whole.payload]])
}

#[derive(Default)]
struct Save {
    /// users whose rows are not as this server knows them
    missed: Vec<u128>,
    refused: Option<Refused>,
}

/// How a save ended.
pub enum Done {
    /// Each user's changes are saved, but for these: their rows are not as this server knows them.
    Saved(Vec<u128>),
    /// Nothing is.
    Refused,
}

pub struct Db {
    pg: Pg,
    /// one at a time
    save: Option<Save>,
    /// whose each statement is, in the order the answers come
    asked: VecDeque<u128>,
}

impl Db {
    /// Waits until no other server uses the database. Also returns how many accounts it has.
    pub fn open(to: &Target) -> Result<(Db, u64)> {
        let mut pg = Pg::connect(to)?;
        if pg.version < 18 {
            bail!("this server needs PostgreSQL 18 or later, and this is version {}", pg.version);
        }
        lock(&mut pg, to)?;
        if pg.rows("SELECT current_setting('fsync')")?[0][0][..] == *b"off" {
            eprintln!("warning: fsync is off in PostgreSQL. A power cut can lose or damage the data");
        }
        for table in TABLES {
            pg.rows(table)?;
        }
        for (name, sql) in STATEMENTS {
            pg.prepare(name, sql)?;
        }
        let accounts = number(&pg.rows("SELECT count(*) FROM nuthatch_address")?[0][0])?;
        pg.detach()?;
        Ok((Db { pg, save: None, asked: VecDeque::new() }, accounts))
    }

    pub fn pg(&self) -> &Pg {
        &self.pg
    }

    pub fn busy(&self) -> bool {
        self.save.is_some()
    }

    /// Adds one user's changes to the next save. `email` is the address of a user who joins.
    pub fn append(&mut self, owner: u128, sealed: &Sealed, email: Option<&str>) -> Result<()> {
        let (row, email) = (&sealed.row, email.unwrap_or_default());
        let (id, version) = (owner.to_be_bytes(), row.version.to_be_bytes());
        let values: [&[&[u8]]; 4] = [&[&id], &[&version], &[&row.head, &row.payload], &[email.as_bytes()]];
        self.asked.push_back(owner);
        match (sealed.before, sealed.after) {
            (false, true) => self.pg.bind("join", &values)?,
            (true, false) => self.pg.bind("leave", &values[..3])?,
            _ => self.pg.bind("append", &values[..3])?,
        }
        if let Some(whole) = &sealed.whole {
            self.asked.push_back(owner);
            snapshot(&mut self.pg, owner, &row.head, whole)?;
        }
        Ok(())
    }

    /// Starts to save all that was appended, in one commit.
    pub fn save(&mut self) -> Result<()> {
        self.save = Some(Save::default());
        self.pg.sync()
    }

    /// Goes on when the socket is ready. After an error the connection is of no more use.
    pub fn turn(&mut self) -> Result<Option<Done>> {
        self.pg.turn()?;
        let mut done = None;
        while let Some(message) = self.pg.come()? {
            match (message, &mut self.save) {
                (Message::CommandComplete(c), Some(save)) => {
                    let owner = self.asked.pop_front();
                    if touched(&c)? == 0 {
                        save.missed.extend(owner);
                    }
                }
                (Message::ErrorResponse(e), Some(save)) => save.refused = Some(Refused::new(e.fields())),
                (Message::ErrorResponse(e), None) => return Err(Refused::new(e.fields()).into()),
                (Message::ReadyForQuery(_), save) => {
                    self.asked.clear();
                    let Some(save) = save.take() else {
                        bail!("PostgreSQL answered what it was not asked");
                    };
                    done = Some(save.end());
                }
                _ => {}
            }
        }
        Ok(done)
    }
}

impl Save {
    fn end(self) -> Done {
        if let Some(why) = self.refused {
            eprintln!("changes could not be saved. {why}");
            return Done::Refused;
        }
        for owner in &self.missed {
            let who = uuid_text(*owner);
            eprintln!("a change to the account {who} was not saved: its data is not as this server left it");
        }
        Done::Saved(self.missed)
    }
}

/// Held as long as the session. No other server reads or writes meanwhile. And when a lost session's lock is free
/// again, all it had begun has either happened or never will.
fn lock(pg: &mut Pg, to: &Target) -> Result<()> {
    const LOCK: i64 = i64::from_be_bytes(*b"nuthatch");
    for _ in 0..20 {
        if pg.rows(&format!("SELECT pg_try_advisory_lock({LOCK})"))?[0][0][..] == [1] {
            return Ok(());
        }
        // perhaps only until PostgreSQL has noticed that our last session is over
        std::thread::sleep(Duration::from_millis(50));
    }
    eprintln!("another server is using {to}; waiting for it to stop");
    pg.rows(&format!("SELECT pg_advisory_lock({LOCK})")).map(drop)
}

/// A `bigint` that is not negative.
pub fn number(b: &[u8]) -> Result<u64> {
    Ok(u64::try_from(i64::from_be_bytes(b.try_into()?))?)
}

const _: () = assert!(HEAD == 34, "how a row begins is part of the stored format");
