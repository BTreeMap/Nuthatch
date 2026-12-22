//! Users in PostgreSQL, and the only place that reads or writes them: load, append, snapshot.
//!
//! nuthatch_log      a row per user and save. What is in one, `engine.rs` says.
//! nuthatch_address  whose an email address is: the only thing two users could both change.
//!
//! A row is saved only behind the one its writer knows, so a writer with an old copy saves nothing. A snapshot takes
//! the place of the row it was made from, and only of that one. Trusted: that a commit is reported only once it will
//! survive a power cut, and that the lock belongs to one session at a time.

use crate::pg::{Pg, Refused, Target};
use crate::text::uuid_text;
use anyhow::{Result, bail};
use bytes::Bytes;
use nuthatch_core::engine::{self, Engine, HEAD, Sealed};
use postgres_protocol::message::backend::{DataRowBody, Message};
use std::collections::{HashMap, VecDeque};
use std::time::Duration;

const TABLES: [&str; 2] = [
    "CREATE TABLE IF NOT EXISTS nuthatch_log (owner uuid, version bigint, body bytea STORAGE EXTERNAL NOT NULL, \
     PRIMARY KEY (owner, version))",
    "CREATE TABLE IF NOT EXISTS nuthatch_address (email text PRIMARY KEY, owner uuid UNIQUE NOT NULL)",
];

/// Each does all of its work or none, and then says that it touched no row.
const STATEMENTS: [(&str, &str); 5] = [
    ("load", "SELECT version, body FROM nuthatch_log WHERE owner = $1 ORDER BY version"),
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
    (
        "snapshot",
        "WITH top AS (UPDATE nuthatch_log SET body = $4 WHERE owner = $1 AND version = $2 \
         AND substring(body FROM 1 FOR length($3::bytea)) = $3 RETURNING owner, version) \
         DELETE FROM nuthatch_log l USING top WHERE l.owner = top.owner AND l.version < top.version",
    ),
];

/// One user's, oldest first.
pub type Rows = Vec<(u64, Bytes)>;

enum Work {
    Save { missed: Vec<u128>, why: Option<Refused> },
    Load { rows: Rows, loaded: Vec<(u128, Rows)> },
}

/// What PostgreSQL has finished.
pub enum Done {
    /// Each user's changes are saved, but for these: their rows are not as this server knows them.
    Saved(Vec<u128>),
    /// Nothing is.
    Refused,
    Loaded(Vec<(u128, Rows)>),
}

pub struct Db {
    pg: Pg,
    /// one thing at a time
    work: Option<Work>,
    /// whose each statement is, in the order the answers come
    asked: VecDeque<u128>,
}

/// Everything there is at start.
pub struct Contents {
    pub engine: Engine,
    pub emails: HashMap<String, u128>,
    pub owners: Vec<u128>,
    /// users whose rows cannot be read
    pub broken: Vec<u128>,
}

impl Db {
    /// Waits until no other server uses the database, then reads it.
    pub fn open(to: &Target) -> Result<(Db, Contents)> {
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

        let mut c = Contents {
            engine: Engine::new(),
            emails: HashMap::new(),
            owners: Vec::new(),
            broken: Vec::new(),
        };
        for row in pg.rows("SELECT email, owner FROM nuthatch_address")? {
            c.emails.insert(String::from_utf8(row[0].to_vec())?, u128::from_be_bytes(row[1][..].try_into()?));
        }
        let all = pg.rows("SELECT owner, version, body FROM nuthatch_log ORDER BY owner, version")?;
        for rows in all.chunk_by(|a, b| a[0] == b[0]) {
            let owner = u128::from_be_bytes(rows[0][0][..].try_into()?);
            let rows = rows.iter().map(|r| Ok((number(&r[1])?, r[2].clone()))).collect::<Result<Rows>>()?;
            let (engine, whole) = enter(c.engine, owner, &rows);
            c.engine = engine;
            if whole { &mut c.owners } else { &mut c.broken }.push(owner);
        }
        pg.detach()?;
        Ok((Db { pg, work: None, asked: VecDeque::new() }, c))
    }

    pub fn pg(&self) -> &Pg {
        &self.pg
    }

    pub fn busy(&self) -> bool {
        self.work.is_some()
    }

    /// Starts to read these users.
    pub fn load(&mut self, owners: impl IntoIterator<Item = u128>) -> Result<()> {
        for owner in owners {
            self.ask(owner, "load", &[&[&owner.to_be_bytes()]])?;
        }
        self.work = Some(Work::Load { rows: Rows::new(), loaded: Vec::new() });
        self.pg.sync()
    }

    /// Adds one user's changes to the next save. `email` is the address of a user who joins.
    pub fn append(&mut self, owner: u128, sealed: &Sealed, email: Option<&str>) -> Result<()> {
        let (row, email) = (&sealed.row, email.unwrap_or_default());
        let (id, version) = (owner.to_be_bytes(), row.version.to_be_bytes());
        let values: [&[&[u8]]; 4] = [&[&id], &[&version], &[&row.head, &row.payload], &[email.as_bytes()]];
        match (sealed.before, sealed.after) {
            (false, true) => self.ask(owner, "join", &values)?,
            (true, false) => self.ask(owner, "leave", &values[..3])?,
            _ => self.ask(owner, "append", &values[..3])?,
        }
        if let Some(whole) = &sealed.whole {
            let values: [&[&[u8]]; 4] = [&[&id], &[&version], &[&row.head], &[&whole.head, &whole.payload]];
            self.ask(owner, "snapshot", &values)?;
        }
        Ok(())
    }

    /// Starts to save all that was appended, in one commit.
    pub fn save(&mut self) -> Result<()> {
        self.work = Some(Work::Save { missed: Vec::new(), why: None });
        self.pg.sync()
    }

    fn ask(&mut self, owner: u128, what: &str, values: &[&[&[u8]]]) -> Result<()> {
        self.asked.push_back(owner);
        self.pg.bind(what, values)
    }

    /// Goes on when the socket is ready. After an error the connection is of no more use.
    pub fn turn(&mut self) -> Result<Option<Done>> {
        self.pg.turn()?;
        let mut done = None;
        while let Some(message) = self.pg.come()? {
            match (message, &mut self.work) {
                (Message::DataRow(row), Some(Work::Load { rows, .. })) => {
                    let [version, body] = values(&row)?;
                    rows.push((number(&version)?, body));
                }
                (Message::CommandComplete(_), Some(Work::Load { rows, loaded })) => {
                    loaded.extend(self.asked.pop_front().map(|owner| (owner, std::mem::take(rows))));
                }
                (Message::CommandComplete(c), Some(Work::Save { missed, .. })) => {
                    let owner = self.asked.pop_front();
                    missed.extend(owner.filter(|_| c.tag().is_ok_and(|tag| tag.ends_with(" 0"))));
                }
                (Message::ErrorResponse(e), Some(Work::Save { why, .. })) => {
                    *why = Some(Refused::new(e.fields()));
                }
                (Message::ErrorResponse(e), _) => return Err(Refused::new(e.fields()).into()),
                (Message::ReadyForQuery(_), work) => {
                    self.asked.clear();
                    done = Some(match work.take() {
                        Some(Work::Load { loaded, .. }) => Done::Loaded(loaded),
                        Some(Work::Save { why: Some(why), .. }) => {
                            eprintln!("changes could not be saved. {why}");
                            Done::Refused
                        }
                        Some(Work::Save { missed, .. }) => {
                            for owner in &missed {
                                let who = uuid_text(*owner);
                                eprintln!(
                                    "a change to the account {who} was not saved: its data is not as this server left it"
                                );
                            }
                            Done::Saved(missed)
                        }
                        None => bail!("PostgreSQL answered what it was not asked"),
                    });
                }
                _ => {}
            }
        }
        Ok(done)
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

fn number(b: &[u8]) -> Result<u64> {
    Ok(u64::try_from(i64::from_be_bytes(b.try_into()?))?)
}

fn values<const N: usize>(row: &DataRowBody) -> Result<[Bytes; N]> {
    let (all, mut ranges) = (row.buffer_bytes(), row.ranges());
    let mut values = [const { Bytes::new() }; N];
    for value in &mut values {
        if let Some(Some(range)) = fallible_iterator::FallibleIterator::next(&mut ranges)? {
            *value = all.slice(range);
        }
    }
    Ok(values)
}

/// Takes a user into memory. False: its rows cannot be read, and it stays out.
pub fn enter(engine: Engine, owner: u128, rows: &Rows) -> (Engine, bool) {
    let (engine, result) =
        engine::open(engine, owner, &rows.iter().map(|(v, body)| (*v, &body[..])).collect());
    if let Err(fault) = &result {
        let (who, version) = (uuid_text(owner), fault.version);
        if fault.newer {
            eprintln!("this server is too old to read the account {who}, version {version}");
        } else {
            eprintln!("the account {who} is damaged at version {version}. Restore it from a backup");
        }
    }
    (engine, result.is_ok())
}

const _: () = assert!(HEAD == 34, "how a row begins is part of the stored format");
