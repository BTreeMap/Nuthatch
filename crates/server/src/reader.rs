//! Reads users and folds their rows, in a thread with a connection of its own: neither PostgreSQL nor a large vault
//! holds up the loop.
//!
//! One job at a time. Nobody writes the rows of a user who is being read, because that user is not in memory. A fold
//! takes rows up to one that is saved, and those stay as they are. That it changes nothing is proved in `engine.rs`.

use crate::db::{number, prepare_snapshot, snapshot};
use crate::pg::{Pg, Row, Target};
use crate::text::uuid_text;
use anyhow::{Result, bail};
use nuthatch_core::engine::{Engine, Fault, fold, open};
use rustix::event::{EventfdFlags, eventfd};
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};

/// Whom to look for.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum Who {
    Id(u128),
    /// the user with this email address
    Address(String),
    /// the user whose id begins like this
    Start(u64),
    /// the user with this email address or else with this id, for one who wants to be both
    Seat(u128, String),
}

pub enum Found {
    /// Without rows there is no such user: the engine knows that now.
    User(u128, Engine),
    /// the rows cannot be read
    Broken(u128),
    Nobody,
    /// so many bytes of rows, and no room for them
    Large(u64),
}

pub enum Job {
    /// everyone here, with at most so many bytes of rows together
    Find(Vec<Who>, u64),
    /// the user's rows up to this version, which begins with `tip`
    Fold { uid: u128, version: u64, tip: Vec<u8> },
}

pub enum Done {
    Found(Vec<(Who, Found)>),
    /// bytes of the row that took the place of all, if one did
    Folded(u128, Option<u64>),
    Lost(anyhow::Error),
}

/// The loop's end.
pub struct Reader {
    jobs: Sender<Job>,
    done: Receiver<Done>,
    bell: Arc<OwnedFd>,
    busy: bool,
}

impl Reader {
    pub fn open(to: &Target) -> Result<Reader> {
        let mut pg = Pg::connect(to)?;
        // what a crash takes back of a fold are the rows it was made from
        pg.rows("SET synchronous_commit = off")?;
        let whose = [
            ("id", "$1::uuid"),
            ("address", "(SELECT owner FROM nuthatch_address WHERE email = $1)"),
            (
                "start",
                "(SELECT owner FROM nuthatch_log WHERE owner BETWEEN $1 AND $2 ORDER BY owner LIMIT 1)",
            ),
            ("seat", "coalesce((SELECT owner FROM nuthatch_address WHERE email = $2), $1::uuid)"),
        ];
        for (name, owner) in whose {
            let sql = format!(
                "SELECT who, (SELECT coalesce(sum(length(body)), 0)::bigint FROM nuthatch_log WHERE owner = who) \
                 FROM (SELECT {owner} AS who) w"
            );
            pg.prepare(name, &sql)?;
        }
        pg.prepare(
            "load",
            "SELECT version, body FROM nuthatch_log WHERE owner = $1 AND version <= $2 ORDER BY version",
        )?;
        prepare_snapshot(&mut pg)?;

        let bell = Arc::new(eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)?);
        let (jobs, incoming) = channel();
        let (outgoing, done) = channel();
        let worker = Worker { pg, bell: bell.clone() };
        std::thread::Builder::new().name("reader".into()).spawn(move || worker.run(&incoming, &outgoing))?;
        Ok(Reader { jobs, done, bell, busy: false })
    }

    /// Readable once a job is done.
    pub fn bell(&self) -> &OwnedFd {
        &self.bell
    }

    pub fn busy(&self) -> bool {
        self.busy
    }

    pub fn give(&mut self, job: Job) {
        self.busy = true;
        // a thread that is gone has said so
        let _ = self.jobs.send(job);
    }

    pub fn take(&mut self) -> Option<Done> {
        let _ = rustix::io::read(&self.bell, &mut [0; 8]);
        let done = self.done.try_recv().ok()?;
        self.busy = false;
        Some(done)
    }
}

/// The thread's end.
struct Worker {
    pg: Pg,
    bell: Arc<OwnedFd>,
}

/// One user's, oldest first.
type Rows = Vec<(u64, bytes::Bytes)>;

impl Worker {
    fn run(mut self, jobs: &Receiver<Job>, done: &Sender<Done>) {
        for job in jobs {
            let result = match job {
                Job::Find(who, room) => self.find(who, room).map(Done::Found),
                Job::Fold { uid, version, tip } => {
                    self.fold(uid, version, &tip).map(|size| Done::Folded(uid, size))
                }
            };
            let lost = result.is_err();
            if done.send(result.unwrap_or_else(Done::Lost)).is_err() || lost {
                break;
            }
            let _ = rustix::io::write(&self.bell, &1u64.to_ne_bytes());
        }
        let _ = rustix::io::write(&self.bell, &1u64.to_ne_bytes());
    }

    /// First asks for all who they are and how large, then for the rows of those there is room for.
    fn find(&mut self, all: Vec<Who>, room: u64) -> Result<Vec<(Who, Found)>> {
        for who in &all {
            match who {
                Who::Id(uid) => self.pg.bind("id", &[&[&uid.to_be_bytes()]])?,
                Who::Address(email) => self.pg.bind("address", &[&[email.as_bytes()]])?,
                Who::Start(start) => {
                    let start = start.to_be_bytes();
                    self.pg.bind("start", &[&[&start, &[0; 8]], &[&start, &[0xff; 8]]])?;
                }
                Who::Seat(uid, email) => {
                    self.pg.bind("seat", &[&[&uid.to_be_bytes()], &[email.as_bytes()]])?;
                }
            }
        }
        self.pg.sync()?;
        let mut found = Vec::with_capacity(all.len());
        let mut total = 0;
        for outcome in self.pg.finish()? {
            let [row] = &outcome.rows[..] else { bail!("PostgreSQL answered what it was not asked") };
            if row[0].is_empty() {
                found.push(Found::Nobody);
                continue;
            }
            let (uid, size) = (u128::from_be_bytes(row[0][..].try_into()?), number(&row[1])?);
            if size > room - total {
                found.push(Found::Large(size));
                continue;
            }
            total += size;
            self.ask_rows(uid, i64::MAX as u64)?;
            found.push(Found::User(uid, Engine::new()));
        }
        self.pg.sync()?;
        let mut rows = self.pg.finish()?.into_iter();
        for found in &mut found {
            if let Found::User(uid, _) = *found
                && let Some(outcome) = rows.next()
            {
                *found = enter(uid, &read_rows(outcome.rows)?);
            }
        }
        Ok(all.into_iter().zip(found).collect())
    }

    /// Bytes of the row that now stands for all up to this version. None: the rows stay as they are.
    fn fold(&mut self, uid: u128, version: u64, tip: &[u8]) -> Result<Option<u64>> {
        self.ask_rows(uid, version)?;
        self.pg.sync()?;
        let rows = read_rows(self.pg.finish()?.into_iter().flat_map(|done| done.rows).collect())?;
        let whole = match fold(uid, &borrowed(&rows)) {
            Ok(whole) => whole,
            Err(fault) => {
                complain(uid, &fault);
                return Ok(None);
            }
        };
        drop(rows);
        snapshot(&mut self.pg, uid, tip, &whole)?;
        self.pg.sync()?;
        match self.pg.attempt()? {
            Ok(done) if done.iter().all(|done| done.touched > 0) => {
                Ok(Some((whole.head.len() + whole.payload.len()) as u64))
            }
            Ok(_) => Ok(None),
            Err(why) => {
                eprintln!("the rows of the account {} could not be folded. {why}", uuid_text(uid));
                Ok(None)
            }
        }
    }

    fn ask_rows(&mut self, uid: u128, version: u64) -> Result<()> {
        self.pg.bind("load", &[&[&uid.to_be_bytes()], &[&version.to_be_bytes()]])
    }
}

fn read_rows(rows: Vec<Row>) -> Result<Rows> {
    rows.into_iter().map(|row| Ok((number(&row[0])?, row[1].clone()))).collect()
}

fn borrowed(rows: &Rows) -> Vec<(u64, &[u8])> {
    rows.iter().map(|(version, body)| (*version, &body[..])).collect()
}

fn enter(uid: u128, rows: &Rows) -> Found {
    match open(Engine::new(), uid, &borrowed(rows)) {
        (engine, Ok(())) => Found::User(uid, engine),
        (_, Err(fault)) => {
            complain(uid, &fault);
            Found::Broken(uid)
        }
    }
}

fn complain(uid: u128, fault: &Fault) {
    let (who, version) = (uuid_text(uid), fault.version);
    if fault.newer {
        eprintln!("this server is too old to read the account {who}, version {version}");
    } else {
        eprintln!("the account {who} is damaged at version {version}. Restore it from a backup");
    }
}
