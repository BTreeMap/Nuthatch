//! Thread with own connection: neither PostgreSQL nor large vault holds up loop.
//!
//! One job at a time. User being read is not in memory, so nobody writes their rows. Fold takes rows up to a saved one,
//! and those stay as they are. That it changes nothing is proved in `engine.rs`.

use crate::db::{number, prepare_snapshot, snapshot};
use crate::store::connect;
use crate::text::uuid_text;
use anyhow::{Result, bail};
use nuthatch_core::engine::{Engine, Fault, fold, open};
use nuthatch_postgres::{Bytes, Outcome, Row, Session, Target};
use rustix::event::{EventfdFlags, eventfd};
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};

#[derive(Clone, PartialEq, Eq, Hash)]
pub enum Who {
    Id(u128),
    Address(String),
    /// whose id begins like this
    Start(u64),
    /// who has address, else this id
    Seat(u128, String),
}

pub enum Found {
    /// Without rows there is no such user: engine knows that now.
    User(u128, Engine),
    /// rows cannot be read
    Broken(u128),
    Nobody,
    /// bytes of rows, no room for them
    Large(u64),
}

pub enum Job {
    /// with so many bytes of rows together at most
    Find(Vec<Who>, u64),
    /// rows up to this version, which begins with `tip`
    Fold { uid: u128, version: u64, tip: Vec<u8> },
}

pub enum Done {
    Found(Vec<(Who, Found)>),
    /// bytes of row that replaced all, if one did
    Folded(u128, Option<u64>),
    Lost(anyhow::Error),
}

/// Loop's end.
pub struct Reader {
    jobs: Sender<Job>,
    done: Receiver<Done>,
    bell: Arc<OwnedFd>,
    busy: bool,
}

impl Reader {
    pub fn open(to: &Target) -> Result<Reader> {
        let mut pg = connect(to)?;
        // crash takes back a fold: rows it was made from are still there
        pg.run("SET synchronous_commit = off")?;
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

    /// Readable once job is done.
    pub fn bell(&self) -> &OwnedFd {
        &self.bell
    }

    pub fn busy(&self) -> bool {
        self.busy
    }

    pub fn give(&mut self, job: Job) {
        self.busy = true;
        // thread that is gone has said so
        let _ = self.jobs.send(job);
    }

    pub fn take(&mut self) -> Option<Done> {
        let _ = rustix::io::read(&self.bell, &mut [0; 8]);
        let done = self.done.try_recv().ok()?;
        self.busy = false;
        Some(done)
    }
}

/// Thread's end.
struct Worker {
    pg: Session,
    bell: Arc<OwnedFd>,
}

/// Oldest first.
type Rows = Vec<(u64, Bytes)>;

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

    /// First who they are and how large, then rows of those there is room for.
    fn find(&mut self, all: Vec<Who>, room: u64) -> Result<Vec<(Who, Found)>> {
        for who in &all {
            match who {
                Who::Id(uid) => self.pg.ask("id", &[&[&uid.to_be_bytes()]])?,
                Who::Address(email) => self.pg.ask("address", &[&[email.as_bytes()]])?,
                Who::Start(start) => {
                    let start = start.to_be_bytes();
                    self.pg.ask("start", &[&[&start, &[0; 8]], &[&start, &[0xff; 8]]])?;
                }
                Who::Seat(uid, email) => {
                    self.pg.ask("seat", &[&[&uid.to_be_bytes()], &[email.as_bytes()]])?;
                }
            }
        }
        self.pg.send()?;
        let mut found = Vec::with_capacity(all.len());
        let mut total = 0;
        // next batch goes out meanwhile
        let sizes: Vec<Outcome> = self.pg.wait()??.collect();
        for outcome in sizes {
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
        self.pg.send()?;
        let mut rows = self.pg.wait()??;
        for found in &mut found {
            if let Found::User(uid, _) = *found
                && let Some(outcome) = rows.next()
            {
                *found = enter(uid, &read_rows(outcome.rows)?);
            }
        }
        Ok(all.into_iter().zip(found).collect())
    }

    /// Bytes of new row. None: rows stay as they are.
    fn fold(&mut self, uid: u128, version: u64, tip: &[u8]) -> Result<Option<u64>> {
        self.ask_rows(uid, version)?;
        self.pg.send()?;
        let rows = read_rows(self.pg.wait()??.flat_map(|outcome| outcome.rows).collect())?;
        let whole = match fold(uid, &borrowed(&rows)) {
            Ok(whole) => whole,
            Err(fault) => {
                complain(uid, &fault);
                return Ok(None);
            }
        };
        drop(rows);
        snapshot(&mut self.pg, uid, tip, &whole)?;
        self.pg.send()?;
        let took_place = match self.pg.wait()? {
            Ok(mut done) => done.all(|outcome| outcome.touched > 0),
            Err(why) => {
                eprintln!("the rows of the account {} could not be folded. {why}", uuid_text(uid));
                return Ok(None);
            }
        };
        Ok(took_place.then_some((whole.head.len() + whole.payload.len()) as u64))
    }

    fn ask_rows(&mut self, uid: u128, version: u64) -> Result<()> {
        Ok(self.pg.ask("load", &[&[&uid.to_be_bytes()], &[&version.to_be_bytes()]])?)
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
