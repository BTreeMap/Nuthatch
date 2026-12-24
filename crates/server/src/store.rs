//! Three connections, opened together and lost together.
//!
//! Lost session = lost lock: other server may have written since, so next one starts from rows.

use crate::db::Db;
use crate::parts::Parts;
use crate::reader::Reader;
use anyhow::{Context, Result};
use nuthatch_postgres::{Error, Session, Target};
use std::time::Duration;

/// Commit waits for disk, quiet connection stays, lost one ends in half a minute so that second server can take over.
/// Every statement names rows by key: plan once, by index. Small table without statistics would tempt PostgreSQL to read it whole.
const SETTINGS: [(&str, &str); 15] = [
    ("application_name", "nuthatch"),
    ("synchronous_commit", "on"),
    ("statement_timeout", "0"),
    ("lock_timeout", "0"),
    ("transaction_timeout", "0"),
    ("idle_session_timeout", "0"),
    ("tcp_keepalives_idle", "10"),
    ("tcp_keepalives_interval", "5"),
    ("tcp_keepalives_count", "3"),
    ("plan_cache_mode", "force_generic_plan"),
    ("enable_seqscan", "off"),
    ("enable_bitmapscan", "off"),
    ("enable_hashjoin", "off"),
    ("enable_mergejoin", "off"),
    ("jit", "off"),
];

pub fn connect(to: &Target) -> Result<Session> {
    Ok(Session::open(to, &SETTINGS)?)
}

pub struct Store {
    pub log: Db,
    pub reader: Reader,
    pub parts: Parts,
    /// at start
    pub accounts: u64,
}

impl Store {
    /// However long PostgreSQL takes to start.
    pub fn open(to: &Target) -> Result<Store> {
        let mut said = false;
        loop {
            match Store::attempt(to) {
                Err(e) if e.downcast_ref().is_some_and(Error::is_transient) => {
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

    fn attempt(to: &Target) -> Result<Store> {
        // lock first
        let (log, accounts) = Db::open(to)?;
        Ok(Store { log, reader: Reader::open(to)?, parts: Parts::open(to)?, accounts })
    }
}
