//! Three connections, opened together and lost together.
//!
//! Lost session = lost lock: other server may have written since, so next one starts from rows.

use crate::db::Db;
use crate::parts::Parts;
use crate::pg::{Target, passes};
use crate::reader::Reader;
use anyhow::{Context, Result};
use std::time::Duration;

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

    fn attempt(to: &Target) -> Result<Store> {
        // lock first
        let (log, accounts) = Db::open(to)?;
        Ok(Store { log, reader: Reader::open(to)?, parts: Parts::open(to)?, accounts })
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
