use fallible_iterator::FallibleIterator;
use postgres_protocol::message::backend::ErrorFields;
use rustix::io::Errno;
use std::{fmt, io};

/// Session is of no use after one.
#[derive(Debug)]
pub enum Error {
    /// not reachable, or lost
    Io(io::Error),
    /// PostgreSQL ended session, or did not begin it
    Refused(Refused),
    /// PostgreSQL does not speak as this client expects
    Protocol(String),
}

impl Error {
    /// PostgreSQL is not there yet. Asking again helps.
    pub fn is_transient(&self) -> bool {
        match self {
            Error::Io(_) => true,
            Error::Refused(why) => why.is_transient(),
            Error::Protocol(_) => false,
        }
    }

    pub(crate) fn protocol(what: impl Into<String>) -> Error {
        Error::Protocol(what.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Error::Io(e) => e.fmt(f),
            Error::Refused(why) => why.fmt(f),
            Error::Protocol(what) => f.write_str(what),
        }
    }
}

impl std::error::Error for Error {}

impl From<Errno> for Error {
    fn from(e: Errno) -> Error {
        Error::Io(e.into())
    }
}

/// Only `postgres-protocol` gives these here, for messages it cannot read or write. Socket gives `Errno`.
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Error {
        Error::Protocol(format!("PostgreSQL sent what this client does not understand: {e}"))
    }
}

impl From<Refused> for Error {
    fn from(why: Refused) -> Error {
        Error::Refused(why)
    }
}

/// PostgreSQL says no, and why.
#[derive(Debug)]
pub struct Refused {
    code: String,
    message: String,
    /// it ends session too
    pub(crate) fatal: bool,
}

impl Refused {
    pub(crate) fn new(mut fields: ErrorFields) -> Refused {
        let mut why = Refused { code: String::new(), message: String::new(), fatal: false };
        while let Ok(Some(field)) = fields.next() {
            let value = String::from_utf8_lossy(field.value_bytes());
            match field.type_() {
                b'C' => why.code = value.into_owned(),
                b'M' => why.message = value.into_owned(),
                // in English, whatever language PostgreSQL speaks
                b'V' => why.fatal = value != "ERROR",
                _ => {}
            }
        }
        why
    }

    /// Starting, stopping, recovering, or short of something.
    fn is_transient(&self) -> bool {
        matches!(&*self.code, "57P01" | "57P02" | "57P03") || self.code.starts_with("53")
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "PostgreSQL: {} ({})", self.message, self.code)
    }
}

impl std::error::Error for Refused {}
