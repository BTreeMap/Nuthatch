//! PostgreSQL client for a program with its own event loop: one session, no thread, no runtime.
//!
//! Statements go out in batches. Batch = one transaction, answered as a whole and in order, so many can be on their way.
//! `Session` waits for PostgreSQL. `Nonblocking` never does: loop watches its socket and gives it a turn.
//!
//! Values = bytes in PostgreSQL's binary format. Null comes as empty value.

mod error;
mod session;
mod target;

pub use bytes::Bytes;
pub use error::{Error, Refused};
pub use session::{Answer, Nonblocking, Outcome, Row, Session};
pub use target::Target;
