use crate::error::{Error, Refused};
use crate::target::Target;
use bytes::{Bytes, BytesMut};
use fallible_iterator::FallibleIterator;
use postgres_protocol::IsNull;
use postgres_protocol::authentication::sasl::{ChannelBinding, SCRAM_SHA_256, ScramSha256};
use postgres_protocol::message::backend::{DataRowBody, Message};
use postgres_protocol::message::frontend;
use rustix::buffer::spare_capacity;
use rustix::io::Errno;
use rustix::net::{RecvFlags, SendFlags, recv, send, sockopt};
use std::io;
use std::net::TcpStream;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;

type Result<T> = std::result::Result<T, Error>;

/// Taken from kernel at once.
const READ: usize = 64 << 10;
/// Output buffer grown past this is given back.
const KEEP: usize = 1 << 20;

pub type Row = Vec<Bytes>;

/// What one statement did.
#[derive(Default, Debug)]
pub struct Outcome {
    pub rows: Vec<Row>,
    /// rows returned or changed
    pub touched: u64,
}

/// To one batch: an outcome for each statement, in order. Refused: nothing of batch happened, and session goes on.
/// Lent by session, which keeps the room: no answer costs an allocation of its own.
pub type Answer<'a> = std::result::Result<std::vec::Drain<'a, Outcome>, Refused>;

/// Session that waits for PostgreSQL.
pub struct Session {
    link: Link,
    version: u32,
}

impl Session {
    /// `settings` hold for this session, such as `application_name`.
    pub fn open(to: &Target, settings: &[(&str, &str)]) -> Result<Session> {
        let mut link = Link::new(connect(to).map_err(Error::Io)?);
        let who = [("user", &*to.user), ("database", &*to.database)];
        frontend::startup_message(who.into_iter().chain(settings.iter().copied()), &mut link.output)
            .map_err(|_| Error::protocol("the name of the user or the database has a NUL character"))?;
        let version = link.sign_in(to.password.as_bytes())?;
        Ok(Session { link, version })
    }

    /// Major.
    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn prepare(&mut self, statement: &str, sql: &str) -> Result<()> {
        frontend::parse(statement, sql, [], &mut self.link.output)?;
        self.send()?;
        self.wait()??;
        Ok(())
    }

    /// One statement, unprepared.
    pub fn run(&mut self, sql: &str) -> Result<Vec<Row>> {
        frontend::parse("", sql, [], &mut self.link.output)?;
        self.ask("", &[])?;
        self.send()?;
        Ok(self.wait()??.flat_map(|done| done.rows).collect())
    }

    /// Adds prepared statement to batch. Each value in parts.
    pub fn ask(&mut self, statement: &str, values: &[&[&[u8]]]) -> Result<()> {
        self.link.ask(statement, values)
    }

    /// Ends batch. Its answer comes behind those of earlier ones.
    pub fn send(&mut self) -> Result<()> {
        self.link.send()
    }

    /// Answer to oldest batch that has none yet.
    pub fn wait(&mut self) -> Result<Answer<'_>> {
        while !self.link.is_answered()? {
            self.link.fill()?;
        }
        Ok(self.link.answer())
    }

    /// For an event loop.
    pub fn into_nonblocking(self) -> Result<Nonblocking> {
        rustix::io::ioctl_fionbio(&self.link.fd, true)?;
        Ok(Nonblocking { link: self.link })
    }
}

/// Session that never waits: what socket does not take or give at once stays for its next turn.
pub struct Nonblocking {
    link: Link,
}

impl Nonblocking {
    /// Adds prepared statement to batch. Each value in parts.
    pub fn ask(&mut self, statement: &str, values: &[&[&[u8]]]) -> Result<()> {
        self.link.ask(statement, values)
    }

    /// Ends batch. Its answer comes behind those of earlier ones.
    pub fn send(&mut self) -> Result<()> {
        self.link.send()
    }

    /// When socket is ready. Then take answers with `answered`.
    pub fn turn(&mut self) -> Result<()> {
        self.link.flush()?;
        self.link.fill()
    }

    /// Answer to oldest batch that has none yet, if all of it is here.
    pub fn answered(&mut self) -> Result<Option<Answer<'_>>> {
        Ok(if self.link.is_answered()? { Some(self.link.answer()) } else { None })
    }

    /// Socket did not take all: watch for when it takes more.
    pub fn wants_write(&self) -> bool {
        self.link.is_blocked()
    }

    /// Bytes of memory.
    pub fn held(&self) -> usize {
        self.link.chunk.capacity() + self.link.input.capacity() + self.link.output.capacity()
    }
}

impl AsFd for Nonblocking {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.link.fd.as_fd()
    }
}

fn connect(to: &Target) -> io::Result<OwnedFd> {
    if to.host.starts_with('/') {
        return Ok(UnixStream::connect(format!("{}/.s.PGSQL.{}", to.host, to.port))?.into());
    }
    let s = TcpStream::connect((&*to.host, to.port))?;
    sockopt::set_tcp_nodelay(&s, true)?;
    // lost server shows in half a minute
    sockopt::set_socket_keepalive(&s, true)?;
    sockopt::set_tcp_keepidle(&s, Duration::from_secs(10))?;
    sockopt::set_tcp_keepintvl(&s, Duration::from_secs(5))?;
    sockopt::set_tcp_keepcnt(&s, 3)?;
    sockopt::set_tcp_user_timeout(&s, 25_000)?;
    Ok(s.into())
}

/// Socket, and what is on its way in both directions. Whether a call waits is socket's mode.
struct Link {
    fd: OwnedFd,
    /// one read, then all not yet understood
    chunk: Vec<u8>,
    input: BytesMut,
    /// rows of `input` went to caller, who shares its room
    shared: bool,
    output: BytesMut,
    /// bytes of `output` that kernel has taken
    sent: usize,
    /// batches not answered yet
    waiting: usize,
    /// of oldest of them, as far as it came
    done: Vec<Outcome>,
    rows: Vec<Row>,
    refused: Option<Refused>,
    /// all of it came: `answer` is next
    whole: bool,
}

impl Link {
    fn new(fd: OwnedFd) -> Link {
        Link {
            fd,
            chunk: Vec::with_capacity(READ),
            input: BytesMut::new(),
            shared: false,
            output: BytesMut::new(),
            sent: 0,
            waiting: 0,
            done: Vec::new(),
            rows: Vec::new(),
            refused: None,
            whole: false,
        }
    }

    /// Returns major version. Waits.
    fn sign_in(&mut self, password: &[u8]) -> Result<u32> {
        let mut scram = ScramSha256::new(password, ChannelBinding::unsupported());
        // server that knows password proves it too
        let mut proved = true;
        let mut version = 0;
        loop {
            self.flush()?;
            let Some(message) = self.message()? else {
                self.fill()?;
                continue;
            };
            match message {
                Message::AuthenticationSasl(offered) => {
                    if !offered.mechanisms().any(|m| Ok(m == SCRAM_SHA_256))? {
                        return Err(Error::protocol(
                            "PostgreSQL does not offer SCRAM-SHA-256, the only way this client signs in",
                        ));
                    }
                    proved = false;
                    frontend::sasl_initial_response(SCRAM_SHA_256, scram.message(), &mut self.output)?;
                }
                Message::AuthenticationSaslContinue(m) => {
                    scram.update(m.data())?;
                    frontend::sasl_response(scram.message(), &mut self.output)?;
                }
                Message::AuthenticationSaslFinal(m) => {
                    let unproved = |e| {
                        Error::protocol(format!("PostgreSQL did not prove that it knows the password: {e}"))
                    };
                    scram.finish(m.data()).map_err(unproved)?;
                    proved = true;
                }
                Message::AuthenticationOk if proved => {}
                Message::ParameterStatus(p) if p.name()? == "server_version" => {
                    let major = p.value()?.split(|c: char| !c.is_ascii_digit()).next().unwrap_or_default();
                    version = major.parse().unwrap_or(0);
                }
                Message::ParameterStatus(_) | Message::BackendKeyData(_) | Message::NoticeResponse(_) => {}
                Message::ErrorResponse(e) => return Err(Refused::new(e.fields()).into()),
                Message::ReadyForQuery(_) if proved => return Ok(version),
                _ => {
                    return Err(Error::protocol(
                        "PostgreSQL asks for the password in another way than SCRAM-SHA-256, the only one this client supports",
                    ));
                }
            }
        }
    }

    fn ask(&mut self, statement: &str, values: &[&[&[u8]]]) -> Result<()> {
        // at once: growing bit by bit copies large value again and again
        let size: usize = values.iter().flat_map(|parts| parts.iter()).map(|part| part.len()).sum();
        self.output.reserve(size + 256);
        let write = |parts: &&[&[u8]], out: &mut BytesMut| {
            parts.iter().for_each(|part| out.extend_from_slice(part));
            Ok(IsNull::No)
        };
        frontend::bind("", statement, [1], values, write, [1], &mut self.output)
            .map_err(|_| Error::protocol("the values of a statement are too large for PostgreSQL"))?;
        frontend::execute("", 0, &mut self.output)?;
        Ok(())
    }

    fn send(&mut self) -> Result<()> {
        frontend::sync(&mut self.output);
        self.waiting += 1;
        self.flush()
    }

    /// Reads what came, up to end of one answer.
    fn is_answered(&mut self) -> Result<bool> {
        while !self.whole
            && let Some(message) = self.message()?
        {
            match message {
                Message::DataRow(row) => {
                    self.rows.push(values(&row)?);
                    self.shared = true;
                }
                Message::CommandComplete(done) => {
                    // some commands count nothing
                    let touched = done.tag()?.rsplit(' ').next().and_then(|n| n.parse().ok()).unwrap_or(0);
                    self.done.push(Outcome { rows: std::mem::take(&mut self.rows), touched });
                }
                Message::ErrorResponse(e) => {
                    let why = Refused::new(e.fields());
                    if why.fatal || self.waiting == 0 {
                        return Err(why.into());
                    }
                    self.rows.clear();
                    self.refused = Some(why);
                }
                Message::ReadyForQuery(_) => {
                    let Some(waiting) = self.waiting.checked_sub(1) else {
                        return Err(Error::protocol("PostgreSQL answered what it was not asked"));
                    };
                    self.waiting = waiting;
                    // rows would keep their room here once caller is done with them. Without rows it serves next answer.
                    if self.shared && self.input.is_empty() {
                        self.input = BytesMut::new();
                        self.shared = false;
                    }
                    self.whole = true;
                }
                _ => {}
            }
        }
        Ok(self.whole)
    }

    fn answer(&mut self) -> Answer<'_> {
        self.whole = false;
        match self.refused.take() {
            Some(why) => {
                self.done.clear();
                Err(why)
            }
            None => Ok(self.done.drain(..)),
        }
    }

    fn message(&mut self) -> Result<Option<Message>> {
        Ok(Message::parse(&mut self.input)?)
    }

    /// Nonblocking: nothing there is no error.
    fn fill(&mut self) -> Result<()> {
        self.chunk.clear();
        match recv(&self.fd, spare_capacity(&mut self.chunk), RecvFlags::empty()) {
            Ok((0, _)) => Err(Error::Io(io::Error::other("PostgreSQL closed the connection"))),
            Ok(_) => {
                self.input.extend_from_slice(&self.chunk);
                Ok(())
            }
            Err(Errno::INTR | Errno::AGAIN) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Nonblocking: what socket does not take stays.
    fn flush(&mut self) -> Result<()> {
        while self.is_blocked() {
            match send(&self.fd, &self.output[self.sent..], SendFlags::NOSIGNAL) {
                Ok(n) => self.sent += n,
                Err(Errno::INTR) => {}
                Err(Errno::AGAIN) => return Ok(()),
                Err(e) => return Err(e.into()),
            }
        }
        self.sent = 0;
        self.output.clear();
        if self.output.capacity() > KEEP {
            self.output = BytesMut::new();
        }
        Ok(())
    }

    fn is_blocked(&self) -> bool {
        self.sent < self.output.len()
    }
}

fn values(row: &DataRowBody) -> Result<Row> {
    let all = row.buffer_bytes();
    Ok(row.ranges().map(|range| Ok(range.map_or_else(Bytes::new, |range| all.slice(range)))).collect()?)
}
