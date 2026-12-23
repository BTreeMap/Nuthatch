//! As much of a PostgreSQL connection as this server needs. It blocks until `detach`; then the loop drives it.

use anyhow::{Context, Result, bail};
use bytes::{Bytes, BytesMut};
use fallible_iterator::FallibleIterator;
use percent_encoding::percent_decode_str;
use postgres_protocol::IsNull;
use postgres_protocol::authentication::sasl::{ChannelBinding, SCRAM_SHA_256, ScramSha256};
use postgres_protocol::message::backend::{CommandCompleteBody, ErrorFields, Message};
use postgres_protocol::message::frontend;
use rustix::buffer::spare_capacity;
use rustix::io::Errno;
use rustix::net::{RecvFlags, SendFlags, recv, send, sockopt};
use std::fmt;
use std::net::TcpStream;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;

/// Session settings. Whatever the server's defaults, a commit waits for the disk, and a quiet connection stays.
/// A lost one ends within half a minute, so that a second server can take over. Every statement names its rows by
/// key, so all are planned once, by index: a small table without statistics would tempt PostgreSQL to read it whole.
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

pub struct Target {
    pub user: String,
    pub password: String,
    host: String,
    port: u16,
    database: String,
}

impl Target {
    /// `postgres://user:password@host:port/database`. For a Unix socket, `?host=` names its directory.
    pub fn parse(url: &str) -> Option<Target> {
        let text = |s: &str| percent_decode_str(s).decode_utf8().ok().map(String::from);
        let rest = url.strip_prefix("postgres://").or_else(|| url.strip_prefix("postgresql://"))?;
        let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
        let (place, database) = rest.split_once('/')?;
        let (user, place) = place.rsplit_once('@').unwrap_or(("", place));
        let (user, password) = user.split_once(':').unwrap_or((user, ""));
        // an IPv6 address is in brackets, with colons of its own
        let (host, port) = match place.rsplit_once(':') {
            Some((host, port)) if !port.ends_with(']') => (host, port.parse().ok()?),
            _ => (place, 5432),
        };
        let mut host = text(host.trim_start_matches('[').trim_end_matches(']'))?;
        for option in query.split('&').filter(|o| !o.is_empty()) {
            // another option could ask for something this client does not do, such as TLS
            host = text(option.strip_prefix("host=")?)?;
        }
        let (user, password, database) = (text(user)?, text(password)?, text(database)?);
        (!user.is_empty() && !host.is_empty() && !database.is_empty()).then_some(Target {
            user,
            password,
            host,
            port,
            database,
        })
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{} at {}:{}", self.database, self.host, self.port)
    }
}

/// PostgreSQL refused.
#[derive(Debug)]
pub struct Refused {
    code: String,
    message: String,
}

impl Refused {
    pub fn new(mut fields: ErrorFields) -> Refused {
        let mut e = Refused { code: String::new(), message: String::new() };
        while let Ok(Some(field)) = fields.next() {
            let value = String::from_utf8_lossy(field.value_bytes()).into_owned();
            match field.type_() {
                b'C' => e.code = value,
                b'M' => e.message = value,
                _ => {}
            }
        }
        e
    }

    /// It is starting, stopping, recovering from a crash, or short of something.
    fn passes(&self) -> bool {
        matches!(&*self.code, "57P01" | "57P02" | "57P03") || self.code.starts_with("53")
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "PostgreSQL: {} ({})", self.message, self.code)
    }
}

impl std::error::Error for Refused {}

/// Worth another try: PostgreSQL is not there yet.
pub fn passes(e: &anyhow::Error) -> bool {
    e.downcast_ref::<Refused>().map_or(e.is::<std::io::Error>() || e.is::<Errno>(), Refused::passes)
}

/// The values of a row, in binary. Null is empty.
pub type Row = Vec<Bytes>;

/// What one statement did.
pub struct Outcome {
    pub rows: Vec<Row>,
    /// how many rows it returned or changed
    pub touched: u64,
}

pub fn touched(done: &CommandCompleteBody) -> Result<u64> {
    let tag = done.tag()?;
    // some commands count nothing, such as CREATE TABLE
    Ok(tag.rsplit(' ').next().and_then(|n| n.parse().ok()).unwrap_or(0))
}

pub struct Pg {
    fd: OwnedFd,
    /// what one read brings, then all that is not yet understood
    chunk: Vec<u8>,
    input: BytesMut,
    output: BytesMut,
    /// bytes of `output` the kernel has taken
    sent: usize,
    /// major version
    pub version: u32,
}

impl Pg {
    pub fn connect(to: &Target) -> Result<Pg> {
        let fd: OwnedFd = if to.host.starts_with('/') {
            UnixStream::connect(format!("{}/.s.PGSQL.{}", to.host, to.port))?.into()
        } else {
            let s = TcpStream::connect((&*to.host, to.port))?;
            s.set_nodelay(true)?;
            // notices a server that is gone as soon as it would notice us
            sockopt::set_socket_keepalive(&s, true)?;
            sockopt::set_tcp_keepidle(&s, Duration::from_secs(10))?;
            sockopt::set_tcp_keepintvl(&s, Duration::from_secs(5))?;
            sockopt::set_tcp_keepcnt(&s, 3)?;
            sockopt::set_tcp_user_timeout(&s, 25_000)?;
            s.into()
        };
        let (chunk, input, output) = (Vec::with_capacity(64 << 10), BytesMut::new(), BytesMut::new());
        let mut pg = Pg { fd, chunk, input, output, sent: 0, version: 0 };
        let who = [("user", &*to.user), ("database", &*to.database)];
        frontend::startup_message(who.into_iter().chain(SETTINGS), &mut pg.output)?;
        pg.sign_in(to.password.as_bytes())?;
        Ok(pg)
    }

    fn sign_in(&mut self, password: &[u8]) -> Result<()> {
        let mut scram = ScramSha256::new(password, ChannelBinding::unsupported());
        // a server that knows the password proves it too
        let mut proved = true;
        loop {
            self.send()?;
            match self.next()? {
                Message::AuthenticationSasl(offered) => {
                    if !offered.mechanisms().any(|m| Ok(m == SCRAM_SHA_256))? {
                        bail!("PostgreSQL does not offer SCRAM-SHA-256, the only way this server signs in");
                    }
                    proved = false;
                    frontend::sasl_initial_response(SCRAM_SHA_256, scram.message(), &mut self.output)?;
                }
                Message::AuthenticationSaslContinue(m) => {
                    scram.update(m.data())?;
                    frontend::sasl_response(scram.message(), &mut self.output)?;
                }
                Message::AuthenticationSaslFinal(m) => {
                    scram.finish(m.data()).context("PostgreSQL did not prove that it knows the password")?;
                    proved = true;
                }
                Message::AuthenticationOk if proved => {}
                Message::ParameterStatus(p) if p.name()? == "server_version" => {
                    let major = p.value()?.split(|c: char| !c.is_ascii_digit()).next().unwrap_or_default();
                    self.version = major.parse().unwrap_or(0);
                }
                Message::ParameterStatus(_) | Message::BackendKeyData(_) | Message::NoticeResponse(_) => {}
                Message::ReadyForQuery(_) if proved => return Ok(()),
                _ => bail!(
                    "PostgreSQL asks for the password in another way than SCRAM-SHA-256, the only one this server supports"
                ),
            }
        }
    }

    /// The next message, however long it takes.
    fn next(&mut self) -> Result<Message> {
        loop {
            if let Some(message) = Message::parse(&mut self.input)? {
                if let Message::ErrorResponse(e) = message {
                    return Err(Refused::new(e.fields()).into());
                }
                return Ok(message);
            }
            self.fill()?;
        }
    }

    fn fill(&mut self) -> Result<()> {
        self.chunk.clear();
        match recv(&self.fd, spare_capacity(&mut self.chunk), RecvFlags::empty()) {
            Ok((0, _)) => return Err(std::io::Error::other("PostgreSQL closed the connection").into()),
            Ok(_) | Err(Errno::INTR) => self.input.extend_from_slice(&self.chunk),
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }

    /// Runs one statement and returns its rows, values in binary.
    pub fn rows(&mut self, sql: &str) -> Result<Vec<Row>> {
        frontend::parse("", sql, [], &mut self.output)?;
        self.bind("", &[])?;
        self.sync()?;
        Ok(self.finish()?.into_iter().flat_map(|done| done.rows).collect())
    }

    pub fn prepare(&mut self, name: &str, sql: &str) -> Result<()> {
        frontend::parse(name, sql, [], &mut self.output)?;
        self.sync()?;
        self.finish().map(drop)
    }

    /// Waits for the end of what `sync` sent, and returns what each statement did.
    pub fn finish(&mut self) -> Result<Vec<Outcome>> {
        let (mut all, mut rows) = (Vec::new(), Vec::new());
        loop {
            match self.next()? {
                Message::DataRow(row) => {
                    let values = row.buffer_bytes();
                    let ranges = row.ranges().map(|r| Ok(r.map_or_else(Bytes::new, |r| values.slice(r))));
                    rows.push(ranges.collect()?);
                }
                Message::CommandComplete(c) => {
                    all.push(Outcome { rows: std::mem::take(&mut rows), touched: touched(&c)? });
                }
                Message::ReadyForQuery(_) => {
                    // or the room for all these rows would stay with it
                    if self.input.is_empty() {
                        self.input = BytesMut::new();
                    }
                    return Ok(all);
                }
                _ => {}
            }
        }
    }

    /// The same for a transaction that may be refused. Then the connection goes on.
    pub fn attempt(&mut self) -> Result<Result<Vec<Outcome>, Refused>> {
        match self.finish().map_err(|e| e.downcast::<Refused>()) {
            Ok(all) => Ok(Ok(all)),
            Err(Ok(refused)) => {
                self.finish()?;
                Ok(Err(refused))
            }
            Err(Err(e)) => Err(e),
        }
    }

    /// Runs a prepared statement, once `sync` sends it. Each value is given in parts.
    pub fn bind(&mut self, name: &str, values: &[&[&[u8]]]) -> Result<()> {
        // at once: to grow it bit by bit would copy a large value again and again
        self.output.reserve(
            values.iter().flat_map(|parts| parts.iter()).map(|part| part.len()).sum::<usize>() + 256,
        );
        let write = |parts: &&[&[u8]], out: &mut BytesMut| {
            parts.iter().for_each(|part| out.extend_from_slice(part));
            Ok(IsNull::No)
        };
        if frontend::bind("", name, [1], values, write, [1], &mut self.output).is_err() {
            bail!("too large for PostgreSQL");
        }
        frontend::execute("", 0, &mut self.output)?;
        Ok(())
    }

    /// Ends a transaction of everything bound since the last one, and sends it.
    pub fn sync(&mut self) -> Result<()> {
        frontend::sync(&mut self.output);
        self.send()
    }

    /// From here on nothing waits for the socket.
    pub fn detach(&self) -> Result<()> {
        Ok(rustix::io::ioctl_fionbio(&self.fd, true)?)
    }

    pub fn fd(&self) -> &OwnedFd {
        &self.fd
    }

    /// Bytes of memory its buffers take.
    pub fn held(&self) -> usize {
        self.chunk.capacity() + self.input.capacity() + self.output.capacity()
    }

    /// Bytes wait until the socket takes more.
    pub fn blocked(&self) -> bool {
        self.sent < self.output.len()
    }

    pub fn send(&mut self) -> Result<()> {
        while self.blocked() {
            match send(&self.fd, &self.output[self.sent..], SendFlags::NOSIGNAL) {
                Ok(n) => self.sent += n,
                Err(Errno::INTR) => {}
                Err(Errno::AGAIN) => return Ok(()),
                Err(e) => return Err(e.into()),
            }
        }
        self.sent = 0;
        self.output.clear();
        if self.output.capacity() > 1 << 20 {
            self.output = BytesMut::new();
        }
        Ok(())
    }

    /// Goes on when the socket is ready: sends what waits, reads what has come.
    pub fn turn(&mut self) -> Result<()> {
        self.send()?;
        match self.fill() {
            Err(e) if e.downcast_ref() == Some(&Errno::AGAIN) => Ok(()),
            result => result,
        }
    }

    /// The next message that has come whole.
    pub fn come(&mut self) -> Result<Option<Message>> {
        Ok(Message::parse(&mut self.input)?)
    }
}
