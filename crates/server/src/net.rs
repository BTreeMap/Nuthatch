//! The loop: one thread, every connection, one commit at a time.
//!
//! A turn reads what the kernel has, runs every whole request and sends the answers. Changes are saved in the
//! background: what comes in during one commit shares the next. An answer that shows a change waits until that is
//! saved, so none shows what a power cut could undo. Nothing else waits, and nothing needs a lock.

use crate::api::{self, Next};
use crate::app::App;
use crate::db::Db;
use crate::http::{MAX_OPEN_BODY, Parsed, Reply, parse};
use crate::hub::{self, Push, Seat, Socket};
use crate::page;
use anyhow::{Context, Result};
use rustix::buffer::spare_capacity;
use rustix::event::{Timespec, epoll};
use rustix::io::Errno;
use rustix::net::{RecvFlags, SendFlags, SocketFlags, accept_with, recv, send, sockopt};
use std::net::TcpListener;
use std::os::fd::OwnedFd;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const LISTENER: u64 = u64::MAX;
const DATABASE: u64 = u64::MAX - 1;
const MAX_CONNECTIONS: usize = 4096;
/// Room for a request without its body, and for most with one.
const READ: usize = 8 << 10;
/// An input buffer grown past this by one large request is given back.
const KEEP: usize = 64 << 10;
/// Largest output buffer worth keeping for the next answer.
const SPARE: usize = 8 << 20;

/// seconds
const SWEEP: u64 = 5;
const IDLE: u64 = 120;
/// from the first byte of a request to its last
const REQUEST: u64 = 300;
/// nanoseconds between looks at handshakes that wait for an answer
const GREET: i64 = 250_000_000;
/// SignalR clients hang up after 30 seconds of silence
const PING: u64 = 15;

struct Conn {
    fd: OwnedFd,
    input: Vec<u8>,
    output: Vec<u8>,
    /// bytes of `output` the kernel has taken
    sent: usize,
    /// commit that `output` waits for
    hold: u64,
    /// close once `output` is sent
    last: bool,
    /// waiting for the socket to take more
    blocked: bool,
    /// told to go on sending a body
    continued: bool,
    /// for live updates, once it is no longer one for requests
    socket: Option<Socket>,
    /// seconds: last sign of life, start of the request being read, last ping
    seen: u64,
    began: Option<u64>,
    pinged: u64,
}

pub struct Loop {
    app: App,
    db: Db,
    /// the database socket is to take more
    writing: bool,
    poll: OwnedFd,
    listener: TcpListener,
    conns: Vec<Option<Conn>>,
    free: Vec<usize>,
    open: usize,
    /// connections with something to send
    ready: Vec<usize>,
    /// connections whose answer waits for a commit
    held: Vec<usize>,
    /// sockets whose handshake waits for an answer
    asking: Vec<usize>,
    /// live updates, and the commit each waits for
    news: Vec<(u64, Push)>,
    /// One output buffer for whoever answers next. A sync fills hundreds of kilobytes: growing a new
    /// buffer to that size, page by page, costs more than filling it.
    spare: Vec<u8>,
    start: Instant,
    swept: u64,
}

impl Loop {
    pub fn new(app: App, db: Db, listener: TcpListener) -> Result<Loop> {
        listener.set_nonblocking(true)?;
        // accepted sockets inherit it
        sockopt::set_tcp_nodelay(&listener, true)?;
        let poll = epoll::create(epoll::CreateFlags::CLOEXEC)?;
        epoll::add(&poll, &listener, epoll::EventData::new_u64(LISTENER), epoll::EventFlags::IN)?;
        epoll::add(&poll, db.fd(), epoll::EventData::new_u64(DATABASE), epoll::EventFlags::IN)?;
        Ok(Loop {
            app,
            db,
            writing: false,
            poll,
            listener,
            conns: Vec::new(),
            free: Vec::new(),
            open: 0,
            ready: Vec::new(),
            held: Vec::new(),
            asking: Vec::new(),
            news: Vec::new(),
            spare: Vec::new(),
            start: Instant::now(),
            swept: 0,
        })
    }

    pub fn run(mut self) -> Result<()> {
        let mut events = Vec::with_capacity(256);
        loop {
            // with nobody connected there is nothing to time out
            let wait = match self.asking[..] {
                [] => Timespec { tv_sec: SWEEP as i64, tv_nsec: 0 },
                _ => Timespec { tv_sec: 0, tv_nsec: GREET },
            };
            events.clear();
            match epoll::wait(&self.poll, spare_capacity(&mut events), (self.open > 0).then_some(&wait)) {
                Ok(_) | Err(Errno::INTR) => {}
                Err(e) => return Err(e).context("cannot wait for connections"),
            }
            self.turn(&events)?;
        }
    }

    fn turn(&mut self, events: &[epoll::Event]) -> Result<()> {
        self.app.now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
        let time = self.start.elapsed().as_secs();
        for event in events {
            let (data, flags) = (event.data.u64(), event.flags);
            if data == LISTENER {
                self.accept(time);
                continue;
            }
            if data == DATABASE {
                // state is ahead of the log now: stopping is the only safe answer to an error
                if self.db.saved().context("cannot save changes")? {
                    self.app.commit_done();
                    self.ready.append(&mut self.held);
                }
                continue;
            }
            let i = data as usize;
            if flags.contains(epoll::EventFlags::OUT) {
                self.ready.push(i);
            } else {
                self.readable(i, time);
            }
        }
        self.save().context("cannot save changes")?;
        self.greet();
        self.tell();
        while let Some(i) = self.ready.pop() {
            self.flush(i);
        }
        // last, so that a device hears it was signed out before its socket closes
        if time >= self.swept + SWEEP {
            self.sweep(time);
        }
        Ok(())
    }

    /// Starts the next commit, unless one is under way.
    fn save(&mut self) -> Result<()> {
        if !self.db.busy() && self.app.engine().unsaved() > 0 {
            if self.db.wants_compaction() {
                let block = self.app.with(|e| e.compact());
                self.db.replace(&block)?;
            } else {
                let at = self.db.end();
                let block = self.app.with(|e| e.seal(at));
                self.db.append(&block)?;
            }
            self.app.batch += 1;
        }
        if self.writing != self.db.blocked() {
            self.writing = !self.writing;
            let more = if self.writing { epoll::EventFlags::OUT } else { epoll::EventFlags::empty() };
            let flags = epoll::EventFlags::IN | more;
            epoll::modify(&self.poll, self.db.fd(), epoll::EventData::new_u64(DATABASE), flags)?;
        }
        Ok(())
    }

    fn accept(&mut self, time: u64) {
        while self.open < MAX_CONNECTIONS {
            let fd = match accept_with(&self.listener, SocketFlags::NONBLOCK | SocketFlags::CLOEXEC) {
                Ok(fd) => fd,
                Err(Errno::AGAIN) => return,
                // gone before we got to it, or out of descriptors: the next turn tries again
                Err(_) => return,
            };
            let i = self.free.pop().unwrap_or(self.conns.len());
            if epoll::add(&self.poll, &fd, epoll::EventData::new_u64(i as u64), epoll::EventFlags::IN)
                .is_err()
            {
                self.free.push(i);
                return;
            }
            let conn = Conn {
                fd,
                input: Vec::with_capacity(READ),
                output: Vec::new(),
                sent: 0,
                hold: 0,
                last: false,
                blocked: false,
                continued: false,
                socket: None,
                seen: time,
                began: None,
                pinged: time,
            };
            if i == self.conns.len() {
                self.conns.push(Some(conn));
            } else {
                self.conns[i] = Some(conn);
            }
            self.open += 1;
        }
    }

    fn close(&mut self, i: usize) {
        if self.conns[i].take().is_some() {
            self.free.push(i);
            self.open -= 1;
        }
    }

    fn readable(&mut self, i: usize, time: u64) {
        let Some(conn) = self.conns.get_mut(i).and_then(Option::as_mut) else {
            return;
        };
        if conn.input.capacity() - conn.input.len() < READ / 2 {
            conn.input.reserve(READ);
        }
        match recv(&conn.fd, spare_capacity(&mut conn.input), RecvFlags::empty()) {
            Ok((0, _)) => return self.close(i),
            Ok(_) => conn.seen = time,
            Err(Errno::AGAIN | Errno::INTR) => return,
            Err(_) => return self.close(i),
        }
        self.work(i, time);
    }

    /// Runs what is in the input buffer.
    fn work(&mut self, i: usize, time: u64) {
        let Some(conn) = self.conns.get_mut(i).and_then(Option::as_mut) else {
            return;
        };
        if let Some(socket) = &mut conn.socket {
            match hub::receive(socket, &mut conn.input, &mut conn.output) {
                Ok(n) => drop(conn.input.drain(..n)),
                Err(()) => conn.last = true,
            }
            if socket.waits() && !self.asking.contains(&i) {
                self.asking.push(i);
            }
            self.ready.push(i);
            return;
        }
        if conn.output.capacity() == 0 {
            conn.output = std::mem::take(&mut self.spare);
        }
        let mut used = 0;
        while used < conn.input.len() && !conn.last && conn.socket.is_none() {
            match parse(&conn.input[used..]) {
                Parsed::Whole(r, n) => {
                    self.app.about = None;
                    let mut re = Reply::new(&mut conn.output, api::cors(r.headers.origin), r.close);
                    if !page::serve(&r, &mut re) {
                        if let Next::Socket(seat) = api::route(&mut self.app, &r, &mut re) {
                            page::upgrade(&mut re, &hub::accept(r.headers.socket_key));
                            conn.socket = Some(Socket::new(seat));
                            conn.pinged = time;
                        }
                        conn.hold = conn.hold.max(self.app.settled(self.app.about));
                    }
                    conn.last = r.close;
                    conn.continued = false;
                    conn.began = None;
                    used += n;
                }
                Parsed::Partial { total, token, expects } => {
                    // before memory is set aside for a large body, its sender must be signed in
                    let big = total > MAX_OPEN_BODY;
                    if big && self.app.claims(token).and_then(|c| self.app.user(&c).map(drop)).is_err() {
                        Reply::new(&mut conn.output, None, true).error(401, "Sign in again.");
                        conn.hold = conn.hold.max(self.app.settled(None));
                        conn.last = true;
                        break;
                    }
                    if expects && !conn.continued {
                        conn.output.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
                        conn.continued = true;
                    }
                    conn.began.get_or_insert(time);
                    let have = conn.input.len() - used;
                    conn.input.drain(..used);
                    used = 0;
                    conn.input.reserve(total.saturating_sub(have));
                    break;
                }
                Parsed::Bad(status) => {
                    Reply::new(&mut conn.output, None, true).error(status, "Invalid request.");
                    conn.last = true;
                }
            }
        }
        if used == conn.input.len() {
            conn.input.clear();
            if conn.input.capacity() > KEEP {
                conn.input = Vec::with_capacity(READ);
            }
        } else {
            conn.input.drain(..used);
        }
        self.flush(i);
    }

    fn flush(&mut self, i: usize) {
        let Some(conn) = self.conns.get_mut(i).and_then(Option::as_mut) else {
            return;
        };
        if conn.hold > self.app.saved {
            return self.held.push(i);
        }
        while conn.sent < conn.output.len() {
            match send(&conn.fd, &conn.output[conn.sent..], SendFlags::NOSIGNAL) {
                Ok(n) => conn.sent += n,
                Err(Errno::INTR) => {}
                Err(Errno::AGAIN) => {
                    if !conn.blocked {
                        conn.blocked = true;
                        // no reading either: whoever does not take answers gets no more questions in
                        self.watch(i, epoll::EventFlags::OUT);
                    }
                    return;
                }
                Err(_) => return self.close(i),
            }
        }
        conn.sent = 0;
        let mut output = std::mem::take(&mut conn.output);
        if output.capacity() > self.spare.capacity() && output.capacity() <= SPARE {
            output.clear();
            self.spare = output;
        }
        if conn.last {
            return self.close(i);
        }
        if conn.blocked {
            conn.blocked = false;
            conn.seen = self.start.elapsed().as_secs();
            self.watch(i, epoll::EventFlags::IN);
        }
    }

    fn watch(&mut self, i: usize, flags: epoll::EventFlags) {
        if let Some(conn) = &self.conns[i]
            && epoll::modify(&self.poll, &conn.fd, epoll::EventData::new_u64(i as u64), flags).is_err()
        {
            self.close(i);
        }
    }

    /// Answers handshakes, except of apps that are still busy with their sign-in.
    fn greet(&mut self) {
        self.asking.retain(|i| {
            // the place may be another's by now
            let Some(Conn { socket: Some(socket), output, .. }) = &mut self.conns[*i] else {
                return false;
            };
            if socket.waits()
                && let Seat::User(c) = &socket.seat
                && self.app.arrives(c.dev)
            {
                return true;
            }
            if let Seat::Guest(rq) = socket.seat
                && socket.waits()
                && let Some(uid) = self.app.approved(rq)
            {
                self.app.pushes.push(Push::guest(uid, rq, self.app.now));
            }
            socket.answer(output);
            self.ready.push(*i);
            false
        });
    }

    /// Live updates, once the changes they announce are saved.
    fn tell(&mut self) {
        for push in std::mem::take(&mut self.app.pushes) {
            self.news.push((self.app.settled(Some(push.uid)), push));
        }
        for (_, push) in self.news.extract_if(.., |(hold, _)| *hold <= self.app.saved) {
            let mut frame = None;
            for (i, conn) in self.conns.iter_mut().enumerate() {
                if let Some(conn) = conn
                    && let Some(socket) = &mut conn.socket
                    && push.reaches(&socket.seat)
                {
                    socket.tell(&push, frame.get_or_insert_with(|| push.frame()), &mut conn.output);
                    self.ready.push(i);
                }
            }
        }
    }

    fn sweep(&mut self, time: u64) {
        self.swept = time;
        for i in 0..self.conns.len() {
            let Some(conn) = &mut self.conns[i] else {
                continue;
            };
            let gone = match conn.socket.as_ref().map(|socket| &socket.seat) {
                None => time > conn.seen + IDLE || conn.began.is_some_and(|began| time > began + REQUEST),
                // a socket outlives its hour-long token, not its device
                Some(Seat::User(c)) => {
                    let now = self.app.now;
                    let c = nuthatch_core::state::Claims { exp: now + 1, ..*c };
                    let settled = self.app.settled(Some(c.uid)) <= self.app.saved;
                    conn.blocked && time > conn.pinged + IDLE || settled && self.app.user(&c).is_err()
                }
                Some(Seat::Guest(rq)) => !self.app.asks.contains_key(rq),
            };
            if gone {
                self.close(i);
            } else if conn.socket.is_some() && !conn.blocked && time >= conn.pinged + PING {
                conn.pinged = time;
                conn.output.extend_from_slice(&hub::ping());
                self.flush(i);
            }
        }
    }
}
