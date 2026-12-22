//! The loop: one thread, every connection, one commit at a time.
//!
//! A turn reads what the kernel has, runs every whole request and sends the answers. Changes are saved in the
//! background: what comes in during one commit shares the next. An answer that shows a change waits until that is
//! saved, so none shows what a power cut could undo. Nothing else waits, and nothing needs a lock. Files go through
//! a second database connection, a chunk at a time.

use crate::account;
use crate::api::{self, Next};
use crate::app::{App, Refusal, SIGNED_OUT, UNREADABLE};
use crate::db::Db;
use crate::file;
use crate::http::{MAX_OPEN_BODY, Parsed, Reply, parse};
use crate::hub::{self, Push, Seat, Socket};
use crate::page;
use crate::parts::{CHUNK, Name, Parts, Ticket};
use crate::pg::Pg;
use crate::transfer::{Download, Manner, Step, Transfer, Upload};
use anyhow::{Context, Result};
use rustix::buffer::spare_capacity;
use rustix::event::{Timespec, epoll};
use rustix::io::Errno;
use rustix::net::{RecvFlags, SendFlags, SocketFlags, accept_with, recv, send, sockopt};
use std::collections::HashSet;
use std::net::TcpListener;
use std::os::fd::OwnedFd;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const LISTENER: u64 = u64::MAX;
const DATABASE: u64 = u64::MAX - 1;
const PARTS: u64 = u64::MAX - 2;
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
    /// counts all connections there were
    number: u64,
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
    /// what the kernel is to say about it
    watched: epoll::EventFlags,
    /// told to go on sending a body
    continued: bool,
    /// for live updates, once it is no longer one for requests
    socket: Option<Socket>,
    /// a file on its way; the next request waits until it is through
    transfer: Option<Box<Transfer>>,
    /// seconds: last sign of life, start of the request being read, last ping
    seen: u64,
    began: Option<u64>,
    pinged: u64,
}

pub struct Loop {
    app: App,
    db: Db,
    parts: Parts,
    /// the socket of `db`, and of `parts`, is to take more
    writing: [bool; 2],
    poll: OwnedFd,
    listener: TcpListener,
    conns: Vec<Option<Conn>>,
    free: Vec<usize>,
    open: usize,
    accepted: u64,
    /// connections with something to send
    ready: Vec<usize>,
    /// connections whose answer waits for a commit
    held: Vec<usize>,
    /// sockets whose handshake waits for an answer
    asking: Vec<usize>,
    /// live updates, and the commit each waits for
    news: Vec<(u64, Push)>,
    /// files that are being uploaded: only one connection at a time may send one
    coming: HashSet<Name>,
    /// contents to delete, and the commit each waits for
    erased: Vec<(u64, (u128, Option<u128>))>,
    /// One output buffer for whoever answers next. A sync fills hundreds of kilobytes: growing a new
    /// buffer to that size, page by page, costs more than filling it.
    spare: Vec<u8>,
    start: Instant,
    swept: u64,
}

impl Loop {
    pub fn new(app: App, db: Db, parts: Parts, listener: TcpListener) -> Result<Loop> {
        listener.set_nonblocking(true)?;
        // accepted sockets inherit it
        sockopt::set_tcp_nodelay(&listener, true)?;
        let poll = epoll::create(epoll::CreateFlags::CLOEXEC)?;
        epoll::add(&poll, &listener, epoll::EventData::new_u64(LISTENER), epoll::EventFlags::IN)?;
        epoll::add(&poll, db.pg().fd(), epoll::EventData::new_u64(DATABASE), epoll::EventFlags::IN)?;
        epoll::add(&poll, parts.pg().fd(), epoll::EventData::new_u64(PARTS), epoll::EventFlags::IN)?;
        Ok(Loop {
            app,
            db,
            parts,
            writing: [false; 2],
            poll,
            listener,
            conns: Vec::new(),
            free: Vec::new(),
            open: 0,
            accepted: 0,
            ready: Vec::new(),
            held: Vec::new(),
            asking: Vec::new(),
            news: Vec::new(),
            coming: HashSet::new(),
            erased: Vec::new(),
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
                if self.db.saved().context("the server stops because it cannot save changes")? {
                    self.app.commit_done();
                    self.ready.append(&mut self.held);
                }
                continue;
            }
            if data == PARTS {
                self.pass(time).context("the server stops because it cannot store attachments")?;
                continue;
            }
            let i = data as usize;
            if flags.contains(epoll::EventFlags::OUT) {
                self.ready.push(i);
            } else {
                self.readable(i, time);
            }
        }
        self.save().context("the server stops because it cannot save changes")?;
        self.greet();
        self.tell();
        self.erase();
        while let Some(i) = self.ready.pop() {
            self.flush(i);
        }
        // after the news, so that a device hears it was signed out before its socket closes
        if time >= self.swept + SWEEP {
            self.sweep(time);
        }
        self.watch_database()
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
        Ok(())
    }

    fn watch_database(&mut self) -> Result<()> {
        let both: [(&Pg, u64); 2] = [(self.db.pg(), DATABASE), (self.parts.pg(), PARTS)];
        for ((pg, data), writing) in both.into_iter().zip(&mut self.writing) {
            if *writing != pg.blocked() {
                *writing = !*writing;
                let more = if *writing { epoll::EventFlags::OUT } else { epoll::EventFlags::empty() };
                let flags = epoll::EventFlags::IN | more;
                epoll::modify(&self.poll, pg.fd(), epoll::EventData::new_u64(data), flags)?;
            }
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
            self.accepted += 1;
            let conn = Conn {
                fd,
                number: self.accepted,
                input: Vec::with_capacity(READ),
                output: Vec::new(),
                sent: 0,
                hold: 0,
                last: false,
                blocked: false,
                watched: epoll::EventFlags::IN,
                continued: false,
                socket: None,
                transfer: None,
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
        if let Some(conn) = self.conns[i].take() {
            self.free.push(i);
            self.open -= 1;
            if let Some(Transfer::Up(up)) = conn.transfer.as_deref() {
                self.settle(up, false);
            }
        }
    }

    fn readable(&mut self, i: usize, time: u64) {
        let Some(conn) = self.conns.get_mut(i).and_then(Option::as_mut) else {
            return;
        };
        let room = if conn.transfer.is_some() { CHUNK } else { READ };
        if conn.input.capacity() - conn.input.len() < room / 2 {
            conn.input.reserve(room);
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
        self.requests(i, time);
        while self.receive(i) {
            self.requests(i, time);
        }
        self.flush(i);
    }

    fn requests(&mut self, i: usize, time: u64) {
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
            return;
        }
        if conn.transfer.is_some() {
            return;
        }
        if conn.output.capacity() == 0 {
            conn.output = std::mem::take(&mut self.spare);
        }
        let mut used = 0;
        while used < conn.input.len() && !conn.last && conn.socket.is_none() && conn.transfer.is_none() {
            match parse(&conn.input[used..]) {
                Parsed::Whole(r, n) => {
                    self.app.about = None;
                    let manner = Manner { origin: api::cors(r.headers.origin), close: r.close };
                    let mut re = Reply::new(&mut conn.output, manner.origin, manner.close);
                    if !page::serve(&r, &mut re) {
                        match api::route(&mut self.app, &r, &mut re) {
                            Next::Done => {}
                            Next::Socket(seat) => {
                                page::upgrade(&mut re, &hub::accept(r.headers.socket_key));
                                conn.socket = Some(Socket::new(seat));
                                conn.pinged = time;
                            }
                            Next::File(name, size) => {
                                conn.transfer =
                                    Some(Box::new(Transfer::Down(Download::new(name, size, manner))));
                            }
                        }
                        conn.hold = conn.hold.max(self.app.settled(self.app.about));
                    }
                    conn.last = r.close && conn.transfer.is_none();
                    conn.continued = false;
                    conn.began = None;
                    used += n;
                }
                Parsed::Form { request: r, head, length, expects } => {
                    self.app.about = None;
                    let purpose = match api::upload(&mut self.app, &r) {
                        // whoever is not signed in need not send it at all
                        Err(refusal) if refusal.0 == 401 => {
                            Reply::new(&mut conn.output, None, true).error(refusal.0, refusal.1);
                            conn.last = true;
                            Err(refusal)
                        }
                        Ok((c, item, file)) => {
                            let name = Name { owner: c.uid, file };
                            if self.coming.insert(name) { Ok((c, item, name)) } else { Err(UNREADABLE) }
                        }
                        Err(refusal) => Err(refusal),
                    };
                    conn.hold = conn.hold.max(self.app.settled(self.app.about));
                    if !conn.last {
                        if expects {
                            conn.output.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
                        }
                        let manner = Manner { origin: api::cors(r.headers.origin), close: r.close };
                        conn.transfer = Some(Box::new(Transfer::Up(Upload::new(purpose, manner, length))));
                        conn.began = None;
                    }
                    used += head;
                }
                Parsed::Partial { total, token, expects } => {
                    // before memory is set aside for a large body, its sender must be signed in
                    let big = total > MAX_OPEN_BODY;
                    if big && self.app.claims(token).and_then(|c| self.app.user(&c).map(drop)).is_err() {
                        Reply::new(&mut conn.output, None, true).error(SIGNED_OUT.0, SIGNED_OUT.1);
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
                    let why = match status {
                        413 => "This is too large. The server accepts up to 32 MB at once.",
                        _ => UNREADABLE.1,
                    };
                    Reply::new(&mut conn.output, None, true).error(status, why);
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
    }

    /// Goes on with an upload. True once it is over and answered.
    fn receive(&mut self, i: usize) -> bool {
        loop {
            let Some(conn) = self.conns.get_mut(i).and_then(Option::as_mut) else {
                return false;
            };
            let Some(Transfer::Up(up)) = conn.transfer.as_deref_mut() else {
                return false;
            };
            match up.step(&mut conn.input) {
                Step::Wait => return false,
                Step::Save(name, first) => {
                    self.parts.write(Ticket { place: i, number: conn.number }, name, first, &up.chunk);
                    up.chunk.clear();
                }
                Step::Over => break,
            }
        }
        let Some(conn) = &mut self.conns[i] else { return false };
        let Some(Transfer::Up(up)) = conn.transfer.take().map(|t| *t) else { return false };
        self.app.about = None;
        let mut re = Reply::new(&mut conn.output, up.manner.origin, up.manner.close);
        let result = match &up.purpose {
            Ok((c, item, name)) => {
                self.app.about = Some(name.owner);
                file::finish(&mut self.app, c, *item, name.file, up.size() as u64)
            }
            Err(Refusal(status, message)) => Err(Refusal(*status, message)),
        };
        match &result {
            Ok(()) => re.empty(),
            Err(Refusal(status, message)) => re.error(*status, message),
        }
        conn.last = up.manner.close;
        conn.hold = conn.hold.max(self.app.settled(self.app.about));
        self.settle(&up, result.is_ok());
        true
    }

    /// After an upload. What one that came to nothing has saved goes.
    fn settle(&mut self, up: &Upload, whole: bool) {
        let Some(name) = up.name else { return };
        self.coming.remove(&name);
        if !whole && up.size() > 0 {
            self.parts.erase(name.owner, Some(name.file));
        }
    }

    /// Hands on what PostgreSQL has done for files.
    fn pass(&mut self, time: u64) -> Result<()> {
        for (ticket, parts) in self.parts.turn()? {
            let i = ticket.place;
            let Some(conn) = self.conns[i].as_mut().filter(|conn| conn.number == ticket.number) else {
                continue;
            };
            match conn.transfer.as_deref_mut() {
                Some(Transfer::Up(up)) => up.saved(parts.is_some()),
                Some(Transfer::Down(down)) => {
                    // what the kernel has taken goes, or a slow app would have the whole file kept here
                    conn.output.drain(..conn.sent);
                    conn.sent = 0;
                    conn.seen = time;
                    match down.give(parts, &mut conn.output) {
                        Ok(false) => {}
                        Ok(true) => {
                            conn.last = down.manner.close;
                            conn.transfer = None;
                        }
                        Err(()) => {
                            self.close(i);
                            continue;
                        }
                    }
                }
                None => {}
            }
            self.work(i, time);
        }
        Ok(())
    }

    /// Contents of files, once the log without them is saved.
    fn erase(&mut self) {
        for whose in std::mem::take(&mut self.app.erased) {
            self.erased.push((self.app.settled(Some(whose.0)), whose));
        }
        for (_, (owner, file)) in self.erased.extract_if(.., |(hold, _)| *hold <= self.app.saved) {
            self.parts.erase(owner, file);
        }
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
                    conn.blocked = true;
                    return self.attend(i);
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
        }
        self.attend(i);
    }

    /// Asks the kernel for what this connection waits for next, and PostgreSQL for the next chunk of its file.
    fn attend(&mut self, i: usize) {
        let Some(conn) = &mut self.conns[i] else { return };
        let mut wanted = epoll::EventFlags::IN;
        match conn.transfer.as_deref_mut() {
            Some(Transfer::Down(down)) => {
                if let Some(first) = down.next(conn.output.len() - conn.sent) {
                    self.parts.read(Ticket { place: i, number: conn.number }, down.name, first);
                }
                wanted = epoll::EventFlags::empty();
            }
            Some(Transfer::Up(up)) if up.full() => wanted = epoll::EventFlags::empty(),
            _ => {}
        }
        // no reading either: whoever does not take answers gets no more questions in
        if conn.blocked {
            wanted = epoll::EventFlags::OUT;
        }
        if conn.watched != wanted {
            conn.watched = wanted;
            if epoll::modify(&self.poll, &conn.fd, epoll::EventData::new_u64(i as u64), wanted).is_err() {
                self.close(i);
            }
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
            if let Some(phones) = &self.app.phones
                && account::concerns_phones(&self.app, &push)
            {
                phones.tell(&push);
            }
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
