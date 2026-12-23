//! The loop: one thread, every connection, one save at a time.
//!
//! A turn reads what the kernel has, runs every whole request and sends the answers. Changes are saved in the
//! background: what comes in during one save shares the next. An answer that shows a change waits until that is
//! saved, so none shows what a power cut could undo. Files go through another database connection, a chunk at a time.
//!
//! PostgreSQL has the truth, and memory holds copies. A request for a user who is not in memory waits in its
//! connection's input buffer until another thread has read them, and one that needs much memory until there is room.
//! If a save fails, its users leave memory and are read again. Then the rows say which answers are true; the others
//! become errors. While there is no database, nobody is in memory: another server may be the one that writes.

mod conn;
mod copies;
mod saves;

use crate::api::{self, Next};
use crate::app::{App, Refusal, Shown, UNREADABLE};
use crate::file;
use crate::http::{MAX_OPEN_BODY, Parsed, Reply, parse};
use crate::hub::{self, Push, Seat, Socket, Topic};
use crate::memory::{self, BODY};
use crate::page;
use crate::parts::{CHUNK, Done, Name, Ticket};
use crate::pg::Target;
use crate::reader::Who;
use crate::store::Store;
use crate::transfer::{Download, Manner, Step, Transfer, Upload};
use anyhow::{Context, Result};
use conn::{Conn, EMPTY, READ};
use copies::{Folding, Wanted};
use rustix::buffer::spare_capacity;
use rustix::event::{Timespec, epoll};
use rustix::io::Errno;
use rustix::net::{RecvFlags, SendFlags, SocketFlags, accept_with, recv, send, sockopt};
use std::collections::{HashSet, VecDeque};
use std::net::TcpListener;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const LISTENER: u64 = u64::MAX;
const DATABASE: u64 = u64::MAX - 1;
const PARTS: u64 = u64::MAX - 2;
const READER: u64 = u64::MAX - 3;
const OPENED: u64 = u64::MAX - 4;
/// Nobody is at the other end any more.
const GONE: epoll::EventFlags = epoll::EventFlags::HUP.union(epoll::EventFlags::ERR);
const MAX_CONNECTIONS: usize = 4096;
/// An input buffer grown past this by one large request is given back.
const KEEP: usize = 16 << 10;
/// Bytes of answers after which a connection's other requests wait until those are sent.
const ENOUGH: usize = 64 << 10;
/// Largest output buffer worth keeping for the next answer.
const SPARE: usize = 8 << 20;

/// seconds
const SWEEP: u64 = 5;
const IDLE: u64 = 120;
/// from the first byte of a request to its last
const REQUEST: u64 = 300;
/// for a request that lacks something, and for an answer that shows an unsaved change
const PATIENCE: u64 = 10;
/// milliseconds a user stays in memory without a request
const UNUSED: u64 = 10 * 60 * 1000;
/// nanoseconds between looks at handshakes that wait for an answer
const GREET: i64 = 250_000_000;
/// SignalR clients hang up after 30 seconds of silence
const PING: u64 = 15;

const UNCERTAIN: Refusal = Refusal(
    503,
    "The server cannot tell yet whether this change was saved. Sync later and look before you repeat it.",
);

pub struct Loop {
    app: App,
    target: Arc<Target>,
    /// none while the session is lost
    store: Option<Store>,
    /// another session on its way, and what tells of it
    opening: Option<(UnixStream, JoinHandle<Result<Store>>)>,
    /// the sockets of the store are to take more
    writing: [bool; 2],
    poll: OwnedFd,
    listener: TcpListener,
    /// more connections are welcome
    listening: bool,
    /// the kernel has no descriptors left
    short: bool,
    conns: Vec<Option<Conn>>,
    free: Vec<usize>,
    open: usize,
    accepted: u64,
    /// connections with something to send
    ready: Vec<usize>,
    /// connections whose answer waits for a save
    held: Vec<usize>,
    /// sockets whose handshake waits for an answer
    asking: Vec<usize>,
    /// live updates, and what must be saved before each
    news: Vec<(Option<Shown>, Push)>,
    /// files that are being uploaded: only one connection at a time may send one
    coming: HashSet<Name>,
    /// contents to delete, and what must be saved before each
    erased: Vec<(Option<Shown>, u128, Option<u128>)>,

    wanted: Wanted,
    /// the reader's last job was to look for users
    looks: bool,
    /// users whose rows may be worth folding
    folds: HashSet<u128>,
    folding: Option<Folding>,
    /// users whose files were compared with what is stored, in this session
    checked: HashSet<u128>,

    /// bytes of memory the server may take
    limit: usize,
    /// more than half of that is in use, or was and a third still is
    scarce: bool,
    /// what the connections take
    charged: usize,
    /// what the reader's job takes beyond `READING`
    lent: usize,
    /// connections whose request waits for room, and those whose request waits for a fold
    cramped: VecDeque<usize>,
    piled: Vec<usize>,
    /// One output buffer for whoever answers next. A sync fills hundreds of kilobytes: growing a new
    /// buffer to that size, page by page, costs more than filling it.
    spare: Vec<u8>,

    start: Instant,
    /// seconds since then, read once per turn
    time: u64,
    swept: u64,
    /// drop users at random after every turn, to test that this changes no answer
    #[cfg(debug_assertions)]
    forgetful: bool,
}

impl Loop {
    pub fn new(app: App, target: Target, store: Store, listener: TcpListener, limit: usize) -> Result<Loop> {
        listener.set_nonblocking(true)?;
        // accepted sockets inherit it
        sockopt::set_tcp_nodelay(&listener, true)?;
        let poll = epoll::create(epoll::CreateFlags::CLOEXEC)?;
        epoll::add(&poll, &listener, epoll::EventData::new_u64(LISTENER), epoll::EventFlags::IN)?;
        let mut l = Loop {
            app,
            target: Arc::new(target),
            store: None,
            opening: None,
            writing: [false; 2],
            poll,
            listener,
            listening: true,
            short: false,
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
            wanted: Wanted::default(),
            looks: false,
            folds: HashSet::new(),
            folding: None,
            checked: HashSet::new(),
            limit,
            scarce: false,
            charged: 0,
            lent: 0,
            cramped: VecDeque::new(),
            piled: Vec::new(),
            spare: Vec::new(),
            start: Instant::now(),
            time: 0,
            swept: 0,
            #[cfg(debug_assertions)]
            forgetful: std::env::var("NUTHATCH_TEST_FORGETFUL").is_ok_and(|v| v == "1"),
        };
        l.attach(store)?;
        Ok(l)
    }

    pub fn run(mut self) -> Result<()> {
        let mut events = Vec::with_capacity(256);
        loop {
            // with nobody connected and nobody in memory there is nothing to time out
            let quiet = self.open == 0 && self.app.is_empty();
            let wait = match self.asking[..] {
                [] => Timespec { tv_sec: SWEEP as i64, tv_nsec: 0 },
                _ => Timespec { tv_sec: 0, tv_nsec: GREET },
            };
            events.clear();
            match epoll::wait(&self.poll, spare_capacity(&mut events), (!quiet).then_some(&wait)) {
                Ok(_) | Err(Errno::INTR) => {}
                Err(e) => return Err(e).context("cannot wait for connections"),
            }
            self.turn(&events)?;
        }
    }

    fn turn(&mut self, events: &[epoll::Event]) -> Result<()> {
        self.app.now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
        self.time = self.start.elapsed().as_secs();
        for event in events {
            let (data, flags) = (event.data.u64(), event.flags);
            match data {
                LISTENER => self.accept(),
                DATABASE | PARTS | READER => {
                    if let Err(e) = self.database(data) {
                        self.lose(e)?;
                    }
                }
                OPENED => self.reopen()?,
                i if flags.contains(epoll::EventFlags::OUT) => self.ready.push(i as usize),
                i => self.readable(i as usize, flags.intersects(GONE)),
            }
        }
        self.proceed()?;
        self.greet();
        self.tell();
        self.erase();
        while let Some(i) = self.ready.pop() {
            if self.flush(i) {
                self.work(i);
            }
        }
        self.relieve();
        // after the news, so that a device hears it was signed out before its socket closes
        if self.time >= self.swept + SWEEP {
            self.sweep();
        }
        // what came up since
        self.proceed()?;
        self.listen()?;
        let scarce = self.used() > self.limit / if self.scarce { 3 } else { 2 };
        if scarce != self.scarce {
            self.scarce = scarce;
            memory::give_back(scarce);
        }
        #[cfg(debug_assertions)]
        if self.forgetful {
            assert_eq!(self.charged, self.conns.iter().flatten().map(|conn| conn.charged).sum::<usize>());
            self.app.drop_some();
        }
        self.watch_database()
    }

    // Connections

    fn accept(&mut self) {
        while self.open < MAX_CONNECTIONS && self.fits(EMPTY, None) {
            let fd = match accept_with(&self.listener, SocketFlags::NONBLOCK | SocketFlags::CLOEXEC) {
                Ok(fd) => fd,
                Err(Errno::MFILE | Errno::NFILE | Errno::NOBUFS | Errno::NOMEM) => {
                    self.short = true;
                    return;
                }
                // nobody else, or gone before we got to it: the next turn tries again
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
            let conn = Conn::new(fd, self.accepted, self.time);
            self.charged += conn.charged;
            if i == self.conns.len() {
                self.conns.push(Some(conn));
            } else {
                self.conns[i] = Some(conn);
            }
            self.open += 1;
        }
    }

    /// Leaves new connections to the kernel while there is no place for them.
    fn listen(&mut self) -> Result<()> {
        let listening = !self.short && self.open < MAX_CONNECTIONS && self.fits(EMPTY, None);
        if listening != self.listening {
            self.listening = listening;
            let flags = if listening { epoll::EventFlags::IN } else { epoll::EventFlags::empty() };
            epoll::modify(&self.poll, &self.listener, epoll::EventData::new_u64(LISTENER), flags)?;
        }
        Ok(())
    }

    fn close(&mut self, i: usize) {
        if let Some(conn) = self.conns[i].take() {
            self.free.push(i);
            self.open -= 1;
            self.short = false;
            self.charged -= conn.charged;
            if let Some(Transfer::Up(up)) = conn.transfer.as_deref() {
                self.settle(up, false);
            }
        }
    }

    /// `gone`: there is no more than what is left to read.
    fn readable(&mut self, i: usize, gone: bool) {
        let Some(conn) = self.conns.get_mut(i).and_then(Option::as_mut) else {
            return;
        };
        let room = if conn.transfer.is_some() { CHUNK } else { READ };
        // while its requests wait, their sender does too
        if (conn.takes_requests() || conn.transfer.is_some())
            && conn.input.capacity() - conn.input.len() < room / 2
        {
            conn.input.reserve(room);
        }
        if conn.input.len() == conn.input.capacity() {
            return if gone { self.close(i) } else { self.attend(i) };
        }
        match recv(&conn.fd, spare_capacity(&mut conn.input), RecvFlags::empty()) {
            Ok((0, _)) => return self.close(i),
            Ok(_) => conn.seen = self.time,
            Err(Errno::AGAIN | Errno::INTR) => return,
            Err(_) => return self.close(i),
        }
        self.work(i);
    }

    /// Runs what is in the input buffer, and sends the answers.
    fn work(&mut self, i: usize) {
        loop {
            self.requests(i);
            while self.receive(i) {
                self.requests(i);
            }
            if !self.flush(i) {
                return;
            }
        }
    }

    fn requests(&mut self, i: usize) {
        let others = self.used() - self.app.weight;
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
        let others = others - conn.charged;
        let (mut used, mut need) = (0, None);
        while used < conn.input.len() && conn.takes_requests() && conn.output.len() < ENOUGH {
            self.app.begin();
            let taken = others + self.app.weight + conn.input.capacity() + conn.output.capacity();
            self.app.room = self.limit.saturating_sub(taken);
            let tired = conn.tired(self.time);
            let from = conn.output.len();
            match parse(&conn.input[used..]) {
                Parsed::Whole(r, n) => {
                    let manner = Manner { origin: api::cors(r.headers.origin), close: r.close };
                    let mut re = Reply::new(&mut conn.output, manner.origin, manner.close);
                    if !page::serve(&r, &mut re) {
                        let next = api::route(&mut self.app, &r, &mut re);
                        need = self.app.need().filter(|_| !tired);
                        if need.is_some() {
                            conn.output.truncate(from);
                            break;
                        }
                        match next {
                            Next::Done => {}
                            Next::Socket(seat) => {
                                page::upgrade(&mut re, &hub::accept(r.headers.socket_key));
                                conn.socket = Some(Socket::new(seat));
                                conn.pinged = self.time;
                            }
                            Next::File(name, size) => {
                                conn.transfer =
                                    Some(Box::new(Transfer::Down(Download::new(name, size, manner))));
                            }
                        }
                        conn.wait_for(self.app.shown(), from, manner, self.time);
                    }
                    conn.last = manner.close && conn.transfer.is_none();
                    conn.continued = false;
                    conn.began = None;
                    conn.body = 0;
                    used += n;
                }
                Parsed::Form { request: r, head, length, expects } => {
                    let manner = Manner { origin: api::cors(r.headers.origin), close: r.close };
                    let sent = api::upload(&mut self.app, &r);
                    need = self.app.need().filter(|_| !tired);
                    if need.is_some() {
                        break;
                    }
                    let purpose = match sent {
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
                    conn.wait_for(self.app.shown(), from, manner, self.time);
                    if !conn.last {
                        if expects {
                            conn.output.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
                        }
                        conn.transfer = Some(Box::new(Transfer::Up(Upload::new(purpose, manner, length))));
                        conn.began = None;
                    }
                    used += head;
                }
                Parsed::Partial { total, token, expects } => {
                    let large = total > MAX_OPEN_BODY;
                    // only once, before there is memory for it
                    if large && conn.body == 0 || total > conn.input.capacity() {
                        let sender = match large {
                            true => self.app.claims(token).and_then(|c| self.app.user(&c).map(drop)),
                            false => Ok(()),
                        };
                        let more = if large { BODY * total } else { 0 };
                        if let Err(refusal) = sender.and_then(|()| self.app.allow(total + more)) {
                            need = self.app.need().filter(|_| !tired);
                            if need.is_none() {
                                Reply::new(&mut conn.output, None, true).error(refusal.0, refusal.1);
                                let manner = Manner { origin: None, close: true };
                                conn.wait_for(self.app.shown(), from, manner, self.time);
                                conn.last = true;
                            }
                            break;
                        }
                        conn.body = if large { total } else { 0 };
                        conn.since = None;
                    }
                    if expects && !conn.continued {
                        conn.output.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
                        conn.continued = true;
                    }
                    conn.began.get_or_insert(self.time);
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
            conn.since = None;
            self.app.end();
        }
        conn.more = need.is_none() && conn.takes_requests() && conn.output.len() >= ENOUGH;
        if used == conn.input.len() {
            conn.input.clear();
            if conn.input.capacity() > KEEP {
                conn.input = Vec::with_capacity(READ);
            }
        } else {
            conn.input.drain(..used);
        }
        if let Some(need) = need {
            self.park(i, need);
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
            if conn.parked.is_some() {
                return false;
            }
            match up.step(&mut conn.input) {
                Step::Wait => return false,
                Step::Save(name, first) => {
                    match &mut self.store {
                        Some(store) => {
                            let ticket = Ticket { place: i, number: conn.number };
                            store.parts.write(ticket, name, first, &up.chunk);
                        }
                        None => up.saved(false),
                    }
                    up.chunk.clear();
                }
                Step::Over => break,
            }
        }
        let Some(conn) = &mut self.conns[i] else { return false };
        let Some(Transfer::Up(up)) = conn.transfer.as_deref() else { return false };
        self.app.begin();
        let result = match &up.purpose {
            Ok((c, item, name)) => file::finish(&mut self.app, c, *item, name.file, up.size() as u64),
            Err(Refusal(status, message)) => Err(Refusal(*status, message)),
        };
        if let Some(need) = self.app.need().filter(|_| !conn.tired(self.time)) {
            self.park(i, need);
            return false;
        }
        let Some(Transfer::Up(up)) = conn.transfer.take().map(|t| *t) else { return false };
        let from = conn.output.len();
        let mut re = Reply::new(&mut conn.output, up.manner.origin, up.manner.close);
        match &result {
            Ok(()) => re.empty(),
            Err(Refusal(status, message)) => re.error(*status, message),
        }
        conn.last = up.manner.close;
        conn.since = None;
        conn.wait_for(self.app.shown(), from, up.manner, self.time);
        self.settle(&up, result.is_ok());
        true
    }

    /// After an upload. What one that came to nothing has saved goes.
    fn settle(&mut self, up: &Upload, whole: bool) {
        let Some(name) = up.name else { return };
        self.coming.remove(&name);
        if !whole
            && up.size() > 0
            && let Some(store) = &mut self.store
        {
            store.parts.erase(name.owner, Some(name.file));
        }
    }

    /// Hands on what PostgreSQL has done for files.
    fn pass(&mut self) -> Result<()> {
        let Some(store) = &mut self.store else { return Ok(()) };
        for done in store.parts.turn()? {
            let (ticket, parts) = match done {
                Done::Transfer(ticket, parts) => (ticket, parts),
                Done::Files(owner, files) => {
                    self.clear(owner, files);
                    continue;
                }
            };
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
                    conn.seen = self.time;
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
            self.work(i);
        }
        Ok(())
    }

    /// Contents of files, once it is saved that they are gone.
    fn erase(&mut self) {
        for (owner, file) in std::mem::take(&mut self.app.erased) {
            self.erased.push((self.app.unsaved(owner), owner, file));
        }
        // without a session they stay, and the next one deletes them
        let Some(store) = &mut self.store else { return };
        for (_, owner, file) in
            self.erased.extract_if(.., |(shown, ..)| !shown.is_some_and(|s| self.app.waits(s)))
        {
            store.parts.erase(owner, file);
        }
    }

    /// Sends what may leave. True: it is all sent, and there are requests that waited for that.
    fn flush(&mut self, i: usize) -> bool {
        let Some(conn) = self.conns.get_mut(i).and_then(Option::as_mut) else {
            return false;
        };
        if let Some(hold) = &mut conn.hold {
            if !std::mem::replace(&mut hold.listed, true) {
                self.held.push(i);
            }
            self.attend(i);
            return false;
        }
        while conn.sent < conn.output.len() {
            match send(&conn.fd, &conn.output[conn.sent..], SendFlags::NOSIGNAL) {
                Ok(n) => {
                    conn.sent += n;
                    conn.seen = self.time;
                }
                Err(Errno::INTR) => {}
                Err(Errno::AGAIN) => {
                    conn.blocked = true;
                    self.attend(i);
                    return false;
                }
                Err(_) => {
                    self.close(i);
                    return false;
                }
            }
        }
        conn.sent = 0;
        let mut output = std::mem::take(&mut conn.output);
        if output.capacity() > self.spare.capacity() && output.capacity() <= SPARE {
            output.clear();
            self.spare = output;
        }
        if conn.last {
            self.close(i);
            return false;
        }
        conn.blocked = false;
        let more = std::mem::take(&mut conn.more);
        self.attend(i);
        more
    }

    /// Asks the kernel for what this connection waits for next, and PostgreSQL for the next chunk of its file.
    fn attend(&mut self, i: usize) {
        let Some(conn) = &mut self.conns[i] else { return };
        let mut wanted = epoll::EventFlags::IN;
        let full = !conn.takes_requests() && conn.input.len() == conn.input.capacity();
        match conn.transfer.as_deref_mut() {
            Some(Transfer::Down(down)) => {
                if let Some(first) = down.next(conn.output.len() - conn.sent) {
                    match &mut self.store {
                        Some(store) => {
                            store.parts.read(Ticket { place: i, number: conn.number }, down.name, first);
                        }
                        None => return self.close(i),
                    }
                }
                wanted = epoll::EventFlags::empty();
            }
            Some(Transfer::Up(up)) if up.full() || conn.input.len() >= CHUNK => {
                wanted = epoll::EventFlags::empty();
            }
            None if full => wanted = epoll::EventFlags::empty(),
            _ => {}
        }
        // no reading either: whoever does not take answers gets no more questions in
        if conn.blocked {
            wanted = epoll::EventFlags::OUT;
        }
        if conn.watched != wanted {
            conn.watched = wanted;
            if epoll::modify(&self.poll, &conn.fd, epoll::EventData::new_u64(i as u64), wanted).is_err() {
                return self.close(i);
            }
        }
        self.charge(i);
    }

    /// Answers handshakes, except of apps that are still busy with their sign-in, or while it is not known whether
    /// what they wait for has happened.
    fn greet(&mut self) {
        self.asking.retain(|i| {
            // the place may be another's by now
            let Some(Conn { socket: Some(socket), output, .. }) = &mut self.conns[*i] else {
                return false;
            };
            if socket.waits() {
                match socket.seat {
                    Seat::User(c) if self.app.arrives(c.dev) => return true,
                    Seat::Guest { uid, .. } if self.app.is_away(uid) => {
                        self.wanted.add(&Who::Id(uid), self.time);
                        return true;
                    }
                    Seat::Guest { uid, rq, .. } if self.app.approved(uid, rq) => {
                        self.app.announce(Push::guest(uid, rq, self.app.now));
                    }
                    _ => {}
                }
            }
            socket.answer(output);
            self.ready.push(*i);
            false
        });
    }

    /// Live updates, once the changes they announce are saved.
    fn tell(&mut self) {
        for push in std::mem::take(&mut self.app.pushes) {
            self.news.push((self.app.unsaved(push.uid), push));
        }
        for (_, push) in self.news.extract_if(.., |(shown, _)| !shown.is_some_and(|s| self.app.waits(s))) {
            if let Some(phones) = self.app.phones.as_ref().filter(|_| push.phones) {
                phones.tell(&push);
            }
            let mut frame = None;
            for (i, conn) in self.conns.iter_mut().enumerate() {
                if let Some(conn) = conn
                    && let Some(socket) = &mut conn.socket
                    && push.reaches(&socket.seat)
                {
                    socket.tell(&push, frame.get_or_insert_with(|| push.frame()), &mut conn.output);
                    // this device hears no more
                    conn.last |= push.topic == Topic::SignedOut;
                    self.ready.push(i);
                }
            }
        }
    }

    fn sweep(&mut self) {
        let time = self.time;
        self.swept = time;
        self.short = false;
        self.spare = Vec::new();
        self.app.drop_unused(self.app.now.saturating_sub(UNUSED));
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
                    let settled = self.app.unsaved(c.uid).is_none() && self.app.is_here(c.uid);
                    conn.blocked && time > conn.pinged + IDLE || settled && self.app.user(&c).is_err()
                }
                Some(Seat::Guest { uid, rq, until }) => {
                    let asks = self.app.peek(*uid).is_some_and(|u| u.asks.get(*rq).is_some());
                    self.app.now > *until || self.app.is_here(*uid) && !asks
                }
            };
            if gone {
                self.close(i);
            } else if conn.hold.as_ref().is_some_and(|hold| time > hold.since + PATIENCE) {
                self.fail(i, UNCERTAIN);
                self.work(i);
            } else if conn.parked.is_some() && conn.tired(time) {
                self.resume(i);
            } else if conn.socket.is_some() && !conn.blocked && time >= conn.pinged + PING {
                conn.pinged = time;
                conn.output.extend_from_slice(&hub::ping());
                if self.flush(i) {
                    self.work(i);
                }
            }
        }
    }
}
