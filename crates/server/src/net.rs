//! The loop: one thread, every connection, one save at a time.
//!
//! A turn reads what the kernel has, runs every whole request and sends the answers. Changes are saved in the
//! background: what comes in during one save shares the next. An answer that shows a change waits until that is
//! saved, so none shows what a power cut could undo. Nothing else waits, and nothing needs a lock. Files go through
//! a second database connection, a chunk at a time.
//!
//! If a save fails, its users leave memory and are read again. Then the rows say which answers are true; the others
//! become errors. A request for a user who is not in memory waits in its connection's input buffer. While there is
//! no database, that is everyone: another server may be the one that writes.

use crate::account;
use crate::api::{self, Next};
use crate::app::{App, Refusal, Saving, Shown, UNREADABLE};
use crate::db::{Contents, Done, Rows};
use crate::file;
use crate::http::{MAX_OPEN_BODY, Parsed, Reply, parse};
use crate::hub::{self, Push, Seat, Socket, Topic};
use crate::page;
use crate::parts::{CHUNK, Name, Ticket};
use crate::pg::{Pg, Target};
use crate::store::Store;
use crate::transfer::{Download, Manner, Step, Transfer, Upload};
use anyhow::{Context, Result, anyhow};
use rustix::buffer::spare_capacity;
use rustix::event::{Timespec, epoll};
use rustix::io::Errno;
use rustix::net::{RecvFlags, SendFlags, SocketFlags, accept_with, recv, send, sockopt};
use std::collections::{HashMap, HashSet};
use std::net::TcpListener;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const LISTENER: u64 = u64::MAX;
const DATABASE: u64 = u64::MAX - 1;
const PARTS: u64 = u64::MAX - 2;
const OPENED: u64 = u64::MAX - 3;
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
/// for a request whose user is not in memory, and for an answer that shows an unsaved change
const PATIENCE: u64 = 10;
/// nanoseconds between looks at handshakes that wait for an answer
const GREET: i64 = 250_000_000;
/// SignalR clients hang up after 30 seconds of silence
const PING: u64 = 15;

const UNSAVED: Refusal = Refusal(503, "The server could not save this change. Try again.");
const UNCERTAIN: Refusal = Refusal(
    503,
    "The server cannot tell yet whether this change was saved. Sync later and look before you repeat it.",
);

/// An answer that waits for a save.
struct Hold {
    shown: Shown,
    /// where the answer begins in `output`; nothing follows it
    from: usize,
    manner: Manner,
    /// seconds
    since: u64,
    /// among the loop's `held`
    listed: bool,
}

struct Conn {
    fd: OwnedFd,
    /// counts all connections there were
    number: u64,
    input: Vec<u8>,
    output: Vec<u8>,
    /// bytes of `output` the kernel has taken
    sent: usize,
    hold: Option<Hold>,
    /// whom the next request waits for, and since when
    parked: Option<(u128, u64)>,
    /// the next request has waited enough
    tired: bool,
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

type Opening = (UnixStream, JoinHandle<Result<(Store, Contents)>>);

pub struct Loop {
    app: App,
    target: Arc<Target>,
    /// none while the connection is lost
    store: Option<Store>,
    /// another session on its way, and what tells of it
    opening: Option<Opening>,
    /// the sockets of the store are to take more
    writing: [bool; 2],
    poll: OwnedFd,
    listener: TcpListener,
    conns: Vec<Option<Conn>>,
    free: Vec<usize>,
    open: usize,
    accepted: u64,
    /// connections with something to send
    ready: Vec<usize>,
    /// connections whose answer waits for a save
    held: Vec<usize>,
    /// users to be read next
    wanted: HashSet<u128>,
    /// the last thing PostgreSQL was asked for was users
    loads: bool,
    /// users whose last save may have failed, and what it was; without one, it surely has
    doubtful: HashMap<u128, Option<Saving>>,
    /// sockets whose handshake waits for an answer
    asking: Vec<usize>,
    /// live updates, and what must be saved before each
    news: Vec<(Option<Shown>, Push)>,
    /// files that are being uploaded: only one connection at a time may send one
    coming: HashSet<Name>,
    /// contents to delete, and what must be saved before each
    erased: Vec<(Option<Shown>, u128, Option<u128>)>,
    /// One output buffer for whoever answers next. A sync fills hundreds of kilobytes: growing a new
    /// buffer to that size, page by page, costs more than filling it.
    spare: Vec<u8>,
    start: Instant,
    swept: u64,
}

impl Conn {
    /// One after the other: the next request is run once the last answer may leave.
    fn takes_requests(&self) -> bool {
        !self.last
            && self.socket.is_none()
            && self.transfer.is_none()
            && self.hold.is_none()
            && self.parked.is_none()
    }

    /// The answer from here on shows this, and must not leave before it is saved.
    fn wait_for(&mut self, shown: Option<Shown>, from: usize, manner: Manner, time: u64) {
        if let Some(shown) = shown {
            let from = self.hold.as_ref().map_or(from, |hold| hold.from);
            self.hold = Some(Hold { shown, from, manner, since: time, listed: false });
        }
    }

    /// The request stays where it is until its user is in memory.
    fn park(&mut self, app: &App, wanted: &mut HashSet<u128>, time: u64) {
        if let Some(uid) = app.missing() {
            self.parked = Some((uid, time));
            wanted.insert(uid);
        }
    }
}

impl Loop {
    pub fn new(app: App, target: Target, store: Store, listener: TcpListener) -> Result<Loop> {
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
            conns: Vec::new(),
            free: Vec::new(),
            open: 0,
            accepted: 0,
            ready: Vec::new(),
            held: Vec::new(),
            wanted: HashSet::new(),
            loads: false,
            doubtful: HashMap::new(),
            asking: Vec::new(),
            news: Vec::new(),
            coming: HashSet::new(),
            erased: Vec::new(),
            spare: Vec::new(),
            start: Instant::now(),
            swept: 0,
        };
        l.attach(store)?;
        Ok(l)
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
            if data == DATABASE || data == PARTS {
                if let Err(e) = self.database(data, time) {
                    self.lose(e, time)?;
                }
                continue;
            }
            if data == OPENED {
                self.reopen(time)?;
                continue;
            }
            let i = data as usize;
            if flags.contains(epoll::EventFlags::OUT) {
                self.ready.push(i);
            } else {
                self.readable(i, time);
            }
        }
        if let Err(e) = self.save() {
            self.lose(e, time)?;
        }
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

    // The database

    /// Begins to read who is missing or to save what has changed, unless PostgreSQL is still busy. If there is both,
    /// they take turns: neither can be held up by many requests for the other.
    fn save(&mut self) -> Result<()> {
        let Some(store) = self.store.as_mut().filter(|store| !store.log.busy()) else {
            return Ok(());
        };
        // whoever is here may have changes that no row has
        self.wanted.retain(|uid| self.app.is_away(*uid));
        self.loads = !self.wanted.is_empty() && !(self.loads && self.app.has_changes());
        if self.loads {
            return store.log.load(self.wanted.drain());
        }
        if self.app.has_changes() {
            for (uid, sealed, email) in self.app.seal() {
                store.log.append(uid, &sealed, email.as_deref())?;
            }
            store.log.save()?;
        }
        Ok(())
    }

    fn database(&mut self, which: u64, time: u64) -> Result<()> {
        // a word from a connection that is given up already
        let Some(store) = &mut self.store else { return Ok(()) };
        if which == PARTS {
            return self.pass(time);
        }
        match store.log.turn()? {
            None => {}
            Some(Done::Saved(but)) => self.saved(&but, time),
            Some(Done::Refused) => self.saved(&self.app.in_save(), time),
            Some(Done::Loaded(users)) => {
                let nobody: Vec<_> =
                    users.into_iter().filter_map(|(uid, rows)| self.enter(uid, &rows)).collect();
                self.unpark(time);
                self.release(time);
                // a made-up id costs no memory
                for uid in nobody {
                    if self.app.is_nobody(uid) {
                        self.app.drop(uid);
                    }
                }
            }
        }
        Ok(())
    }

    /// The save is done, but for these users: they are read again.
    fn saved(&mut self, but: &[u128], time: u64) {
        for (uid, saving) in self.app.saved(but) {
            self.wanted.insert(uid);
            self.doubtful.insert(uid, Some(saving));
        }
        self.release(time);
    }

    /// A user read again. Returns the id if there is no such user.
    fn enter(&mut self, uid: u128, rows: &Rows) -> Option<u128> {
        let doubt = self.doubtful.remove(&uid);
        let saved = self.app.enter(uid, rows, doubt.as_ref().and_then(Option::as_ref));
        if let Some(saving) = doubt {
            self.judge(uid, saving.filter(|_| saved).map_or(0, |saving| saving.version));
        }
        rows.is_empty().then_some(uid)
    }

    /// Of all that waits for a version of this user, only what shows `saved` or older is true.
    fn judge(&mut self, uid: u128, saved: u64) {
        let fails = |shown: &Shown| shown.uid == uid && shown.version > saved;
        for i in 0..self.held.len() {
            let i = self.held[i];
            if let Some(Conn { hold: Some(hold), .. }) = &self.conns[i]
                && fails(&hold.shown)
            {
                self.fail(i, UNSAVED);
            }
        }
        self.news.retain(|(shown, _)| !shown.as_ref().is_some_and(fails));
        self.erased.retain(|(shown, ..)| !shown.as_ref().is_some_and(fails));
        self.app.readdress(uid);
        // perhaps something was saved that no device heard of
        self.app.pushes.push(Push::account(uid, Topic::Vault, 0, self.app.now));
    }

    /// Puts an error in place of an answer that waits.
    fn fail(&mut self, i: usize, Refusal(status, message): Refusal) {
        let Some(conn) = &mut self.conns[i] else { return };
        let Some(hold) = conn.hold.take() else { return };
        conn.output.truncate(hold.from);
        // what was to follow the answer does not
        conn.last |= conn.socket.is_some() || conn.transfer.is_some();
        Reply::new(&mut conn.output, hold.manner.origin, conn.last).error(status, message);
        self.ready.push(i);
    }

    /// Lets answers go that waited, and goes on with what came after their requests. They are sent at the end of the
    /// turn: the next save starts first.
    fn release(&mut self, time: u64) {
        for i in std::mem::take(&mut self.held) {
            let Some(conn) = &mut self.conns[i] else { continue };
            match &mut conn.hold {
                Some(hold) if self.app.waits(hold.shown) => {
                    self.held.push(i);
                    continue;
                }
                hold => *hold = None,
            }
            if conn.input.is_empty() {
                self.ready.push(i);
            } else {
                self.work(i, time);
            }
        }
    }

    /// Runs requests that waited for a user.
    fn unpark(&mut self, time: u64) {
        for i in 0..self.conns.len() {
            if let Some(conn) = &mut self.conns[i]
                && let Some((uid, _)) = conn.parked
                && !self.app.is_away(uid)
            {
                conn.parked = None;
                self.work(i, time);
            }
        }
    }

    fn attach(&mut self, store: Store) -> Result<()> {
        for (pg, data) in [(store.log.pg(), DATABASE), (store.parts.pg(), PARTS)] {
            epoll::add(&self.poll, pg.fd(), epoll::EventData::new_u64(data), epoll::EventFlags::IN)?;
        }
        self.writing = [false; 2];
        self.store = Some(store);
        Ok(())
    }

    /// The connection is lost, and with it the lock: nobody stays in memory. Another thread waits for PostgreSQL.
    fn lose(&mut self, e: anyhow::Error, time: u64) -> Result<()> {
        eprintln!("the connection to {} is lost, and requests wait for it: {e:#}", self.target);
        self.store = None;
        self.wanted.clear();
        self.doubtful.extend(self.app.empty());
        for i in 0..self.conns.len() {
            match self.conns[i].as_mut().and_then(|conn| conn.transfer.as_deref_mut()) {
                Some(Transfer::Up(up)) => {
                    up.saved(false);
                    self.work(i, time);
                }
                Some(Transfer::Down(_)) => self.close(i),
                None => {}
            }
        }
        let (ours, theirs) = UnixStream::pair()?;
        epoll::add(&self.poll, &ours, epoll::EventData::new_u64(OPENED), epoll::EventFlags::IN)?;
        let target = self.target.clone();
        let thread = std::thread::Builder::new().name("database".into()).spawn(move || {
            // closed at the end, which wakes the loop
            let _theirs = theirs;
            Store::open(&target)
        })?;
        self.opening = Some((ours, thread));
        Ok(())
    }

    /// There is another session, which starts with everything there is.
    fn reopen(&mut self, time: u64) -> Result<()> {
        let Some((_, thread)) = self.opening.take() else { return Ok(()) };
        let (store, contents) = thread.join().map_err(|_| anyhow!("the database thread ended"))??;
        eprintln!("connected to {} again", self.target);
        self.attach(store)?;
        self.app.fill(contents);
        for (uid, saving) in std::mem::take(&mut self.doubtful) {
            let saved = self.app.is_saved(uid, saving.as_ref());
            self.judge(uid, saving.filter(|_| saved).map_or(0, |saving| saving.version));
        }
        for conn in self.conns.iter_mut().flatten() {
            if let Some((uid, _)) = conn.parked {
                self.wanted.insert(uid);
            }
        }
        self.unpark(time);
        self.release(time);
        Ok(())
    }

    fn watch_database(&mut self) -> Result<()> {
        let Some(store) = &self.store else { return Ok(()) };
        let both: [(&Pg, u64); 2] = [(store.log.pg(), DATABASE), (store.parts.pg(), PARTS)];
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

    // Connections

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
                hold: None,
                parked: None,
                tired: false,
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
        while self.receive(i, time) {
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
        while used < conn.input.len() && conn.takes_requests() {
            self.app.begin();
            let from = conn.output.len();
            match parse(&conn.input[used..]) {
                Parsed::Whole(r, n) => {
                    let manner = Manner { origin: api::cors(r.headers.origin), close: r.close };
                    let mut re = Reply::new(&mut conn.output, manner.origin, manner.close);
                    if !page::serve(&r, &mut re) {
                        let next = api::route(&mut self.app, &r, &mut re);
                        if self.app.missing().is_some() && !conn.tired {
                            conn.output.truncate(from);
                            conn.park(&self.app, &mut self.wanted, time);
                            break;
                        }
                        match next {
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
                        conn.wait_for(self.app.shown(), from, manner, time);
                    }
                    conn.last = manner.close && conn.transfer.is_none();
                    conn.continued = false;
                    conn.began = None;
                    used += n;
                }
                Parsed::Form { request: r, head, length, expects } => {
                    let manner = Manner { origin: api::cors(r.headers.origin), close: r.close };
                    let sent = api::upload(&mut self.app, &r);
                    if self.app.missing().is_some() && !conn.tired {
                        conn.park(&self.app, &mut self.wanted, time);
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
                    conn.wait_for(self.app.shown(), from, manner, time);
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
                    // before memory is set aside for a large body, its sender must be signed in
                    if total > MAX_OPEN_BODY
                        && let Err(refusal) = self.app.claims(token).and_then(|c| self.app.user(&c).map(drop))
                    {
                        if self.app.missing().is_some() && !conn.tired {
                            conn.park(&self.app, &mut self.wanted, time);
                            break;
                        }
                        Reply::new(&mut conn.output, None, true).error(refusal.0, refusal.1);
                        conn.wait_for(self.app.shown(), from, Manner { origin: None, close: true }, time);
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
            conn.tired = false;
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
    fn receive(&mut self, i: usize, time: u64) -> bool {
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
        let Some(Transfer::Up(up)) = conn.transfer.take().map(|t| *t) else { return false };
        self.app.begin();
        let from = conn.output.len();
        let mut re = Reply::new(&mut conn.output, up.manner.origin, up.manner.close);
        let result = match &up.purpose {
            Ok((c, item, name)) => file::finish(&mut self.app, c, *item, name.file, up.size() as u64),
            Err(Refusal(status, message)) => Err(Refusal(*status, message)),
        };
        match &result {
            Ok(()) => re.empty(),
            Err(Refusal(status, message)) => re.error(*status, message),
        }
        conn.last = up.manner.close;
        conn.wait_for(self.app.shown(), from, up.manner, time);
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
    fn pass(&mut self, time: u64) -> Result<()> {
        let Some(store) = &mut self.store else { return Ok(()) };
        for (ticket, parts) in store.parts.turn()? {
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

    fn flush(&mut self, i: usize) {
        let Some(conn) = self.conns.get_mut(i).and_then(Option::as_mut) else {
            return;
        };
        if let Some(hold) = &mut conn.hold {
            if !std::mem::replace(&mut hold.listed, true) {
                self.held.push(i);
            }
            return self.attend(i);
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
        let full = !conn.takes_requests() && conn.input.len() >= KEEP;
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
            Some(Transfer::Up(up)) if up.full() => wanted = epoll::EventFlags::empty(),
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
            self.news.push((self.app.unsaved(push.uid), push));
        }
        for (_, push) in self.news.extract_if(.., |(shown, _)| !shown.is_some_and(|s| self.app.waits(s))) {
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
                    let settled = self.app.unsaved(c.uid).is_none() && self.app.is_here(c.uid);
                    conn.blocked && time > conn.pinged + IDLE || settled && self.app.user(&c).is_err()
                }
                Some(Seat::Guest(rq)) => !self.app.asks.contains_key(rq),
            };
            if gone {
                self.close(i);
            } else if conn.hold.as_ref().is_some_and(|hold| time > hold.since + PATIENCE) {
                self.fail(i, UNCERTAIN);
                self.work(i, time);
            } else if conn.parked.is_some_and(|(_, since)| time > since + PATIENCE) {
                conn.parked = None;
                conn.tired = true;
                self.work(i, time);
            } else if conn.socket.is_some() && !conn.blocked && time >= conn.pinged + PING {
                conn.pinged = time;
                conn.output.extend_from_slice(&hub::ping());
                self.flush(i);
            }
        }
    }
}
