//! One thread, every connection, one save at a time.
//!
//! Turn reads what kernel has, runs every whole request, sends answers. Changes made during a save share next one.
//! Answer that shows a change waits until it is saved, so none shows what a power cut could take back.
//!
//! Lost session: users leave memory, requests wait, answers to unsaved changes become errors.
//! Meanwhile other server may be the one that writes.

mod conn;
mod copies;
mod saves;

use crate::api::{self, Next};
use crate::app::{App, Refusal, SIGNED_OUT, UNKNOWN, UNREADABLE};
use crate::file;
use crate::http::{MAX_OPEN_BODY, Manner, Parsed, Reply, parse};
use crate::hub::{self, Push, Seat, Socket, Topic};
use crate::memory::{self, BODY};
use crate::page;
use crate::parts::{CHUNK, Done, Name, Ticket};
use crate::reader::Who;
use crate::store::Store;
use crate::transfer::{Download, Step, Transfer, UNSAVED, Upload};
use anyhow::{Context, Result};
use conn::{Conn, EMPTY, READ};
use copies::{Folding, Wanted};
use nuthatch_postgres::Target;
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
/// Nobody is at other end.
const GONE: epoll::EventFlags = epoll::EventFlags::HUP.union(epoll::EventFlags::ERR);
const MAX_CONNECTIONS: usize = 4096;
/// Input buffer grown past this is given back.
const KEEP: usize = 16 << 10;
/// Bytes of answers: connection's other requests wait until those are sent.
const ENOUGH: usize = 64 << 10;
/// Largest output buffer worth keeping.
const SPARE: usize = 8 << 20;

/// seconds
const SWEEP: u64 = 5;
const IDLE: u64 = 120;
/// first byte of request to last
const REQUEST: u64 = 300;
/// for request that lacks something, and for answer that shows unsaved change
const PATIENCE: u64 = 10;
/// ns between looks at handshakes that wait
const GREET: i64 = 250_000_000;
/// SignalR clients hang up after 30 s of silence
const PING: u64 = 15;

const UNCERTAIN: Refusal =
    Refusal(503, "This change may not have been saved. Sync, then check before you try again.");

pub struct Loop {
    app: App,
    target: Arc<Target>,
    /// none: session is lost
    store: Option<Store>,
    /// next session, and what tells of it
    opening: Option<(UnixStream, JoinHandle<Result<Store>>)>,
    /// sockets have more to take
    writing: [bool; 2],
    poll: OwnedFd,
    listener: TcpListener,
    listening: bool,
    /// no descriptors left
    short: bool,
    conns: Vec<Option<Conn>>,
    free: Vec<usize>,
    open: usize,
    accepted: u64,
    /// have something to send
    ready: Vec<usize>,
    /// answer waits for a save
    held: Vec<usize>,
    /// handshake waits for answer
    asking: Vec<usize>,
    /// being uploaded: one connection per file
    coming: HashSet<Name>,

    wanted: Wanted,
    /// reader's last job was to look for users
    looks: bool,
    /// rows may be worth folding
    folds: HashSet<u128>,
    folding: Option<Folding>,
    /// have no contents left over from earlier uploads
    checked: HashSet<u128>,
    /// Users with their files that have contents: looked through once their change is saved.
    unchecked: Vec<(u128, Vec<u128>)>,

    /// over half of memory in use, or was and a third still is
    scarce: bool,
    /// what connections take
    charged: usize,
    /// what reader's job takes beyond `READING`
    lent: usize,
    /// request waits for room, or for fold
    cramped: VecDeque<usize>,
    piled: Vec<usize>,
    /// Output buffer for whoever answers next: growing one to size of a sync costs more than filling it.
    spare: Vec<u8>,

    start: Instant,
    /// seconds, read once per turn
    time: u64,
    swept: u64,
    /// for tests: drop users at random after every turn, changes no answer
    #[cfg(debug_assertions)]
    forgetful: bool,
    /// for tests of time limits: file that says how many seconds clock is ahead
    #[cfg(debug_assertions)]
    ahead: Option<std::path::PathBuf>,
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
            listening: true,
            short: false,
            conns: Vec::new(),
            free: Vec::new(),
            open: 0,
            accepted: 0,
            ready: Vec::new(),
            held: Vec::new(),
            asking: Vec::new(),
            coming: HashSet::new(),
            wanted: Wanted::default(),
            looks: false,
            folds: HashSet::new(),
            folding: None,
            checked: HashSet::new(),
            unchecked: Vec::new(),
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
            #[cfg(debug_assertions)]
            ahead: std::env::var_os("NUTHATCH_TEST_CLOCK").map(Into::into),
        };
        l.attach(store)?;
        Ok(l)
    }

    pub fn run(mut self) -> Result<()> {
        let mut events = Vec::with_capacity(256);
        loop {
            // nobody connected: nothing to time out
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
        self.time = self.start.elapsed().as_secs();
        #[cfg(debug_assertions)]
        if let Some(ahead) = self.ahead.as_ref().and_then(|file| std::fs::read_to_string(file).ok()) {
            let ahead: u64 = ahead.parse()?;
            self.app.now += ahead * 1000;
            self.time += ahead;
        }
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
        // after news: device hears it was signed out before its socket closes
        if self.time >= self.swept + SWEEP {
            self.sweep();
        }
        // what came up since
        self.proceed()?;
        self.listen()?;
        let scarce = self.used() > self.app.limits.all / if self.scarce { 3 } else { 2 };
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

    fn accept(&mut self) {
        while self.open < MAX_CONNECTIONS && self.fits(EMPTY, None) {
            let fd = match accept_with(&self.listener, SocketFlags::NONBLOCK | SocketFlags::CLOEXEC) {
                Ok(fd) => fd,
                Err(Errno::MFILE | Errno::NFILE | Errno::NOBUFS | Errno::NOMEM) => {
                    self.short = true;
                    return;
                }
                // nobody else, or gone already: next turn tries again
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

    /// No place: kernel keeps new connections.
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

    /// `gone`: nothing comes behind what is left to read.
    fn readable(&mut self, i: usize, gone: bool) {
        let Some(conn) = self.conns.get_mut(i).and_then(Option::as_mut) else {
            return;
        };
        let room = if conn.transfer.is_some() { CHUNK } else { READ };
        // while its requests wait, sender does too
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
                Some(n) => drop(conn.input.drain(..n)),
                None => conn.last = true,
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
        let (others, limit, most) = (others - conn.charged, self.app.limits.all, self.app.limits.body());
        let (mut used, mut need) = (0, None);
        while used < conn.input.len() && conn.takes_requests() && conn.output.len() < ENOUGH {
            self.app.begin();
            let taken = others + self.app.weight + conn.input.capacity() + conn.output.capacity();
            self.app.room = limit.saturating_sub(taken);
            let tired = conn.tired(self.time);
            let from = conn.output.len();
            match parse(&conn.input[used..], most) {
                Parsed::Whole(r, n) => {
                    let manner = Manner { origin: api::cors(r.headers.origin), close: r.close };
                    let mut re = Reply::new(&mut conn.output, manner);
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
                                hub::upgrade(re.out, r.headers.socket_key);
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
                    let (purpose, name) = match sent {
                        // not signed in: need not send it at all
                        Err(refusal) if refusal == SIGNED_OUT || refusal == UNKNOWN => {
                            Reply::new(&mut conn.output, Manner::LAST).error(refusal.0, refusal.1);
                            conn.last = true;
                            (Err(refusal), None)
                        }
                        // only answer was lost. Same file never comes with other contents: app seals each try anew
                        Ok((to, true)) => (Ok(to), None),
                        Ok((to, false)) => {
                            let name = Name { owner: to.0.uid, file: to.2 };
                            if self.coming.insert(name) {
                                // what an earlier try left would refuse this one
                                if !self.checked.contains(&name.owner)
                                    && let Some(store) = &mut self.store
                                {
                                    store.parts.erase(name);
                                }
                                (Ok(to), Some(name))
                            } else {
                                (Err(UNREADABLE), None)
                            }
                        }
                        Err(refusal) => (Err(refusal), None),
                    };
                    conn.wait_for(self.app.shown(), from, manner, self.time);
                    if !conn.last {
                        if expects {
                            conn.output.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
                        }
                        conn.transfer =
                            Some(Box::new(Transfer::Up(Upload::new(purpose, name, manner, length))));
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
                                Reply::new(&mut conn.output, Manner::LAST).error(refusal.0, refusal.1);
                                conn.wait_for(self.app.shown(), from, Manner::LAST, self.time);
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
                        413 => "This request is too large.",
                        _ => UNREADABLE.1,
                    };
                    Reply::new(&mut conn.output, Manner::LAST).error(status, why);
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

    /// True: over and answered.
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
            Ok((c, item, file)) if up.name.is_some() => {
                file::finish(&mut self.app, c, *item, *file, up.size() as u64)
            }
            // first try may not be saved yet
            Ok((c, item, file)) => file::is_here(&self.app, c, *item, *file)
                .and_then(|is_here| if is_here { Ok(()) } else { Err(UNSAVED) }),
            Err(Refusal(status, message)) => Err(Refusal(*status, message)),
        };
        if let Some(need) = self.app.need().filter(|_| !conn.tired(self.time)) {
            self.park(i, need);
            return false;
        }
        let Some(Transfer::Up(up)) = conn.transfer.take().map(|t| *t) else { return false };
        let from = conn.output.len();
        let mut re = Reply::new(&mut conn.output, up.manner);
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

    /// Upload that came to nothing: what it saved goes.
    fn settle(&mut self, up: &Upload, whole: bool) {
        let Some(name) = up.name else { return };
        self.coming.remove(&name);
        if !whole
            && up.size() > 0
            && let Some(store) = &mut self.store
        {
            store.parts.erase(name);
        }
    }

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
                    // else whole file stays here for slow app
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

    /// Once it is saved that they are gone.
    fn erase(&mut self) {
        // without session they stay: next one deletes them
        let Some(store) = &mut self.store else { return };
        for file in self.app.erased() {
            store.parts.erase(file);
        }
    }

    /// True: all sent, and requests waited for that.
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

    /// Asks kernel for what connection waits for, and PostgreSQL for next chunk of its file.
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
        // who takes no answers gets no more questions in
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

    /// Not while app is busy with sign-in, nor while it is unknown whether what it waits for has happened.
    fn greet(&mut self) {
        self.asking.retain(|i| {
            // place may be another's by now
            let Some(Conn { socket: Some(socket), output, .. }) = &mut self.conns[*i] else {
                return false;
            };
            if socket.waits() {
                match socket.seat {
                    Seat::User(c) if c.device().is_some_and(|dev| self.app.arrives(dev)) => return true,
                    Seat::User(c) => {
                        c.device().inspect(|dev| self.app.arrived(*dev));
                    }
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

    /// Once the changes they announce are saved.
    fn tell(&mut self) {
        for push in self.app.news() {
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
        for i in 0..self.conns.len() {
            let Some(conn) = &mut self.conns[i] else {
                continue;
            };
            let gone = match conn.socket.as_ref().map(|socket| &socket.seat) {
                None => time > conn.seen + IDLE || conn.began.is_some_and(|began| time > began + REQUEST),
                // socket outlives its hour-long token, not its device
                Some(Seat::User(c)) => {
                    let now = self.app.now;
                    let c = nuthatch_core::state::Claims { exp: now + 1, ..*c };
                    conn.blocked && time > conn.pinged + IDLE
                        || self.app.is_settled(c.uid) && self.app.user(&c).is_err()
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
