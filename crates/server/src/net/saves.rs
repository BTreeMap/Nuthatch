use super::conn::Conn;
use super::{DATABASE, Loop, OPENED, PARTS, READER, UNCERTAIN};
use crate::app::{Need, Refusal};
use crate::http::{Manner, Reply};
use crate::hub::{Push, Topic};
use crate::reader::Who;
use crate::store::Store;
use crate::transfer::Transfer;
use anyhow::{Result, anyhow};
use nuthatch_core::engine::{Fate, Verdict};
use nuthatch_postgres::Nonblocking;
use rustix::event::epoll;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;

const UNSAVED: Refusal = Refusal(503, "The server could not save this change. Try again.");

impl Loop {
    /// Fold first: takes only users who are not being saved.
    pub(super) fn proceed(&mut self) -> Result<()> {
        self.employ();
        match self.save() {
            Err(e) => self.lose(e),
            Ok(()) => Ok(()),
        }
    }

    fn save(&mut self) -> Result<()> {
        let Some(store) = self.store.as_mut().filter(|store| !store.log.busy()) else {
            return Ok(());
        };
        if !self.app.has_unsaved() {
            return Ok(());
        }
        let all = self.app.seal();
        for (uid, row, email) in &all {
            store.log.append(*uid, row, email.as_deref())?;
        }
        if all.is_empty() { Ok(()) } else { store.log.save() }
    }

    pub(super) fn database(&mut self, which: u64) -> Result<()> {
        // may speak after it was given up
        let Some(store) = &mut self.store else { return Ok(()) };
        match which {
            PARTS => self.pass(),
            READER => match store.reader.take() {
                Some(done) => self.read(done),
                None => Ok(()),
            },
            _ => {
                if let Some(done) = store.log.turn()? {
                    self.saved(done);
                }
                Ok(())
            }
        }
    }

    /// `there`: database has this user's row.
    fn saved(&mut self, done: Vec<(u128, bool)>) {
        for (uid, there) in done {
            if !there {
                self.app.lose(uid);
                // end of an upload may be among what is lost
                self.checked.remove(&uid);
                self.wanted.first(Who::Id(uid), self.time);
                continue;
            }
            self.app.landed(uid);
            if self.app.is_grown(uid) {
                self.folds.insert(uid);
            }
        }
        self.release();
        for (owner, files) in std::mem::take(&mut self.unchecked) {
            self.clear(owner, files);
        }
    }

    /// Answers whose row is there wait no more: `release` sends them.
    pub(super) fn judge(&mut self, uid: u128, verdict: &Verdict) {
        for i in 0..self.conns.len() {
            let Some(Conn { hold: Some(hold), .. }) = &self.conns[i] else { continue };
            match verdict.on(&hold.shown) {
                Some(Fate::Lost) => self.fail(i, UNSAVED),
                Some(Fate::Unknown) => self.fail(i, UNCERTAIN),
                Some(Fate::Saved) | None => {}
            }
        }
        self.app.judge(verdict);
        // perhaps something was saved that no device heard of
        self.app.announce(Push::account(uid, Topic::Vault, 0, self.app.now));
    }

    /// In place of answer that waits.
    pub(super) fn fail(&mut self, i: usize, Refusal(status, message): Refusal) {
        let Some(conn) = &mut self.conns[i] else { return };
        let Some(hold) = conn.hold.take() else { return };
        conn.output.truncate(hold.from);
        // what was to follow answer does not
        conn.last |= conn.socket.is_some() || conn.transfer.is_some();
        let manner = Manner { close: conn.last, ..hold.manner };
        Reply::new(&mut conn.output, manner).error(status, message);
        self.ready.push(i);
    }

    /// Sent at end of turn: next save starts first.
    pub(super) fn release(&mut self) {
        for i in std::mem::take(&mut self.held) {
            let Some(conn) = &mut self.conns[i] else { continue };
            match &mut conn.hold {
                Some(hold) if self.app.waits(&hold.shown) => {
                    self.held.push(i);
                    continue;
                }
                hold => *hold = None,
            }
            if conn.input.is_empty() {
                self.ready.push(i);
            } else {
                self.work(i);
            }
        }
    }

    pub(super) fn attach(&mut self, store: Store) -> Result<()> {
        for (fd, data) in [
            (store.log.pg().as_fd(), DATABASE),
            (store.parts.pg().as_fd(), PARTS),
            (store.reader.bell().as_fd(), READER),
        ] {
            epoll::add(&self.poll, fd, epoll::EventData::new_u64(data), epoll::EventFlags::IN)?;
        }
        self.writing = [false; 2];
        self.store = Some(store);
        Ok(())
    }

    /// Lock is lost too, so nobody stays in memory. Thread waits for PostgreSQL.
    pub(super) fn lose(&mut self, e: anyhow::Error) -> Result<()> {
        eprintln!("the connection to {} is lost, and requests wait for it: {e:#}", self.target);
        self.store = None;
        self.wanted.clear();
        self.folds.clear();
        self.folding = None;
        self.lent = 0;
        self.checked.clear();
        self.unchecked.clear();
        self.app.lose_all();
        self.app.cut_off = true;
        for i in 0..self.conns.len() {
            let Some(conn) = &mut self.conns[i] else { continue };
            match conn.transfer.as_deref_mut() {
                Some(Transfer::Up(up)) => {
                    up.saved(false);
                    conn.parked = None;
                    self.work(i);
                }
                Some(Transfer::Down(_)) => self.close(i),
                None => {}
            }
        }
        let (ours, theirs) = UnixStream::pair()?;
        epoll::add(&self.poll, &ours, epoll::EventData::new_u64(OPENED), epoll::EventFlags::IN)?;
        let target = self.target.clone();
        let thread = std::thread::Builder::new().name("database".into()).spawn(move || {
            // closed at end: wakes loop
            let _theirs = theirs;
            Store::open(&target)
        })?;
        self.opening = Some((ours, thread));
        Ok(())
    }

    /// Whoever is needed or in doubt is read again.
    pub(super) fn reopen(&mut self) -> Result<()> {
        let Some((_, thread)) = self.opening.take() else { return Ok(()) };
        self.attach(thread.join().map_err(|_| anyhow!("the database thread ended"))??)?;
        self.app.cut_off = false;
        eprintln!("connected to {} again", self.target);
        for uid in self.app.doubtful() {
            self.wanted.first(Who::Id(uid), self.time);
        }
        for conn in self.conns.iter().flatten() {
            if let Some(Need::Who(who)) = &conn.parked {
                self.wanted.add(who, self.time);
            }
        }
        Ok(())
    }

    pub(super) fn watch_database(&mut self) -> Result<()> {
        let Some(store) = &self.store else { return Ok(()) };
        let both: [(&Nonblocking, u64); 2] = [(store.log.pg(), DATABASE), (store.parts.pg(), PARTS)];
        for ((pg, data), writing) in both.into_iter().zip(&mut self.writing) {
            if *writing != pg.wants_write() {
                *writing = !*writing;
                let more = if *writing { epoll::EventFlags::OUT } else { epoll::EventFlags::empty() };
                let flags = epoll::EventFlags::IN | more;
                epoll::modify(&self.poll, pg, epoll::EventData::new_u64(data), flags)?;
            }
        }
        Ok(())
    }
}
