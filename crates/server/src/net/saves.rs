//! What is saved, and what becomes of answers when a save fails or the session is lost.

use super::conn::Conn;
use super::{DATABASE, Loop, OPENED, PARTS, READER};
use crate::app::{Need, Refusal, Shown};
use crate::db::Done;
use crate::http::Reply;
use crate::hub::{Push, Topic};
use crate::pg::Pg;
use crate::reader::Who;
use crate::store::Store;
use crate::transfer::Transfer;
use anyhow::{Result, anyhow};
use rustix::event::epoll;
use std::os::unix::net::UnixStream;

const UNSAVED: Refusal = Refusal(503, "The server could not save this change. Try again.");

impl Loop {
    /// Gives PostgreSQL what there is to do, as far as it is free: users to read or fold, changes to save. A fold
    /// goes first, because it takes only users who are not being saved.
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
        if !self.app.has_changes() {
            return Ok(());
        }
        let all = self.app.seal(self.folding.as_ref().map(|fold| fold.uid));
        for (uid, sealed, email) in &all {
            store.log.append(*uid, sealed, email.as_deref())?;
        }
        if all.is_empty() { Ok(()) } else { store.log.save() }
    }

    /// One of the connections has something to say.
    pub(super) fn database(&mut self, which: u64) -> Result<()> {
        // or had, before it was given up
        let Some(store) = &mut self.store else { return Ok(()) };
        match which {
            PARTS => self.pass(),
            READER => match store.reader.take() {
                Some(done) => self.read(done),
                None => Ok(()),
            },
            _ => {
                match store.log.turn()? {
                    None => {}
                    Some(Done::Saved(but)) => self.saved(&but),
                    Some(Done::Refused) => self.saved(&self.app.in_save()),
                }
                Ok(())
            }
        }
    }

    /// The save is done, but for these users: they are read again.
    fn saved(&mut self, but: &[u128]) {
        for uid in self.app.saved(but) {
            if self.app.is_grown(uid) {
                self.folds.insert(uid);
            }
        }
        for uid in but {
            self.wanted.first(Who::Id(*uid), self.time);
        }
        self.release();
    }

    /// Of all that waits for a version of this user, only what shows `saved` or older is true.
    pub(super) fn judge(&mut self, uid: u128, saved: u64) {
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
        // perhaps something was saved that no device heard of
        self.app.announce(Push::account(uid, Topic::Vault, 0, self.app.now));
    }

    /// Puts an error in place of an answer that waits.
    pub(super) fn fail(&mut self, i: usize, Refusal(status, message): Refusal) {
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
    pub(super) fn release(&mut self) {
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
                self.work(i);
            }
        }
    }

    pub(super) fn attach(&mut self, store: Store) -> Result<()> {
        for (fd, data) in
            [(store.log.pg().fd(), DATABASE), (store.parts.pg().fd(), PARTS), (store.reader.bell(), READER)]
        {
            epoll::add(&self.poll, fd, epoll::EventData::new_u64(data), epoll::EventFlags::IN)?;
        }
        self.writing = [false; 2];
        self.store = Some(store);
        Ok(())
    }

    /// The session is lost, and with it the lock: nobody stays in memory. Another thread waits for PostgreSQL.
    pub(super) fn lose(&mut self, e: anyhow::Error) -> Result<()> {
        eprintln!("the connection to {} is lost, and requests wait for it: {e:#}", self.target);
        self.store = None;
        self.wanted.clear();
        self.folds.clear();
        self.folding = None;
        self.lent = 0;
        self.checked.clear();
        self.app.empty();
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
            // closed at the end, which wakes the loop
            let _theirs = theirs;
            Store::open(&target)
        })?;
        self.opening = Some((ours, thread));
        Ok(())
    }

    /// There is another session. Whoever is needed or in doubt is read again.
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
}
