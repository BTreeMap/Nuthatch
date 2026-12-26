//! Users come when a request needs them, leave when room is needed.

use super::conn::Conn;
use super::{Loop, PATIENCE};
use crate::app::Need;
use crate::file;
use crate::memory::{READING, ROWS};
use crate::parts::Name;
use crate::reader::{Done, Found, Job, Who};
use anyhow::Result;
use std::collections::{HashSet, VecDeque};

/// Looked for at once.
const BATCH: usize = 64;

struct Want {
    who: Who,
    /// bytes of their rows, zero until known to be many
    size: u64,
    /// seconds
    since: u64,
}

#[derive(Default)]
pub struct Wanted {
    queue: VecDeque<Want>,
    /// those, and whom reader is looking for
    all: HashSet<Who>,
}

impl Wanted {
    pub fn add(&mut self, who: &Who, time: u64) {
        if !self.all.contains(who) {
            self.all.insert(who.clone());
            self.queue.push_back(Want { who: who.clone(), size: 0, since: time });
        }
    }

    pub fn first(&mut self, who: Who, time: u64) {
        if self.all.insert(who.clone()) {
            self.queue.push_front(Want { who, size: 0, since: time });
        }
    }

    /// Those it is true of are wanted no more.
    fn part(&mut self, is_met: impl Fn(&Who) -> bool) -> HashSet<Who> {
        let mut met = HashSet::new();
        self.queue.retain(|want| {
            let stays = !is_met(&want.who);
            if !stays {
                met.extend(self.all.take(&want.who));
            }
            stays
        });
        met
    }

    pub fn clear(&mut self) {
        *self = Wanted::default();
    }
}

pub struct Folding {
    /// bytes of first row, of others
    base: u64,
    grown: u64,
}

impl Loop {
    /// Taken or set aside.
    pub(super) fn used(&self) -> usize {
        let store = self.store.as_ref().map_or(0, |s| s.log.pg().held() + s.parts.pg().held());
        READING + self.lent + self.charged + self.app.weight + self.spare.capacity() + store
    }

    /// Users make room, but not `user`: room is for them.
    pub(super) fn fits(&mut self, bytes: usize, user: Option<u128>) -> bool {
        let lacking = |l: &Self| (l.used() + bytes).saturating_sub(l.app.limits.all);
        if lacking(self) == 0 {
            return true;
        }
        self.spare = Vec::new();
        let lacking = lacking(self);
        // more than that, else next one looks for users again
        lacking == 0 || self.app.shed(lacking, lacking + self.app.limits.all / 16, user)
    }

    pub(super) fn charge(&mut self, i: usize) {
        if let Some(conn) = &mut self.conns[i] {
            let size = conn.size();
            self.charged = self.charged + size - conn.charged;
            conn.charged = size;
        }
    }

    /// Request stays in input until it can run.
    pub(super) fn park(&mut self, i: usize, need: Need) {
        let Some(conn) = &mut self.conns[i] else { return };
        conn.since.get_or_insert(self.time);
        match &need {
            Need::Who(who) => self.wanted.add(who, self.time),
            Need::Room(..) => self.cramped.push_back(i),
            Need::Fold(_) => self.piled.push(i),
        }
        conn.parked = Some(need);
    }

    pub(super) fn resume(&mut self, i: usize) {
        if let Some(conn) = &mut self.conns[i] {
            conn.parked = None;
            self.work(i);
        }
    }

    /// For room one after other.
    pub(super) fn relieve(&mut self) {
        for i in std::mem::take(&mut self.piled) {
            // place may be another's by now
            if let Some(Conn { parked: Some(Need::Fold(uid)), .. }) = self.conns[i] {
                if self.app.is_piled(uid) {
                    self.piled.push(i);
                } else {
                    self.resume(i);
                }
            }
        }
        for _ in 0..self.cramped.len() {
            let Some(i) = self.cramped.front().copied() else { return };
            if let Some(Conn { parked: Some(Need::Room(bytes, user)), .. }) = self.conns[i] {
                if !self.fits(bytes, user) {
                    return;
                }
                self.cramped.pop_front();
                self.resume(i);
            } else {
                self.cramped.pop_front();
            }
        }
    }

    /// Reads and folds take turns: neither holds up other for long.
    pub(super) fn employ(&mut self) {
        if self.store.as_ref().is_none_or(|store| store.reader.busy()) {
            return;
        }
        let job = if self.looks {
            self.next_fold().or_else(|| self.next_find())
        } else {
            self.next_find().or_else(|| self.next_fold())
        };
        if let (Some(job), Some(store)) = (job, &mut self.store) {
            self.looks = matches!(job, Job::Find(..));
            store.reader.give(job);
        }
    }

    /// Some came in by another name. Reader must not read them: rows change meanwhile, and they may leave before it is done.
    fn meet(&mut self) {
        let met = self.wanted.part(|who| self.app.finds(who));
        if met.is_empty() {
            return;
        }
        for i in 0..self.conns.len() {
            if let Some(Conn { parked: Some(Need::Who(who)), .. }) = &self.conns[i]
                && met.contains(who)
            {
                self.resume(i);
            }
        }
    }

    /// For work on so many bytes of rows.
    fn lend(&mut self, rows: u64) -> bool {
        let more = self.app.limits.reading(rows).saturating_sub(READING);
        let fits = more == 0 || self.fits(more, None);
        self.lent = if fits { more } else { 0 };
        fits
    }

    fn next_find(&mut self) -> Option<Job> {
        if self.wanted.queue.is_empty() {
            return None;
        }
        self.meet();
        let (mut all, mut later) = (Vec::new(), Vec::new());
        let mut room = ROWS;
        while all.len() < BATCH
            && let Some(want) = self.wanted.queue.pop_front()
        {
            if want.size == 0 {
                all.push(want.who);
            } else if !all.is_empty() {
                self.wanted.queue.push_front(want);
                break;
            } else if self.lend(want.size) {
                room = want.size;
                all.push(want.who);
                break;
            } else if self.time <= want.since + PATIENCE || self.is_doubtful(&want.who) {
                later.push(want);
            } else {
                self.wanted.all.remove(&want.who);
            }
        }
        self.wanted.queue.extend(later);
        (!all.is_empty()).then_some(Job::Find(all, room))
    }

    fn is_doubtful(&self, who: &Who) -> bool {
        matches!(who, Who::Id(uid) if self.app.is_doubtful(*uid))
    }

    fn next_fold(&mut self) -> Option<Job> {
        if self.folds.is_empty() {
            return None;
        }
        self.folds.retain(|uid| self.app.is_grown(*uid));
        let uid = *self.folds.iter().find(|uid| self.app.is_quiet(**uid))?;
        let ((base, grown), (version, tip)) = (self.app.stored(uid), self.app.newest(uid));
        // user may leave memory for it
        if !self.lend(base + grown) {
            return None;
        }
        self.folds.remove(&uid);
        self.folding = Some(Folding { base, grown });
        Some(Job::Fold { uid, version, tip })
    }

    pub(super) fn read(&mut self, done: Done) -> Result<()> {
        self.lent = 0;
        match done {
            Done::Lost(e) => return Err(e),
            Done::Found(all) => self.found(all),
            Done::Folded(uid, size) => {
                if let Some(Folding { base, grown }) = self.folding.take() {
                    // after failure not again before there is much more
                    self.app.folded(uid, size.unwrap_or(base + grown), grown);
                }
            }
        }
        Ok(())
    }

    fn found(&mut self, all: Vec<(Who, Found)>) {
        let mut nobody = Vec::new();
        for (who, found) in all {
            let mut verdict = None;
            let uid = match found {
                Found::Large(size) => {
                    self.wanted.queue.push_front(Want { who, size, since: self.time });
                    continue;
                }
                Found::Nobody => None,
                Found::User(uid, user) => {
                    verdict = self.app.adopt(uid, user);
                    Some(uid)
                }
                Found::Broken(uid) => {
                    verdict = self.app.shut(uid);
                    Some(uid)
                }
            };
            self.wanted.all.remove(&who);
            // who wants a seat is not in own way
            let other = uid.filter(|uid| !matches!(&who, Who::Seat(own, _) if own == uid));
            self.app.looked.insert(who, other);
            let Some(uid) = uid else { continue };
            self.app.looked.insert(Who::Id(uid), Some(uid));
            if let Some(verdict) = verdict {
                self.judge(uid, &verdict);
            }
            if self.app.is_grown(uid) {
                self.folds.insert(uid);
            }
            if self.app.is_nobody(uid) {
                nobody.push(uid);
            } else if !self.checked.contains(&uid)
                && let Some(store) = &mut self.store
            {
                store.parts.list(uid);
            }
        }
        for i in 0..self.conns.len() {
            if let Some(Conn { parked: Some(Need::Who(who)), .. }) = &self.conns[i]
                && self.app.looked.contains_key(who)
            {
                self.resume(i);
            }
        }
        self.release();
        self.app.looked.clear();
        // made-up id costs no memory
        for uid in nobody {
            if self.app.is_nobody(uid) {
                self.app.drop(uid);
            }
        }
    }

    /// Of files this user does not have: stop between two steps left them.
    pub(super) fn clear(&mut self, owner: u128, files: Vec<u128>) {
        if !self.app.is_settled(owner) {
            // unsaved change may yet come to nothing
            if self.app.is_here(owner) {
                self.unchecked.push((owner, files));
            }
            return;
        }
        self.checked.insert(owner);
        let Some(store) = &mut self.store else { return };
        for file in files {
            let whole = self.app.peek(owner).is_some_and(|u| file::is_whole(u, file));
            if !whole && !self.coming.contains(&Name { owner, file }) {
                store.parts.erase(Name { owner, file });
            }
        }
    }
}
