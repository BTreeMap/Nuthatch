use crate::account;
use crate::hub::Push;
use crate::memory::{self, Limits};
use crate::parts::Name;
use crate::phone::Phones;
use crate::reader::Who;
use crate::text;
use crate::webauthn::Site;
use nuthatch_core::crypto::{Key, hash2, random};
use nuthatch_core::engine::{Engine, Fate, Row, Sealed, Shown, Verdict, adopt, give_up};
use nuthatch_core::state::{Claims, Op, Req, Resp, State, User, cost};
use nuthatch_core::token::{SEALED, is_page, open_access};
use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet};

pub struct App {
    /// `None` only while a call into it runs
    engine: Option<Engine>,
    pub keys: Keys,
    pub site: Site,
    pub icons: Option<String>,
    pub phones: Option<Phones>,
    /// ms, read once per turn
    pub now: u64,
    /// no database session
    pub cut_off: bool,
    /// with what must be saved before each
    news: Vec<(Option<Shown>, Push)>,
    /// contents to delete, with what must be saved before each
    erased: Vec<(Option<Shown>, Name)>,
    /// devices that just signed in, and when each last got something to open its vault with
    arriving: HashMap<u128, u64>,

    kept: BTreeMap<u128, Kept>,
    emails: HashMap<String, u128>,
    /// bytes
    pub weight: usize,
    pub limits: Limits,
    /// their rows cannot be read
    broken: HashSet<u128>,
    /// Answers of last lookup, for requests that run again.
    pub looked: HashMap<Who, Option<u128>>,

    /// Whom request at hand is about. Answers show nothing of others: proved.
    about: Cell<Option<u128>>,
    /// what request at hand lacks
    need: Cell<Option<Need>>,
    /// bytes request at hand may take
    pub room: usize,
}

struct Kept {
    email: Option<String>,
    /// bytes
    size: usize,
    weight: usize,
    /// ms
    used: u64,
}

pub enum Need {
    /// not in memory
    Who(Who),
    /// Bytes. This user stays: request is about them.
    Room(usize, Option<u128>),
    /// rows folded first
    Fold(u128),
}

/// One per kind of statement.
pub struct Keys {
    pub access: Key,
    pub challenge: Key,
    pub invitation: Key,
    pub code: Key,
    pub link: Key,
}

impl Keys {
    pub fn new(secret: &[u8]) -> Keys {
        Keys {
            access: Key::derive(secret, "nuthatch 2026-12-22 access tokens"),
            challenge: Key::derive(secret, "nuthatch 2026-12-22 passkey challenges"),
            invitation: Key::derive(secret, "nuthatch 2026-12-22 invitations"),
            code: Key::derive(secret, "nuthatch 2026-12-22 export codes"),
            link: Key::derive(secret, "nuthatch 2026-12-22 links to files"),
        }
    }
}

/// `User::profile` in core.
#[derive(Serialize, Deserialize, Clone)]
pub struct Profile {
    pub email: String,
    pub name: Option<String>,
    pub color: Option<String>,
    pub created: u64,
}

impl Profile {
    pub fn of(u: &User) -> Profile {
        serde_json::from_slice(&u.profile).expect("profiles are written by `Profile`")
    }

    pub fn bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("plain fields serialize")
    }
}

/// Status, and words the app shows.
#[derive(PartialEq)]
pub struct Refusal(pub u16, pub &'static str);

pub type Answer<T = ()> = Result<T, Refusal>;

pub const NOT_FOUND: Refusal = Refusal(404, "Not found. Sync and try again.");
pub const UNREADABLE: Refusal =
    Refusal(400, "The server could not read this request. This version of the app may not be supported.");
/// To account page. App would delete its vault on 401 or 403, and maybe it holds last copy: no other refusal has either.
pub const SIGNED_OUT: Refusal = Refusal(401, "You are signed out. Sign in again.");
/// To app. Its access token cannot prove that its session was ended: renewal can.
pub const UNKNOWN: Refusal = Refusal(503, "The server does not recognize this session. Try again later.");
pub const STALE: Refusal = Refusal(400, "This item has changed since you opened it. Sync and try again.");
/// Waited too long for user, no database.
const AWAY: Refusal = Refusal(503, "The server cannot reach its database. Try again later.");
/// Waited too long, for user or memory.
const BUSY: Refusal = Refusal(503, "The server is busy. Try again in a minute.");
const FULL: Refusal = Refusal(400, "This vault is full. Delete some items and try again.");
const BROKEN: Refusal =
    Refusal(500, "The server cannot read this account's data. Contact the server administrator.");

/// ms an app needs to take in its vault.
const ARRIVAL: u64 = 3000;

pub const NEEDS_TOUCH: Refusal =
    Refusal(400, "You can do this only on the account page, within two minutes of using your passkey.");

fn no_session(page: bool) -> Refusal {
    if page { SIGNED_OUT } else { UNKNOWN }
}

impl App {
    pub fn new(secret: &[u8], site: Site, limits: Limits) -> App {
        App {
            engine: Some(Engine::new()),
            keys: Keys::new(secret),
            site,
            icons: None,
            phones: None,
            now: 0,
            cut_off: false,
            news: Vec::new(),
            erased: Vec::new(),
            arriving: HashMap::new(),
            kept: BTreeMap::new(),
            emails: HashMap::new(),
            weight: 0,
            limits,
            broken: HashSet::new(),
            looked: HashMap::new(),
            about: Cell::new(None),
            need: Cell::new(None),
            room: 0,
        }
    }

    fn engine(&self) -> &Engine {
        self.engine.as_ref().expect("no call is running")
    }

    /// Cannot fail halfway: panics abort.
    fn with<T>(&mut self, f: impl FnOnce(Engine) -> (Engine, T)) -> T {
        let (engine, out) = f(self.engine.take().expect("no call is running"));
        self.engine = Some(engine);
        out
    }

    pub fn begin(&self) {
        self.about.set(None);
        self.need.set(None);
    }

    pub fn concerns(&self, uid: u128) {
        self.about.set(Some(uid));
    }

    pub fn end(&mut self) {
        if let Some(kept) = self.about.get().and_then(|uid| self.kept.get_mut(&uid)) {
            kept.used = self.now;
        }
    }

    /// Handler refuses before it has done anything, so loop can run request again.
    pub fn need(&self) -> Option<Need> {
        self.need.take()
    }

    fn lacks<T>(&self, need: Need) -> Answer<T> {
        self.need.set(Some(need));
        Err(if self.cut_off { AWAY } else { BUSY })
    }

    /// Only way to a user, for requests.
    pub fn here(&self, uid: u128) -> Answer<&State> {
        self.concerns(uid);
        match self.engine().at(uid) {
            Some(users) => Ok(users),
            None if self.broken.contains(&uid) => Err(BROKEN),
            None => self.lacks(Need::Who(Who::Id(uid))),
        }
    }

    pub fn owner(&self, email: &str) -> Answer<Option<u128>> {
        self.owner_or(email, || Who::Address(email.to_owned()))
    }

    /// If nobody else has address, id `uid` is in memory too.
    pub fn owner_but(&self, uid: u128, email: &str) -> Answer<Option<u128>> {
        self.owner_or(email, || Who::Seat(uid, email.to_owned()))
    }

    fn owner_or(&self, email: &str, who: impl FnOnce() -> Who) -> Answer<Option<u128>> {
        if let Some(uid) = self.emails.get(email) {
            return Ok(Some(*uid));
        }
        let who = who();
        match self.looked.get(&who) {
            Some(found) => Ok(*found),
            None => self.lacks(Need::Who(who)),
        }
    }

    /// Whether a request for them finds them in memory.
    pub fn finds(&self, who: &Who) -> bool {
        match who {
            Who::Id(uid) => self.is_here(*uid),
            Who::Address(email) | Who::Seat(_, email) => self.emails.contains_key(email),
            Who::Start(start) => self.begins(*start).is_some(),
        }
    }

    fn begins(&self, start: u64) -> Option<u128> {
        let first = u128::from(start) << 64;
        let mut all = self.kept.range(first..=first | u128::from(u64::MAX)).map(|(uid, _)| *uid);
        all.find(|uid| self.peek(*uid).is_some())
    }

    /// Its id begins like theirs.
    pub fn asked(&self, rq: u128) -> Answer<Option<u128>> {
        let start = (rq >> 64) as u64;
        if let Some(uid) = self.begins(start) {
            return Ok(Some(uid));
        }
        let who = Who::Start(start);
        match self.looked.get(&who) {
            Some(found) => Ok(*found),
            None => self.lacks(Need::Who(who)),
        }
    }

    /// Leads to user, see `asked`. Rest nobody guesses.
    pub fn ask_id(uid: u128) -> u128 {
        uid >> 64 << 64 | u128::from(u64::from_be_bytes(random()))
    }

    pub fn allow(&self, bytes: usize) -> Answer {
        if bytes <= self.room {
            return Ok(());
        }
        self.lacks(Need::Room(bytes, self.about.get()))
    }

    pub fn may_change(&self, uid: u128) -> Answer {
        if self.is_piled(uid) { self.lacks(Need::Fold(uid)) } else { Ok(()) }
    }

    /// For what is not a request.
    pub fn peek(&self, uid: u128) -> Option<&User> {
        self.engine().at(uid)?.user(uid)
    }

    pub fn is_here(&self, uid: u128) -> bool {
        self.engine().at(uid).is_some()
    }

    pub fn is_away(&self, uid: u128) -> bool {
        !self.is_here(uid) && !self.broken.contains(&uid)
    }

    /// Whoever is here already stays. Verdict: for whoever waits for them.
    #[must_use]
    pub fn adopt(&mut self, uid: u128, other: Engine) -> Option<Verdict> {
        if self.is_here(uid) {
            return None;
        }
        let verdict = self.with(|e| adopt(e, uid, other));
        self.kept.insert(uid, Kept { email: None, size: 0, weight: 0, used: self.now });
        self.index(uid);
        self.weigh(uid);
        verdict
    }

    /// Their rows cannot be read.
    #[must_use]
    pub fn shut(&mut self, uid: u128) -> Option<Verdict> {
        self.broken.insert(uid);
        self.with(|e| give_up(e, uid))
    }

    pub fn index(&mut self, uid: u128) {
        if let Some(email) = self.peek(uid).map(|u| Profile::of(u).email)
            && let Some(kept) = self.kept.get_mut(&uid)
        {
            kept.email = Some(email.clone());
            self.emails.insert(email, uid);
        }
    }

    fn weigh(&mut self, uid: u128) {
        let size = self.peek(uid).map_or(0, memory::size);
        let waiting = self.engine().waiting(uid);
        if let Some(kept) = self.kept.get_mut(&uid) {
            let weight = memory::weight(size, waiting);
            self.weight = self.weight + weight - kept.weight;
            (kept.size, kept.weight) = (size, weight);
        }
    }

    /// Only whoever has nothing unsaved.
    pub fn drop(&mut self, uid: u128) {
        if self.with(|e| e.leave(uid)) {
            self.forget(uid);
        }
    }

    /// Database does not have newest row. Must be read again.
    pub fn lose(&mut self, uid: u128) {
        self.with(|e| (e.lose(uid), ()));
        self.forget(uid);
    }

    fn forget(&mut self, uid: u128) {
        if let Some(kept) = self.kept.remove(&uid) {
            self.weight -= kept.weight;
            kept.email.map(|email| self.emails.remove(&email));
        }
    }

    /// Longest unused first. (used, user, weight)
    fn idle(&self) -> Vec<(u64, u128, usize)> {
        let saved = self.kept.iter().filter(|(uid, _)| self.engine().is_saved(**uid));
        let mut idle: Vec<_> = saved.map(|(uid, kept)| (kept.used, *uid, kept.weight)).collect();
        idle.sort_unstable();
        idle
    }

    /// Longest unused first, until `most` bytes are free. False: not even `least` can be, nobody is dropped.
    pub fn shed(&mut self, least: usize, most: usize, except: Option<u128>) -> bool {
        let mut idle = self.idle();
        idle.retain(|(_, uid, _)| Some(*uid) != except);
        if idle.iter().map(|(.., weight)| weight).sum::<usize>() < least {
            return false;
        }
        let mut freed = 0;
        for (_, uid, weight) in idle {
            if freed >= most {
                break;
            }
            freed += weight;
            self.drop(uid);
        }
        true
    }

    /// For tests: no answer may change.
    #[cfg(debug_assertions)]
    pub fn drop_some(&mut self) {
        assert_eq!(self.weight, self.kept.values().map(|kept| kept.weight).sum::<usize>());
        assert_eq!(self.emails.len(), self.kept.values().filter(|kept| kept.email.is_some()).count());
        for (_, uid, _) in self.idle() {
            if random::<1>()[0] & 1 == 0 {
                self.drop(uid);
            }
        }
    }

    pub fn lose_all(&mut self) {
        for uid in self.kept.keys().copied().collect::<Vec<_>>() {
            self.lose(uid);
        }
        self.broken.clear();
    }

    pub fn serve(&mut self, r: Req) -> Answer<Resp> {
        let (now, uid) = (self.now, r.subject());
        self.concerns(uid);
        let Some((resp, changed)) = self.with(|e| e.serve(r, now)) else {
            return self.here(uid).and(Err(BUSY));
        };
        if changed {
            self.weigh(uid);
        }
        Ok(resp)
    }

    /// Between saves. (user, row, address of one who joins)
    pub fn seal(&mut self) -> Vec<(u128, Row, Option<String>)> {
        let unsaved = self.engine().unsaved();
        let mut all = Vec::with_capacity(unsaved.len());
        for uid in unsaved {
            let Some(Sealed { row, joins }) = self.with(|e| e.seal(uid)) else { continue };
            self.weigh(uid);
            let email = self.kept.get(&uid).filter(|_| joins).and_then(|kept| kept.email.clone());
            all.push((uid, row, email));
        }
        all
    }

    pub fn landed(&mut self, uid: u128) {
        self.with(|e| (e.landed(uid), ()));
    }

    pub fn doubtful(&self) -> Vec<u128> {
        self.engine().doubtful()
    }

    pub fn is_doubtful(&self, uid: u128) -> bool {
        self.engine().is_doubtful(uid)
    }

    pub fn is_grown(&self, uid: u128) -> bool {
        let (base, grown) = self.stored(uid);
        self.limits.is_grown(base, grown)
    }

    /// Changes wait until rows are folded.
    pub fn is_piled(&self, uid: u128) -> bool {
        self.limits.is_piled(self.stored(uid).1 + self.engine().waiting(uid) as u64)
    }

    /// No row of theirs is on its way.
    pub fn is_quiet(&self, uid: u128) -> bool {
        !self.engine().is_out(uid)
    }

    /// In memory, and nothing that database may lack.
    pub fn is_settled(&self, uid: u128) -> bool {
        self.is_here(uid) && self.engine().is_saved(uid)
    }

    /// Bytes of (first row, others).
    pub fn stored(&self, uid: u128) -> (u64, u64) {
        self.engine().stored(uid)
    }

    /// (version, how newest row begins)
    pub fn newest(&self, uid: u128) -> (u64, Vec<u8>) {
        (self.engine().version(uid), self.engine().tip(uid).to_vec())
    }

    /// Row of `base` bytes replaced all but what was added since.
    pub fn folded(&mut self, uid: u128, base: u64, grown: u64) {
        self.with(|e| (e.folded(uid, base, grown), ()));
    }

    /// Known not to exist: not worth memory.
    pub fn is_nobody(&self, uid: u128) -> bool {
        self.engine().version(uid) == 0 && self.engine().is_saved(uid)
    }

    pub fn has_unsaved(&self) -> bool {
        self.engine().has_unsaved()
    }

    /// What must be saved before answer to request at hand may leave.
    pub fn shown(&self) -> Option<Shown> {
        self.engine().shown(self.about.get()?)
    }

    pub fn waits(&self, shown: &Shown) -> bool {
        self.engine().waits(shown)
    }

    /// Those whose turn it is.
    pub fn news(&mut self) -> Vec<Push> {
        let engine = self.engine.as_ref().expect("no call is running");
        due(&mut self.news, engine)
    }

    /// Contents to delete now.
    pub fn erased(&mut self) -> Vec<Name> {
        let engine = self.engine.as_ref().expect("no call is running");
        due(&mut self.erased, engine)
    }

    /// Nothing comes of what was not saved.
    pub fn judge(&mut self, verdict: &Verdict) {
        let stays = |shown: &Option<Shown>| {
            shown.as_ref().and_then(|shown| verdict.on(shown)).is_none_or(|fate| fate == Fate::Saved)
        };
        self.news.retain(|(shown, _)| stays(shown));
        self.erased.retain(|(shown, _)| stays(shown));
    }

    /// Made by this server. Whether they still hold, core says.
    pub fn claims(&self, token: &[u8]) -> Answer<Claims> {
        // apps read first two parts, server only last
        let sealed = token.rsplit(|b| *b == b'.').next().unwrap_or_default();
        let sealed = text::unb64_exact::<SEALED>(sealed).ok_or(UNKNOWN)?;
        open_access(&self.keys.access, &sealed).ok_or(no_session(is_page(&sealed)))
    }

    pub fn user(&self, c: &Claims) -> Answer<&User> {
        self.concerns(c.uid);
        match self.engine().session(c, self.now) {
            Some(u) => Ok(u),
            None => self.here(c.uid).and(Err(no_session(c.device().is_none()))),
        }
    }

    pub fn may_grow(&self, uid: u128, more: usize, less: usize) -> Answer {
        let size = self.kept.get(&uid).map_or(0, |kept| kept.size);
        if more > less && size + more - less > self.limits.vault { Err(FULL) } else { Ok(()) }
    }

    pub fn act(&mut self, c: &Claims, op: Op) -> Answer<u64> {
        let (more, less) = match &op {
            Op::Put { id, blob, .. } => {
                let old = self.user(c)?.items.get(*id);
                (blob.len(), old.map_or(0, |old| cost(old.blob.len())))
            }
            Op::Profile { profile } => (profile.len(), 0),
            Op::AddPasskey { passkey, .. } => (passkey.info.len() + passkey.wrapped.len(), 0),
            Op::Answer { key: Some(key), .. } => (key.len(), 0),
            _ => (0, u64::MAX),
        };
        self.may_grow(c.uid, cost(more) as usize, less as usize)?;
        match self.serve(Req::Authed { claims: *c, op })? {
            Resp::Rev(rev) => Ok(rev),
            Resp::Done => Ok(0),
            Resp::Conflict => Err(STALE),
            Resp::Denied | Resp::Ended | Resp::Token(_) => self.user(c).and(Err(NEEDS_TOUCH)),
        }
    }

    pub fn signed_in(&mut self, dev: u128) {
        let now = self.now;
        // phones never open a socket
        self.arriving.retain(|_, at| now.abs_diff(*at) < ARRIVAL);
        self.arriving.insert(dev, now);
    }

    pub fn synced(&mut self, dev: u128) {
        if let Some(at) = self.arriving.get_mut(&dev) {
            *at = self.now;
        }
    }

    /// App syncs at sign-in, and again once its socket is answered. If they meet, extension (2026.11) may show no items.
    /// If second comes late, it may undo what user just did.
    pub fn arrives(&self, dev: u128) -> bool {
        self.arriving.get(&dev).is_some_and(|at| self.now.abs_diff(*at) < ARRIVAL)
    }

    /// Handshake is answered: later syncs are no sign-in.
    pub fn arrived(&mut self, dev: u128) {
        self.arriving.remove(&dev);
    }

    pub fn approved(&self, uid: u128, rq: u128) -> bool {
        self.peek(uid).and_then(|u| u.asks.get(rq)).is_some_and(|ask| ask.key.is_some())
    }

    /// Whether phones hear is decided now: later user may be out of memory.
    pub fn announce(&mut self, mut push: Push) {
        push.phones = self.phones.is_some() && account::concerns_phones(self, &push);
        self.news.push((self.engine().shown(push.uid), push));
    }

    /// Entry of this file is gone.
    pub fn erase(&mut self, file: Name) {
        self.erased.push((self.engine().shown(file.owner), file));
    }

    pub fn id() -> u128 {
        u128::from_be_bytes(random())
    }

    /// Id of what this request makes. App whose answer is lost sends its request again, often unasked: then it is
    /// there already. App seals each item with fresh randomness, so two items never have same bytes.
    pub fn named(c: &Claims, place: u128, sent: &[u8]) -> u128 {
        let hash = hash2(&[c.uid.to_be_bytes(), place.to_be_bytes()].concat(), sent);
        u128::from_be_bytes(*hash.first_chunk().expect("a hash has 32 bytes"))
    }
}

fn due<T>(all: &mut Vec<(Option<Shown>, T)>, engine: &Engine) -> Vec<T> {
    let due = all.extract_if(.., |(shown, _)| !shown.as_ref().is_some_and(|shown| engine.waits(shown)));
    due.map(|(_, what)| what).collect()
}
