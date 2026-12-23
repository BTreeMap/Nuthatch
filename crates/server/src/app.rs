//! What the loop holds between requests, and how handlers reach the core.

use crate::account;
use crate::hub::Push;
use crate::memory::{self, VAULT};
use crate::phone::Phones;
use crate::reader::Who;
use crate::text;
use crate::webauthn::Site;
use nuthatch_core::crypto::{Key, random};
use nuthatch_core::engine::{Engine, Sealed};
use nuthatch_core::state::{Claims, Op, Req, Resp, State, User, cost};
use nuthatch_core::token::{SEALED, open_access};
use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet};

pub struct App {
    /// `None` only while a call into it runs
    engine: Option<Engine>,
    pub keys: Keys,
    pub site: Site,
    /// address of the server that has pictures of websites
    pub icons: Option<String>,
    pub phones: Option<Phones>,
    /// milliseconds, read once per turn of the loop
    pub now: u64,
    /// there is no session with the database
    pub cut_off: bool,
    pub pushes: Vec<Push>,
    /// owners and files whose contents are to go; without a file, all of the owner's
    pub erased: Vec<(u128, Option<u128>)>,
    /// devices that just signed in, and when each was last given something to open its vault with
    arriving: HashMap<u128, u64>,

    /// everyone the engine knows
    kept: BTreeMap<u128, Kept>,
    /// addresses of those
    emails: HashMap<String, u128>,
    /// bytes of memory they take
    pub weight: usize,
    /// users whose rows cannot be read
    broken: HashSet<u128>,
    /// Looked up in the database just now, and who that is.
    pub looked: HashMap<Who, Option<u128>>,

    /// Whom the request at hand is about. Answers show nothing of other users: that is proved.
    about: Cell<Option<u128>>,
    /// what the request at hand needs before it can run
    need: Cell<Option<Need>>,
    /// bytes of memory the request at hand may take
    pub room: usize,

    /// users with changes for the next save
    changed: HashSet<u128>,
    /// users in the save under way
    saving: HashMap<u128, Saving>,
    /// users whose last save may have failed, and what it was; without one, it surely has
    doubtful: HashMap<u128, Option<Saving>>,
}

/// A user in memory.
struct Kept {
    email: Option<String>,
    /// bytes of memory
    size: usize,
    weight: usize,
    /// milliseconds: when a request last was about the user
    used: u64,
}

pub enum Need {
    /// someone who is not in memory
    Who(Who),
    /// So many bytes of memory. This user stays: the request is about them.
    Room(usize, Option<u128>),
    /// this user's rows folded
    Fold(u128),
}

/// One user's part in a save.
pub struct Saving {
    pub version: u64,
    /// how the user's newest row begins if it is saved
    pub tip: Vec<u8>,
    /// the user has left
    gone: bool,
}

/// What an answer shows: this user as of this version.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Shown {
    pub uid: u128,
    pub version: u64,
}

/// One key per kind of statement.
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

/// `User::profile` in the core.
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

/// Refused, with the status and the words the app shows.
pub struct Refusal(pub u16, pub &'static str);

pub type Answer<T = ()> = Result<T, Refusal>;

pub const NOT_FOUND: Refusal = Refusal(404, "The server could not find this. Sync and try again.");
pub const UNREADABLE: Refusal =
    Refusal(400, "The server could not read this request. It may not support this version of the app.");
pub const SIGNED_OUT: Refusal = Refusal(401, "You are signed out. Sign in again.");
pub const STALE: Refusal = Refusal(400, "Another device changed this item. Sync and try again.");
/// For a request that waited too long for its user.
const AWAY: Refusal = Refusal(503, "The server cannot reach its database. Try again later.");
/// The same while there is a database, and for one that waited too long for memory.
const BUSY: Refusal = Refusal(503, "The server has too much to do. Try again in a minute.");
const FULL: Refusal =
    Refusal(400, "This vault is full. Delete items that you no longer need, then try again.");
const BROKEN: Refusal =
    Refusal(500, "The server cannot read the data of this account. Ask the person who runs it for help.");

/// Milliseconds an app needs to take in its vault.
const ARRIVAL: u64 = 3000;

pub const NEEDS_TOUCH: Refusal =
    Refusal(403, "Sign in with your passkey again, then repeat this within two minutes.");

impl App {
    pub fn new(secret: &[u8], site: Site) -> App {
        App {
            engine: Some(Engine::new()),
            keys: Keys::new(secret),
            site,
            icons: None,
            phones: None,
            now: 0,
            cut_off: false,
            pushes: Vec::new(),
            erased: Vec::new(),
            arriving: HashMap::new(),
            kept: BTreeMap::new(),
            emails: HashMap::new(),
            weight: 0,
            broken: HashSet::new(),
            looked: HashMap::new(),
            about: Cell::new(None),
            need: Cell::new(None),
            room: 0,
            changed: HashSet::new(),
            saving: HashMap::new(),
            doubtful: HashMap::new(),
        }
    }

    fn engine(&self) -> &Engine {
        self.engine.as_ref().expect("no call is running")
    }

    /// Runs the core. If it could fail halfway the process would end: panics abort.
    fn with<T>(&mut self, f: impl FnOnce(Engine) -> (Engine, T)) -> T {
        let (engine, out) = f(self.engine.take().expect("no call is running"));
        self.engine = Some(engine);
        out
    }

    // Who is in memory

    /// A new request.
    pub fn begin(&self) {
        self.about.set(None);
        self.need.set(None);
    }

    /// The answer shows something of this user.
    pub fn concerns(&self, uid: u128) {
        self.about.set(Some(uid));
    }

    /// Ends a request: its user was of use just now.
    pub fn end(&mut self) {
        if let Some(kept) = self.about.get().and_then(|uid| self.kept.get_mut(&uid)) {
            kept.used = self.now;
        }
    }

    /// What the request needs. A handler passes a refusal on before it has done anything, so the loop can run the
    /// request again once there is what it needs.
    pub fn need(&self) -> Option<Need> {
        self.need.take()
    }

    fn lacks<T>(&self, need: Need) -> Answer<T> {
        self.need.set(Some(need));
        Err(if self.cut_off { AWAY } else { BUSY })
    }

    /// The way to every user, for a request.
    pub fn here(&self, uid: u128) -> Answer<&State> {
        self.concerns(uid);
        match self.engine().at(uid) {
            Some(users) => Ok(users),
            None if self.broken.contains(&uid) => Err(BROKEN),
            None => self.lacks(Need::Who(Who::Id(uid))),
        }
    }

    /// Whose the address is.
    pub fn owner(&self, email: &str) -> Answer<Option<u128>> {
        self.owner_or(email, || Who::Address(email.to_owned()))
    }

    /// The same for someone who joins as `uid`: if nobody else has the address, that id is in memory too.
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

    /// Whose vault this request to join is for: its id begins like theirs.
    pub fn asked(&self, rq: u128) -> Answer<Option<u128>> {
        let mut all = self.kept.range(rq >> 64 << 64..=rq | u128::from(u64::MAX)).map(|(uid, _)| *uid);
        if let Some(uid) = all.find(|uid| self.peek(*uid).is_some()) {
            return Ok(Some(uid));
        }
        let who = Who::Start((rq >> 64) as u64);
        match self.looked.get(&who) {
            Some(found) => Ok(*found),
            None => self.lacks(Need::Who(who)),
        }
    }

    /// An id for a request to join this user's devices, see `asked`. Nobody guesses the rest.
    pub fn ask_id(uid: u128) -> u128 {
        uid >> 64 << 64 | u128::from(u64::from_be_bytes(random()))
    }

    /// Whether the request may take so many bytes of memory.
    pub fn allow(&self, bytes: usize) -> Answer {
        if bytes <= self.room {
            return Ok(());
        }
        self.lacks(Need::Room(bytes, self.about.get()))
    }

    /// Whether the request may change something.
    pub fn may_change(&self, uid: u128) -> Answer {
        if self.is_piled(uid) { self.lacks(Need::Fold(uid)) } else { Ok(()) }
    }

    /// A user, if in memory, for what is not a request.
    pub fn peek(&self, uid: u128) -> Option<&User> {
        self.engine().at(uid)?.user(uid)
    }

    pub fn is_here(&self, uid: u128) -> bool {
        self.engine().at(uid).is_some()
    }

    /// To be read before a request about it can be answered.
    pub fn is_away(&self, uid: u128) -> bool {
        !self.is_here(uid) && !self.broken.contains(&uid)
    }

    pub fn is_empty(&self) -> bool {
        self.kept.is_empty()
    }

    /// Takes in a user whom the reader has opened. Whoever is here already may have changes that no row has, and
    /// stays.
    pub fn adopt(&mut self, uid: u128, other: Engine) {
        if self.is_here(uid) {
            return;
        }
        self.with(|e| (e.adopt(uid, other), ()));
        self.kept.insert(uid, Kept { email: None, size: 0, weight: 0, used: self.now });
        self.index(uid);
        self.weigh(uid);
    }

    pub fn shut(&mut self, uid: u128) {
        self.broken.insert(uid);
    }

    /// Finds a user by address from now on.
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

    pub fn drop(&mut self, uid: u128) {
        self.changed.remove(&uid);
        self.with(|e| (e.drop(uid), ()));
        if let Some(kept) = self.kept.remove(&uid) {
            self.weight -= kept.weight;
            kept.email.map(|email| self.emails.remove(&email));
        }
    }

    /// Nothing of the user is only here.
    fn is_saved(&self, uid: u128) -> bool {
        !self.changed.contains(&uid) && !self.saving.contains_key(&uid)
    }

    /// Whom the server could do without, longest unused first, with their weight.
    fn idle(&self) -> Vec<(u64, u128, usize)> {
        let saved = self.kept.iter().filter(|(uid, _)| self.is_saved(**uid));
        let mut idle: Vec<_> = saved.map(|(uid, kept)| (kept.used, *uid, kept.weight)).collect();
        idle.sort_unstable();
        idle
    }

    /// Drops users, longest unused first, until `most` bytes are free. False: not even `least` can be, and nobody is
    /// dropped.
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

    /// Drops who was not used since then.
    pub fn drop_unused(&mut self, since: u64) {
        for (used, uid, _) in self.idle() {
            if used < since {
                self.drop(uid);
            }
        }
    }

    /// Drops half of those the server could do without. No answer may change.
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

    /// Forgets all users. Those with changes are in doubt.
    pub fn empty(&mut self) {
        for uid in self.changed.drain() {
            self.doubtful.insert(uid, None);
        }
        // what was being saved may be: that decides
        self.doubtful.extend(self.saving.drain().map(|(uid, saving)| (uid, Some(saving))));
        self.engine = Some(Engine::new());
        self.kept.clear();
        self.emails.clear();
        self.weight = 0;
        self.broken.clear();
    }

    // What is saved

    pub fn serve(&mut self, r: Req) -> Answer<Resp> {
        let (now, uid) = (self.now, r.subject());
        self.concerns(uid);
        let Some((resp, changed)) = self.with(|e| e.serve(r, now)) else {
            return self.here(uid).and(Err(BUSY));
        };
        if changed {
            self.changed.insert(uid);
            self.weigh(uid);
        }
        Ok(resp)
    }

    /// Everything that waits to be saved, and the address of whoever joins. The rows of a user who leaves all go, so
    /// that waits while they are being folded.
    pub fn seal(&mut self, folding: Option<u128>) -> Vec<(u128, Sealed, Option<String>)> {
        let mut all = Vec::with_capacity(self.changed.len());
        for uid in std::mem::take(&mut self.changed) {
            if Some(uid) == folding && self.peek(uid).is_none() {
                self.changed.insert(uid);
                continue;
            }
            let Some(sealed) = self.with(|e| e.seal(uid)) else { continue };
            self.weigh(uid);
            let newest = sealed.whole.as_ref().unwrap_or(&sealed.row);
            let (version, tip) = (newest.version, newest.head.clone());
            self.saving.insert(uid, Saving { version, tip, gone: sealed.before && !sealed.after });
            let joins = !sealed.before && sealed.after;
            let email = self.kept.get(&uid).and_then(|kept| kept.email.clone()).filter(|_| joins);
            all.push((uid, sealed, email));
        }
        all
    }

    /// The save under way is done, but for these users, who are in doubt now. Returns the others.
    pub fn saved(&mut self, but: &[u128]) -> Vec<u128> {
        let (doubtful, saved): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.saving).into_iter().partition(|(uid, _)| but.contains(uid));
        for (uid, _) in saved.iter().filter(|(_, saving)| saving.gone) {
            // the address is free again
            let email = self.kept.get_mut(uid).and_then(|kept| kept.email.take());
            email.map(|email| self.emails.remove(&email));
        }
        for (uid, saving) in doubtful {
            self.drop(uid);
            self.doubtful.insert(uid, Some(saving));
        }
        saved.into_iter().map(|(uid, _)| uid).collect()
    }

    /// Everyone in the save under way.
    pub fn in_save(&self) -> Vec<u128> {
        self.saving.keys().copied().collect()
    }

    pub fn doubtful(&self) -> Vec<u128> {
        self.doubtful.keys().copied().collect()
    }

    pub fn is_doubtful(&self, uid: u128) -> bool {
        self.doubtful.contains_key(&uid)
    }

    /// The version up to which this user's changes are saved, now that the rows are read again. None: there was no
    /// doubt.
    pub fn settle(&mut self, uid: u128) -> Option<u64> {
        let saving = self.doubtful.remove(&uid)?;
        let saved = saving.filter(|saving| saving.tip == self.engine().tip(uid));
        Some(saved.map_or(0, |saving| saving.version))
    }

    /// The user's rows are worth folding.
    pub fn is_grown(&self, uid: u128) -> bool {
        let (base, grown) = self.stored(uid);
        memory::is_grown(base, grown)
    }

    /// The user has so many rows that they have to be folded before there are more.
    pub fn is_piled(&self, uid: u128) -> bool {
        self.stored(uid).1 + self.engine().waiting(uid) as u64 > memory::BACKLOG
    }

    /// All of the user's rows are saved.
    pub fn is_quiet(&self, uid: u128) -> bool {
        !self.saving.contains_key(&uid)
    }

    /// Bytes of the user's first row, and of the others.
    pub fn stored(&self, uid: u128) -> (u64, u64) {
        self.engine().stored(uid)
    }

    /// The version of the user's newest row, and how that begins.
    pub fn newest(&self, uid: u128) -> (u64, Vec<u8>) {
        (self.engine().version(uid), self.engine().tip(uid).to_vec())
    }

    /// One row of `base` bytes took the place of all, but for what was added since.
    pub fn folded(&mut self, uid: u128, base: u64, grown: u64) {
        self.with(|e| (e.folded(uid, base, grown), ()));
    }

    /// Known not to exist: not worth the memory.
    pub fn is_nobody(&self, uid: u128) -> bool {
        self.engine().version(uid) == 0 && self.is_saved(uid)
    }

    pub fn has_changes(&self) -> bool {
        !self.changed.is_empty()
    }

    /// What the answer at hand shows, unless all of it is saved.
    pub fn shown(&self) -> Option<Shown> {
        self.unsaved(self.about.get()?)
    }

    /// This user's newest version, unless it is saved.
    pub fn unsaved(&self, uid: u128) -> Option<Shown> {
        let version = if self.changed.contains(&uid) {
            self.engine().version(uid) + 1
        } else {
            self.saving.get(&uid)?.version
        };
        Some(Shown { uid, version })
    }

    /// Not saved yet. All that was saved is, of a user who left memory without doubt.
    pub fn waits(&self, shown: Shown) -> bool {
        if !self.is_here(shown.uid) {
            return self.is_doubtful(shown.uid);
        }
        let newest = self.engine().version(shown.uid);
        shown.version > newest || shown.version == newest && self.saving.contains_key(&shown.uid)
    }

    /// Claims of an access token this server made. Whether they still hold is for the core to say.
    pub fn claims(&self, token: &[u8]) -> Answer<Claims> {
        // apps read the first two parts of the token; the server only the last
        let sealed = token.rsplit(|b| *b == b'.').next().unwrap_or_default();
        text::unb64_exact::<SEALED>(sealed).and_then(|b| open_access(&self.keys.access, &b)).ok_or(SIGNED_OUT)
    }

    pub fn user(&self, c: &Claims) -> Answer<&User> {
        self.concerns(c.uid);
        match self.engine().session(c, self.now) {
            Some(u) => Ok(u),
            None => self.here(c.uid).and(Err(SIGNED_OUT)),
        }
    }

    /// Whether the vault may grow by so many bytes once so many are gone.
    pub fn may_grow(&self, uid: u128, more: usize, less: usize) -> Answer {
        let size = self.kept.get(&uid).map_or(0, |kept| kept.size);
        if more > less && size + more - less > VAULT { Err(FULL) } else { Ok(()) }
    }

    /// One operation of a signed-in device.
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
            Resp::Denied if self.user(c).is_err() => Err(SIGNED_OUT),
            Resp::Denied | Resp::Token(_) => Err(NEEDS_TOUCH),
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

    /// An app that signs in asks for its vault, and asks again once its socket is answered. If the two meet, the
    /// extension (2026.11) may show no items. If the second is late, it may take back what the user did meanwhile.
    pub fn arrives(&self, dev: u128) -> bool {
        self.arriving.get(&dev).is_some_and(|at| self.now.abs_diff(*at) < ARRIVAL)
    }

    /// Whether this request to join was approved.
    pub fn approved(&self, uid: u128, rq: u128) -> bool {
        self.peek(uid).and_then(|u| u.asks.get(rq)).is_some_and(|ask| ask.key.is_some())
    }

    /// News for the user's devices, once it is saved. Whether a phone is to hear of it shows only now: later the user
    /// may be out of memory.
    pub fn announce(&mut self, mut push: Push) {
        push.phones = self.phones.is_some() && account::concerns_phones(self, &push);
        self.pushes.push(push);
    }

    pub fn id() -> u128 {
        u128::from_be_bytes(random())
    }
}
