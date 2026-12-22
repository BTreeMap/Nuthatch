//! What the loop holds between requests, and how handlers reach the core.

use crate::db::{self, Contents, Rows};
use crate::hub::Push;
use crate::phone::Phones;
use crate::text;
use crate::webauthn::Site;
use nuthatch_core::crypto::{Key, random};
use nuthatch_core::engine::{Engine, Sealed};
use nuthatch_core::state::{Claims, Op, Req, Resp, State, User};
use nuthatch_core::token::{SEALED, open_access};
use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::collections::{HashMap, HashSet};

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
    /// whose an address is
    pub emails: HashMap<String, u128>,
    /// request to join, its account, its end
    pub asks: HashMap<u128, (u128, u64)>,
    pub pushes: Vec<Push>,
    /// owners and files whose contents are to go; without a file, all of the owner's
    pub erased: Vec<(u128, Option<u128>)>,
    /// devices that just signed in, and when each was last given something to open its vault with
    arriving: HashMap<u128, u64>,
    /// Whom the request at hand is about. Answers show nothing of other users: that is proved.
    about: Cell<Option<u128>>,
    /// the request at hand needs a user who is not in memory
    absent: Cell<bool>,
    /// users whose rows cannot be read
    broken: HashSet<u128>,
    /// users with changes for the next save
    changed: HashSet<u128>,
    /// users in the save under way
    saving: HashMap<u128, Saving>,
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
pub const AWAY: Refusal = Refusal(503, "The server cannot reach its database. Try again later.");
const BROKEN: Refusal =
    Refusal(500, "The server cannot read the data of this account. Ask the person who runs it for help.");

/// Milliseconds an app needs to take in its vault.
const ARRIVAL: u64 = 3000;

pub const NEEDS_TOUCH: Refusal =
    Refusal(403, "Sign in with your passkey again, then repeat this within two minutes.");

impl App {
    pub fn new(contents: Contents, secret: &[u8], site: Site) -> App {
        let mut app = App {
            engine: None,
            keys: Keys::new(secret),
            site,
            icons: None,
            phones: None,
            now: 0,
            emails: HashMap::new(),
            asks: HashMap::new(),
            pushes: Vec::new(),
            erased: Vec::new(),
            arriving: HashMap::new(),
            about: Cell::new(None),
            absent: Cell::new(false),
            broken: HashSet::new(),
            changed: HashSet::new(),
            saving: HashMap::new(),
        };
        app.fill(contents);
        app
    }

    /// Takes in what a new session found.
    pub fn fill(&mut self, contents: Contents) {
        self.engine = Some(contents.engine);
        self.emails = contents.emails;
        self.broken = contents.broken.into_iter().collect();
        self.asks.clear();
        contents.owners.into_iter().for_each(|uid| self.index(uid));
    }

    /// Finds a user's requests to join by their ids.
    fn index(&mut self, uid: u128) {
        let asks =
            self.peek(uid).map(|u| u.asks.pairs().iter().map(|(rq, a)| (*rq, a.until)).collect::<Vec<_>>());
        self.asks.extend(asks.unwrap_or_default().into_iter().map(|(rq, until)| (rq, (uid, until))));
    }

    /// Forgets all users, and returns those with changes that may not be saved.
    pub fn empty(&mut self) -> Vec<(u128, Option<Saving>)> {
        self.engine = Some(Engine::new());
        let mut doubtful: Vec<_> = self.saving.drain().map(|(uid, saving)| (uid, Some(saving))).collect();
        for uid in self.changed.drain() {
            if doubtful.iter().all(|(other, _)| *other != uid) {
                doubtful.push((uid, None));
            }
        }
        doubtful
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
        self.absent.set(false);
    }

    /// The answer shows something of this user.
    pub fn concerns(&self, uid: u128) {
        self.about.set(Some(uid));
    }

    /// The user the request needs and who is not in memory.
    pub fn missing(&self) -> Option<u128> {
        self.about.get().filter(|_| self.absent.get())
    }

    /// The way to every user, for a request. A handler passes the refusal on before it has done anything: the loop
    /// runs the request again once the user is there.
    pub fn here(&self, uid: u128) -> Answer<&State> {
        self.concerns(uid);
        self.engine().at(uid).ok_or_else(|| self.away(uid))
    }

    fn away(&self, uid: u128) -> Refusal {
        if self.broken.contains(&uid) {
            return BROKEN;
        }
        self.absent.set(true);
        AWAY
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

    /// Takes a user into memory again. True if these rows are what was being saved.
    pub fn enter(&mut self, uid: u128, rows: &Rows, doubt: Option<&Saving>) -> bool {
        if !self.with(|e| db::enter(e, uid, rows)) {
            self.broken.insert(uid);
            return false;
        }
        self.index(uid);
        self.is_saved(uid, doubt)
    }

    pub fn is_saved(&self, uid: u128, doubt: Option<&Saving>) -> bool {
        doubt.is_some_and(|saving| saving.tip == self.engine().tip(uid))
    }

    pub fn drop(&mut self, uid: u128) {
        self.changed.remove(&uid);
        self.with(|e| (e.drop(uid), ()));
    }

    /// Known not to exist: not worth the memory.
    pub fn is_nobody(&self, uid: u128) -> bool {
        self.engine().version(uid) == 0 && !self.changed.contains(&uid)
    }

    // What is saved

    pub fn serve(&mut self, r: Req) -> Answer<Resp> {
        let (now, uid) = (self.now, r.subject());
        self.concerns(uid);
        match self.with(|e| e.serve(r, now)) {
            Some((resp, changed)) => {
                if changed {
                    self.changed.insert(uid);
                }
                Ok(resp)
            }
            None => Err(self.away(uid)),
        }
    }

    /// Everything that waits to be saved, and the address of whoever joins.
    pub fn seal(&mut self) -> Vec<(u128, Sealed, Option<String>)> {
        let mut all = Vec::with_capacity(self.changed.len());
        for uid in std::mem::take(&mut self.changed) {
            let Some(sealed) = self.with(|e| e.seal(uid)) else { continue };
            let newest = sealed.whole.as_ref().unwrap_or(&sealed.row);
            let (version, tip) = (newest.version, newest.head.clone());
            self.saving.insert(uid, Saving { version, tip, gone: sealed.before && !sealed.after });
            let joins = !sealed.before && sealed.after;
            let user = if joins { self.peek(uid) } else { None };
            let email = user.map(|u| Profile::of(u).email);
            all.push((uid, sealed, email));
        }
        all
    }

    /// The save under way is done, but for these users. They leave memory, and are returned.
    pub fn saved(&mut self, but: &[u128]) -> Vec<(u128, Saving)> {
        let (doubtful, saved): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.saving).into_iter().partition(|(uid, _)| but.contains(uid));
        for (uid, _) in saved.iter().filter(|(_, saving)| saving.gone) {
            self.emails.retain(|_, owner| owner != uid);
        }
        doubtful.iter().for_each(|(uid, _)| self.drop(*uid));
        doubtful
    }

    /// Everyone in the save under way.
    pub fn in_save(&self) -> Vec<u128> {
        self.saving.keys().copied().collect()
    }

    /// Whose the address is, after a save that failed.
    pub fn readdress(&mut self, uid: u128) {
        if self.broken.contains(&uid) {
            return;
        }
        self.emails.retain(|_, owner| *owner != uid);
        if let Some(email) = self.peek(uid).map(|u| Profile::of(u).email) {
            self.emails.insert(email, uid);
        }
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

    /// Not saved yet. A user who is not in memory has version zero, so that all waits.
    pub fn waits(&self, shown: Shown) -> bool {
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

    /// One operation of a signed-in device.
    pub fn act(&mut self, c: &Claims, op: Op) -> Answer<u64> {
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

    /// Whose vault a waiting device was let into by this request.
    pub fn approved(&self, rq: u128) -> Option<u128> {
        let (uid, _) = *self.asks.get(&rq)?;
        self.peek(uid)?.asks.get(rq)?.key.is_some().then_some(uid)
    }

    pub fn id() -> u128 {
        u128::from_be_bytes(random())
    }
}
