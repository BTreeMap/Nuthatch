//! What the loop holds between requests, and how handlers reach the core.

use crate::hub::Push;
use crate::phone::Phones;
use crate::text;
use crate::webauthn::Site;
use nuthatch_core::crypto::{Key, random};
use nuthatch_core::engine::Engine;
use nuthatch_core::state::{Claims, Op, Req, Resp, User};
use nuthatch_core::token::{SEALED, open_access};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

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
    /// lookups the core does not need, rebuilt at start
    pub emails: HashMap<String, u128>,
    /// request to join, its account, its end
    pub asks: HashMap<u128, (u128, u64)>,
    pub pushes: Vec<Push>,
    /// owners and files whose contents are to go; without a file, all of the owner's
    pub erased: Vec<(u128, Option<u128>)>,
    /// devices that just signed in, and when each was last given something to open its vault with
    arriving: HashMap<u128, u64>,
    /// Whom the request at hand is about, once known. Answers show nothing of other users: that is proved.
    pub about: Option<u128>,
    /// number of the commit that new changes go into, and of the last one done
    pub batch: u64,
    pub saved: u64,
    /// users with changes not yet saved, and the commit that saves the last of them
    unsaved: HashMap<u128, u64>,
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
/// Milliseconds an app needs to take in its vault.
const ARRIVAL: u64 = 3000;

pub const NEEDS_TOUCH: Refusal =
    Refusal(403, "Sign in with your passkey again, then repeat this within two minutes.");

impl App {
    pub fn new(engine: Engine, secret: &[u8], site: Site) -> App {
        let emails = engine.state().users().iter().map(|(uid, u)| (Profile::of(u).email, *uid)).collect();
        App {
            engine: Some(engine),
            keys: Keys::new(secret),
            site,
            icons: None,
            phones: None,
            now: 0,
            emails,
            asks: HashMap::new(),
            pushes: Vec::new(),
            erased: Vec::new(),
            arriving: HashMap::new(),
            about: None,
            batch: 1,
            saved: 0,
            unsaved: HashMap::new(),
        }
    }

    pub fn engine(&self) -> &Engine {
        self.engine.as_ref().expect("no call is running")
    }

    /// Runs the core. If it could fail halfway the process would end: panics abort.
    pub fn with<T>(&mut self, f: impl FnOnce(Engine) -> (Engine, T)) -> T {
        let (engine, out) = f(self.engine.take().expect("no call is running"));
        self.engine = Some(engine);
        out
    }

    pub fn serve(&mut self, r: Req) -> Resp {
        let (now, uid, before) = (self.now, r.subject(), self.engine().unsaved());
        let resp = self.with(|e| e.serve(r, now));
        if self.engine().unsaved() > before {
            self.unsaved.insert(uid, self.batch);
        }
        resp
    }

    /// The commit after which nothing that shows this user can be undone. Without a user, that nothing at all can.
    pub fn settled(&self, about: Option<u128>) -> u64 {
        match about {
            _ if self.unsaved.is_empty() => 0,
            Some(uid) => self.unsaved.get(&uid).copied().unwrap_or(0),
            None if self.engine().unsaved() > 0 => self.batch,
            None => self.batch - 1,
        }
    }

    /// The commit under way is done.
    pub fn commit_done(&mut self) {
        self.saved = self.batch - 1;
        self.unsaved.retain(|_, batch| *batch > self.saved);
    }

    /// Claims of an access token this server made. Whether they still hold is for the core to say.
    pub fn claims(&self, token: &[u8]) -> Answer<Claims> {
        // apps read the first two parts of the token; the server only the last
        let sealed = token.rsplit(|b| *b == b'.').next().unwrap_or_default();
        text::unb64_exact::<SEALED>(sealed).and_then(|b| open_access(&self.keys.access, &b)).ok_or(SIGNED_OUT)
    }

    pub fn user(&self, c: &Claims) -> Answer<&User> {
        self.engine().state().session(c, self.now).ok_or(SIGNED_OUT)
    }

    /// One operation of a signed-in device.
    pub fn act(&mut self, c: &Claims, op: Op) -> Answer<u64> {
        match self.serve(Req::Authed { claims: *c, op }) {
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
        let (_, user) = self.engine().state().users().into_iter().find(|(id, _)| *id == uid)?;
        user.asks.get(rq)?.key.is_some().then_some(uid)
    }

    pub fn id() -> u128 {
        u128::from_be_bytes(random())
    }
}
