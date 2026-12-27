//! What server does, as mathematics. `state.rs` is proved equal to it.
//!
//! `decide` reads one user and answers, `alter` is only thing that changes one.

use vstd::prelude::*;

verus! {

broadcast use vstd::map::group_map_lemmas;

/// ms
pub const TOKEN_LIFE: u64 = 3_600_000;
/// account page: from passkey to end of session
pub const PAGE_LIFE: u64 = 900_000;
pub const TOUCH_LIFE: u64 = 120_000;
/// From challenge to its answer. New passkey can take two prompts.
pub const ANSWER_LIFE: u64 = 600_000;
pub const ASK_LIFE: u64 = 900_000;
pub const MAX_ASKS: usize = 16;
/// clocks, revisions, epochs stay below: adding to one cannot overflow
pub const LIMIT: u64 = 0x1000_0000_0000_0000;

pub struct Item {
    /// ms. Apps may cut it to seconds, so versions of an item never share a second
    pub rev: u64,
    pub blob: Seq<u8>,
}

pub struct Passkey {
    /// issue time of newest challenge it answered
    pub used: u64,
    pub public: Seq<u8>,
    pub info: Seq<u8>,
    /// vault key under this passkey, opaque
    pub wrapped: Seq<u8>,
}

pub struct Device {
    /// hash of its refresh secret
    pub secret: Seq<u8>,
    pub info: Seq<u8>,
}

/// Newest sign-in of a device. Ended one is kept: without it nobody can tell removed device from forgotten one.
#[allow(inconsistent_fields)]
pub enum Session {
    Live { device: Device },
    Ended { secret: Seq<u8> },
}

impl Session {
    pub open spec fn secret(self) -> Seq<u8> {
        match self {
            Session::Live { device } => device.secret,
            Session::Ended { secret } => secret,
        }
    }

    pub open spec fn ended(self) -> Session {
        Session::Ended { secret: self.secret() }
    }
}

/// Device asks to be let in.
pub struct Ask {
    pub dev: u128,
    /// hash of its access code
    pub code: Seq<u8>,
    pub until: u64,
    pub info: Seq<u8>,
    /// vault key sealed to that device by who approved
    pub key: Option<Seq<u8>>,
}

pub struct User {
    pub epoch: u64,
    pub rev: u64,
    pub profile: Seq<u8>,
    pub keys: Seq<u8>,
    pub passkeys: Map<u128, Passkey>,
    pub devices: Map<u128, Session>,
    pub items: Map<u128, Item>,
    pub asks: Map<u128, Ask>,
}

pub type State = Map<u128, User>;

/// Page is no device: nothing of it is stored. `touched`: when its passkey was used
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Client {
    App { dev: u128 },
    Page { touched: u64 },
}

/// access token's content
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Claims {
    pub uid: u128,
    pub epoch: u64,
    pub exp: u64,
    pub client: Client,
}

/// response whose signature, origin, rp id, user verification checked out
pub struct Asserted {
    pub uid: u128,
    pub cred: u128,
    pub public: Seq<u8>,
    pub issued: u64,
    /// its origin is account page, not an app
    pub page: bool,
}

#[allow(inconsistent_fields)]
pub enum Req {
    Join { uid: u128, until: u64, profile: Seq<u8>, keys: Seq<u8>, cred: u128, passkey: Passkey },
    Login { by: Asserted, dev: u128, device: Device },
    Refresh { uid: u128, dev: u128, secret: Seq<u8> },
    Knock { uid: u128, rq: u128, dev: u128, code: Seq<u8>, info: Seq<u8> },
    Enter { uid: u128, rq: u128, code: Seq<u8>, device: Device },
    Authed { claims: Claims, op: Op },
}

#[allow(inconsistent_fields)]
pub enum Op {
    /// `base`: revision that edit started from, none for new item. New item's id names request that made it
    Put { id: u128, base: Option<u64>, blob: Seq<u8> },
    Cut { id: u128 },
    Profile { profile: Seq<u8> },
    Answer { rq: u128, key: Option<Seq<u8>> },
    AddPasskey { cred: u128, passkey: Passkey },
    RemovePasskey { cred: u128 },
    DropDevice { dev: u128 },
    Rekey { keys: Seq<u8>, items: Map<u128, (u64, Seq<u8>)>, wrapped: Map<u128, Seq<u8>> },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Resp {
    Denied,
    /// This very session was ended, and that is on record. App deletes its vault on it.
    Ended,
    Conflict,
    Done,
    Token(Claims),
    Rev(u64),
}

/// change to one user; log holds these
#[allow(inconsistent_fields)]
pub enum Delta {
    Open { epoch: u64, rev: u64, profile: Seq<u8>, keys: Seq<u8> },
    Join { rev: u64, profile: Seq<u8>, keys: Seq<u8>, cred: u128, passkey: Passkey },
    Profile { rev: u64, profile: Seq<u8> },
    Put { rev: u64, id: u128, item: Item },
    Cut { rev: u64, id: u128 },
    Login { dev: u128, device: Device, cred: u128, used: u64 },
    /// sign-in on account page
    Touch { cred: u128, used: u64 },
    Enter { dev: u128, device: Device, rq: u128 },
    DropDevice { dev: u128 },
    AddPasskey { cred: u128, passkey: Passkey },
    RemovePasskey { cred: u128 },
    /// only read, never written: ends every session too
    DropPasskey { cred: u128 },
    Rekey { rev: u64, keys: Seq<u8> },
    Rewrap { cred: u128, wrapped: Seq<u8> },
    /// only read, never written
    Leave,
    Ask { rq: u128, ask: Ask, now: u64 },
    Answer { rq: u128, key: Option<Seq<u8>> },
}

pub enum Change {
    Keep,
    One(Delta),
    Rotate { rev: u64, keys: Seq<u8>, items: Map<u128, Item>, wrapped: Map<u128, Seq<u8>> },
}

pub open spec fn live(u: User, c: Claims, now: u64) -> bool {
    c.epoch == u.epoch && now < c.exp && match c.client {
        Client::App { dev } => u.devices.contains_key(dev) && u.devices[dev] is Live,
        Client::Page { .. } => true,
    }
}

pub open spec fn fresh(c: Claims, now: u64) -> bool {
    c.client is Page && now <= c.client->touched + TOUCH_LIFE
}

pub open spec fn tick(u: User, now: u64) -> u64 {
    if now > u.rev { now } else { (u.rev + 1) as u64 }
}

/// same version of one item
pub open spec fn same_second(a: u64, b: u64) -> bool {
    a / 1000 == b / 1000
}

/// `t`, or first moment of second after `old`
pub open spec fn beyond(old: u64, t: u64) -> u64 {
    let next = ((old / 1000 + 1) * 1000) as u64;
    if t > next { t } else { next }
}

pub open spec fn good(u: User, by: Asserted, now: u64) -> bool {
    &&& u.passkeys.contains_key(by.cred)
    &&& u.passkeys[by.cred].public == by.public
    &&& u.passkeys[by.cred].used < by.issued
    &&& by.issued <= now
    &&& now <= by.issued + ANSWER_LIFE
}

pub open spec fn admitted(u: User, rq: u128, code: Seq<u8>, now: u64) -> bool {
    &&& u.asks.contains_key(rq)
    &&& u.asks[rq].code == code
    &&& u.asks[rq].key is Some
    &&& now <= u.asks[rq].until
}

pub open spec fn dead(a: Ask, now: u64) -> bool {
    now > a.until
}

pub open spec fn room(asks: Map<u128, Ask>, now: u64) -> bool {
    asks.dom().len() < MAX_ASKS || exists|k: u128| #[trigger] asks.contains_key(k) && dead(asks[k], now)
}

pub open spec fn swept(asks: Map<u128, Ask>, now: u64) -> Map<u128, Ask> {
    asks.restrict(asks.dom().filter(|k: u128| !dead(asks[k], now)))
}

/// rotation covers exactly what is stored, at stored revisions
pub open spec fn complete(u: User, items: Map<u128, (u64, Seq<u8>)>, wrapped: Map<u128, Seq<u8>>) -> bool {
    &&& items.dom() == u.items.dom()
    &&& wrapped.dom() == u.passkeys.dom()
    &&& forall|i: u128| #[trigger] items.contains_key(i) ==> same_second(items[i].0, u.items[i].rev)
}

pub open spec fn life(client: Client) -> u64 {
    match client {
        Client::App { .. } => TOKEN_LIFE,
        Client::Page { .. } => PAGE_LIFE,
    }
}

pub open spec fn grant(uid: u128, u: User, now: u64, client: Client) -> Resp {
    Resp::Token(Claims { uid, epoch: u.epoch, exp: (now + life(client)) as u64, client })
}

pub open spec fn decide_op(u: User, c: Claims, op: Op, now: u64) -> (Change, Resp) {
    let t = tick(u, now);
    let deny = (Change::Keep, Resp::Denied);
    match op {
        Op::Put { id, base, blob } => {
            let old = u.items.contains_key(id);
            let current = if old { base is Some && same_second(base->0, u.items[id].rev) } else { base is None };
            // came before, only its answer was lost
            let again = old && (base is None || u.items[id].blob == blob);
            let t = if old { beyond(u.items[id].rev, t) } else { t };
            if !current && again {
                (Change::Keep, Resp::Rev(u.items[id].rev))
            } else if !current {
                (Change::Keep, Resp::Conflict)
            } else if old && u.items[id].rev >= LIMIT {
                deny
            } else {
                (Change::One(Delta::Put { rev: t, id, item: Item { rev: t, blob } }), Resp::Rev(t))
            }
        },
        Op::Cut { id } => (Change::One(Delta::Cut { rev: t, id }), Resp::Rev(t)),
        Op::Profile { profile } => (Change::One(Delta::Profile { rev: t, profile }), Resp::Rev(t)),
        Op::Answer { rq, key } => if u.asks.contains_key(rq) && u.asks[rq].key is None && !dead(u.asks[rq], now) {
            (Change::One(Delta::Answer { rq, key }), Resp::Done)
        } else {
            deny
        },
        Op::AddPasskey { cred, passkey } => if fresh(c, now) && !u.passkeys.contains_key(cred) {
            (Change::One(Delta::AddPasskey { cred, passkey }), Resp::Done)
        } else {
            deny
        },
        Op::RemovePasskey { cred } => if fresh(c, now) && u.passkeys.contains_key(cred) && u.passkeys.dom().len() > 1 {
            (Change::One(Delta::RemovePasskey { cred }), Resp::Done)
        } else {
            deny
        },
        Op::DropDevice { dev } => (Change::One(Delta::DropDevice { dev }), Resp::Done),
        Op::Rekey { keys, items, wrapped } => if !fresh(c, now) {
            deny
        } else if !complete(u, items, wrapped) {
            (Change::Keep, Resp::Conflict)
        } else {
            let t = beyond(u.rev, t);
            (
                Change::Rotate {
                    rev: t,
                    keys,
                    items: items.map_values(|v: (u64, Seq<u8>)| Item { rev: t, blob: v.1 }),
                    wrapped,
                },
                Resp::Rev(t),
            )
        },
    }
}

pub open spec fn decide(u: Option<User>, r: Req, now: u64) -> (Change, Resp) {
    let deny = (Change::Keep, Resp::Denied);
    if now >= LIMIT {
        deny
    } else {
        match u {
            None => match r {
                Req::Join { until, profile, keys, cred, passkey, .. } => if now < until {
                    (Change::One(Delta::Join { rev: now, profile, keys, cred, passkey }), Resp::Done)
                } else {
                    deny
                },
                _ => deny,
            },
            Some(u) => if u.rev >= LIMIT || u.epoch >= LIMIT {
                deny
            } else {
                match r {
                    Req::Join { .. } => deny,
                    Req::Login { by, dev, device } => if !good(u, by, now) {
                        deny
                    } else if by.page {
                        (
                            Change::One(Delta::Touch { cred: by.cred, used: by.issued }),
                            grant(by.uid, u, now, Client::Page { touched: now }),
                        )
                    } else {
                        (
                            Change::One(Delta::Login { dev, device, cred: by.cred, used: by.issued }),
                            grant(by.uid, u, now, Client::App { dev }),
                        )
                    },
                    Req::Refresh { uid, dev, secret } => if !u.devices.contains_key(dev) || u.devices[dev].secret()
                        != secret {
                        deny
                    } else if u.devices[dev] is Live {
                        (Change::Keep, grant(uid, u, now, Client::App { dev }))
                    } else {
                        (Change::Keep, Resp::Ended)
                    },
                    Req::Knock { rq, dev, code, info, .. } => if u.asks.contains_key(rq) || !room(u.asks, now) {
                        deny
                    } else {
                        let ask = Ask { dev, code, until: (now + ASK_LIFE) as u64, info, key: None };
                        (Change::One(Delta::Ask { rq, ask, now }), Resp::Done)
                    },
                    Req::Enter { uid, rq, code, device } => if admitted(u, rq, code, now) {
                        let dev = u.asks[rq].dev;
                        (Change::One(Delta::Enter { dev, device, rq }), grant(uid, u, now, Client::App { dev }))
                    } else {
                        deny
                    },
                    Req::Authed { claims, op } => if live(u, claims, now) {
                        decide_op(u, claims, op, now)
                    } else {
                        deny
                    },
                }
            },
        }
    }
}

pub open spec fn alter(u: Option<User>, d: Delta) -> Option<User> {
    match u {
        None => match d {
            Delta::Open { epoch, rev, profile, keys } => Some(
                User {
                    epoch,
                    rev,
                    profile,
                    keys,
                    passkeys: Map::empty(),
                    devices: Map::empty(),
                    items: Map::empty(),
                    asks: Map::empty(),
                },
            ),
            Delta::Join { rev, profile, keys, cred, passkey } => Some(
                User {
                    epoch: 0,
                    rev,
                    profile,
                    keys,
                    passkeys: Map::empty().insert(cred, passkey),
                    devices: Map::empty(),
                    items: Map::empty(),
                    asks: Map::empty(),
                },
            ),
            _ => None,
        },
        Some(u) => match d {
            Delta::Open { .. } | Delta::Join { .. } => Some(u),
            Delta::Leave => None,
            Delta::Profile { rev, profile } => Some(User { rev, profile, ..u }),
            Delta::Put { rev, id, item } => Some(User { rev, items: u.items.insert(id, item), ..u }),
            Delta::Cut { rev, id } => Some(User { rev, items: u.items.remove(id), ..u }),
            Delta::Login { dev, device, cred, used } => Some(
                User {
                    devices: u.devices.insert(dev, Session::Live { device }),
                    passkeys: if u.passkeys.contains_key(cred) {
                        u.passkeys.insert(cred, Passkey { used, ..u.passkeys[cred] })
                    } else {
                        u.passkeys
                    },
                    ..u
                },
            ),
            Delta::Touch { cred, used } => if u.passkeys.contains_key(cred) {
                Some(User { passkeys: u.passkeys.insert(cred, Passkey { used, ..u.passkeys[cred] }), ..u })
            } else {
                Some(u)
            },
            Delta::Enter { dev, device, rq } => Some(
                User { devices: u.devices.insert(dev, Session::Live { device }), asks: u.asks.remove(rq), ..u },
            ),
            Delta::DropDevice { dev } => if u.devices.contains_key(dev) {
                Some(User { devices: u.devices.insert(dev, u.devices[dev].ended()), ..u })
            } else {
                Some(u)
            },
            Delta::AddPasskey { cred, passkey } => Some(User { passkeys: u.passkeys.insert(cred, passkey), ..u }),
            Delta::RemovePasskey { cred } => Some(User { passkeys: u.passkeys.remove(cred), ..u }),
            Delta::DropPasskey { cred } => Some(ended(User { passkeys: u.passkeys.remove(cred), ..u })),
            Delta::Rekey { rev, keys } => Some(ended(User { rev, keys, ..u })),
            Delta::Rewrap { cred, wrapped } => if u.passkeys.contains_key(cred) {
                Some(User { passkeys: u.passkeys.insert(cred, Passkey { wrapped, ..u.passkeys[cred] }), ..u })
            } else {
                Some(u)
            },
            Delta::Ask { rq, ask, now } => Some(User { asks: swept(u.asks, now).insert(rq, ask), ..u }),
            Delta::Answer { rq, key } => if key is None {
                Some(User { asks: u.asks.remove(rq), ..u })
            } else if u.asks.contains_key(rq) {
                Some(User { asks: u.asks.insert(rq, Ask { key, ..u.asks[rq] }), ..u })
            } else {
                Some(u)
            },
        },
    }
}

/// every session over
pub open spec fn ended(u: User) -> User {
    User {
        epoch: if u.epoch < LIMIT { (u.epoch + 1) as u64 } else { u.epoch },
        devices: u.devices.map_values(|s: Session| s.ended()),
        asks: Map::empty(),
        ..u
    }
}

pub open spec fn rewrapped(u: User, wrapped: Map<u128, Seq<u8>>) -> Map<u128, Passkey> {
    Map::new(wrapped.dom(), |c: u128| Passkey { wrapped: wrapped[c], ..u.passkeys[c] })
}

pub open spec fn effect(u: Option<User>, c: Change) -> Option<User> {
    match c {
        Change::Keep => u,
        Change::One(d) => alter(u, d),
        Change::Rotate { rev, keys, items, wrapped } => match u {
            None => None,
            Some(u) => Some(ended(User { rev, keys, items, passkeys: rewrapped(u, wrapped), ..u })),
        },
    }
}

pub open spec fn subject(r: Req) -> u128 {
    match r {
        Req::Join { uid, .. } => uid,
        Req::Login { by, .. } => by.uid,
        Req::Refresh { uid, .. } => uid,
        Req::Knock { uid, .. } => uid,
        Req::Enter { uid, .. } => uid,
        Req::Authed { claims, .. } => claims.uid,
    }
}

pub open spec fn set(s: State, x: u128, u: Option<User>) -> State {
    match u {
        Some(u) => s.insert(x, u),
        None => s.remove(x),
    }
}

pub open spec fn step(s: State, r: Req, now: u64) -> (State, Resp) {
    let x = subject(r);
    let (c, resp) = decide(s.get(x), r, now);
    (set(s, x, effect(s.get(x), c)), resp)
}

pub open spec fn fold(u: Option<User>, ds: Seq<Delta>) -> Option<User>
    decreases ds.len(),
{
    if ds.len() == 0 {
        u
    } else {
        alter(fold(u, ds.drop_last()), ds.last())
    }
}

}
