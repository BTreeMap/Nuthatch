//! What the server does, as mathematics. `state.rs` is proved equal to it.
//!
//! `decide` reads one user and answers; `alter` is the only thing that changes one.

use vstd::prelude::*;

verus! {

broadcast use vstd::map::group_map_lemmas;

/// milliseconds
pub const TOKEN_LIFE: u64 = 3_600_000;
pub const TOUCH_LIFE: u64 = 120_000;
pub const ASK_LIFE: u64 = 900_000;
pub const MAX_ASKS: usize = 16;
/// clocks, revisions and epochs stay below, so adding to one cannot overflow
pub const LIMIT: u64 = 0x1000_0000_0000_0000;

pub struct Item {
    /// milliseconds. Apps may send it back cut to seconds, so an item's versions never share a second
    pub rev: u64,
    pub blob: Seq<u8>,
}

pub struct Passkey {
    /// issue time of the newest challenge it answered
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

/// a device asking to be let in
pub struct Ask {
    pub dev: u128,
    /// hash of its access code
    pub code: Seq<u8>,
    pub until: u64,
    pub info: Seq<u8>,
    /// vault key sealed to that device by whoever approved
    pub key: Option<Seq<u8>>,
}

pub struct User {
    pub epoch: u64,
    pub rev: u64,
    pub profile: Seq<u8>,
    pub keys: Seq<u8>,
    pub passkeys: Map<u128, Passkey>,
    pub devices: Map<u128, Device>,
    pub items: Map<u128, Item>,
    pub asks: Map<u128, Ask>,
}

pub type State = Map<u128, User>;

/// what an access token says. strong: when a passkey opened the session
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Claims {
    pub uid: u128,
    pub dev: u128,
    pub epoch: u64,
    pub exp: u64,
    pub strong: Option<u64>,
}

/// a passkey response whose signature, origin, rp id and user verification checked out
pub struct Asserted {
    pub uid: u128,
    pub cred: u128,
    pub public: Seq<u8>,
    pub issued: u64,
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
    /// base: revision the edit started from, none for a new item
    Put { id: u128, base: Option<u64>, blob: Seq<u8> },
    Cut { id: u128 },
    Profile { profile: Seq<u8> },
    Answer { rq: u128, key: Option<Seq<u8>> },
    AddPasskey { cred: u128, passkey: Passkey },
    DropPasskey { cred: u128 },
    DropDevice { dev: u128 },
    Rekey { keys: Seq<u8>, items: Map<u128, (u64, Seq<u8>)>, wrapped: Map<u128, Seq<u8>> },
    Leave,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Resp {
    Denied,
    Conflict,
    Done,
    Token(Claims),
    Rev(u64),
}

/// one change to one user. The log holds these.
#[allow(inconsistent_fields)]
pub enum Delta {
    Open { epoch: u64, rev: u64, profile: Seq<u8>, keys: Seq<u8> },
    Join { rev: u64, profile: Seq<u8>, keys: Seq<u8>, cred: u128, passkey: Passkey },
    Profile { rev: u64, profile: Seq<u8> },
    Put { rev: u64, id: u128, item: Item },
    Cut { rev: u64, id: u128 },
    Login { dev: u128, device: Device, cred: u128, used: u64 },
    Enter { dev: u128, device: Device, rq: u128 },
    DropDevice { dev: u128 },
    AddPasskey { cred: u128, passkey: Passkey },
    DropPasskey { cred: u128 },
    Rekey { rev: u64, keys: Seq<u8> },
    Rewrap { cred: u128, wrapped: Seq<u8> },
    Leave,
    /// asks live in memory only
    Ask { rq: u128, ask: Ask, now: u64 },
    Answer { rq: u128, key: Option<Seq<u8>> },
}

pub enum Change {
    Keep,
    One(Delta),
    Rotate { rev: u64, keys: Seq<u8>, items: Map<u128, Item>, wrapped: Map<u128, Seq<u8>> },
}

pub open spec fn durable(d: Delta) -> bool {
    !(d is Ask || d is Answer)
}

pub open spec fn live(u: User, c: Claims, now: u64) -> bool {
    c.epoch == u.epoch && now < c.exp && u.devices.contains_key(c.dev)
}

pub open spec fn fresh(c: Claims, now: u64) -> bool {
    c.strong is Some && now <= c.strong->0 + TOUCH_LIFE
}

pub open spec fn tick(u: User, now: u64) -> u64 {
    if now > u.rev { now } else { (u.rev + 1) as u64 }
}

/// the same version of one item
pub open spec fn same_second(a: u64, b: u64) -> bool {
    a / 1000 == b / 1000
}

/// `t`, or the first moment of the second after `old`
pub open spec fn beyond(old: u64, t: u64) -> u64 {
    let next = ((old / 1000 + 1) * 1000) as u64;
    if t > next { t } else { next }
}

pub open spec fn good(u: User, by: Asserted, now: u64) -> bool {
    &&& u.passkeys.contains_key(by.cred)
    &&& u.passkeys[by.cred].public == by.public
    &&& u.passkeys[by.cred].used < by.issued
    &&& by.issued <= now
    &&& now <= by.issued + TOUCH_LIFE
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

/// rotation covers exactly what is stored, at its stored revisions
pub open spec fn complete(u: User, items: Map<u128, (u64, Seq<u8>)>, wrapped: Map<u128, Seq<u8>>) -> bool {
    &&& items.dom() == u.items.dom()
    &&& wrapped.dom() == u.passkeys.dom()
    &&& forall|i: u128| #[trigger] items.contains_key(i) ==> same_second(items[i].0, u.items[i].rev)
}

pub open spec fn grant(uid: u128, dev: u128, u: User, now: u64, strong: Option<u64>) -> Resp {
    Resp::Token(Claims { uid, dev, epoch: u.epoch, exp: (now + TOKEN_LIFE) as u64, strong })
}

pub open spec fn decide_op(u: User, c: Claims, op: Op, now: u64) -> (Change, Resp) {
    let t = tick(u, now);
    let deny = (Change::Keep, Resp::Denied);
    match op {
        Op::Put { id, base, blob } => {
            let old = u.items.contains_key(id);
            let current = if old { base is Some && same_second(base->0, u.items[id].rev) } else { base is None };
            let t = if old { beyond(u.items[id].rev, t) } else { t };
            if !current {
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
        Op::DropPasskey { cred } => if fresh(c, now) && u.passkeys.contains_key(cred) && u.passkeys.dom().len() > 1 {
            (Change::One(Delta::DropPasskey { cred }), Resp::Done)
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
        Op::Leave => if fresh(c, now) {
            (Change::One(Delta::Leave), Resp::Done)
        } else {
            deny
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
                    Req::Login { by, dev, device } => if good(u, by, now) {
                        (
                            Change::One(Delta::Login { dev, device, cred: by.cred, used: by.issued }),
                            grant(by.uid, dev, u, now, Some(now)),
                        )
                    } else {
                        deny
                    },
                    Req::Refresh { uid, dev, secret } => if u.devices.contains_key(dev) && u.devices[dev].secret
                        == secret {
                        (Change::Keep, grant(uid, dev, u, now, None))
                    } else {
                        deny
                    },
                    Req::Knock { rq, dev, code, info, .. } => if u.asks.contains_key(rq) || !room(u.asks, now) {
                        deny
                    } else {
                        let ask = Ask { dev, code, until: (now + ASK_LIFE) as u64, info, key: None };
                        (Change::One(Delta::Ask { rq, ask, now }), Resp::Done)
                    },
                    Req::Enter { uid, rq, code, device } => if admitted(u, rq, code, now) {
                        let dev = u.asks[rq].dev;
                        (Change::One(Delta::Enter { dev, device, rq }), grant(uid, dev, u, now, None))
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
                    devices: u.devices.insert(dev, device),
                    passkeys: if u.passkeys.contains_key(cred) {
                        u.passkeys.insert(cred, Passkey { used, ..u.passkeys[cred] })
                    } else {
                        u.passkeys
                    },
                    ..u
                },
            ),
            Delta::Enter { dev, device, rq } => Some(
                User { devices: u.devices.insert(dev, device), asks: u.asks.remove(rq), ..u },
            ),
            Delta::DropDevice { dev } => Some(User { devices: u.devices.remove(dev), ..u }),
            Delta::AddPasskey { cred, passkey } => Some(User { passkeys: u.passkeys.insert(cred, passkey), ..u }),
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
        devices: Map::empty(),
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

/// a user after a run of deltas
pub open spec fn fold(u: Option<User>, ds: Seq<Delta>) -> Option<User>
    decreases ds.len(),
{
    if ds.len() == 0 {
        u
    } else {
        alter(fold(u, ds.drop_last()), ds.last())
    }
}

/// what a restart keeps of a user
pub open spec fn forget(u: Option<User>) -> Option<User> {
    match u {
        Some(u) => Some(User { asks: Map::empty(), ..u }),
        None => None,
    }
}

} // verus!
