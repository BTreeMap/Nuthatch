use vstd::prelude::*;
verus! {

pub type Uid = u64;
pub type Dev = u64;
pub type Id = u64;
pub type Cred = u64;
pub type Rq = u64;

pub struct Item { pub rev: u64, pub blob: Seq<u8> }

pub struct Passkey {
    pub pk: Seq<u8>,
    pub used: nat,          // issue time of the newest challenge this passkey answered
    pub wrapped: Seq<u8>,   // user key under its PRF key set, opaque
}

/// a device asking to be let in; key is the user key sealed to that device by whoever approved it
pub struct Ask { pub dev: Dev, pub code: Seq<u8>, pub until: nat, pub key: Option<Seq<u8>> }

pub struct User {
    pub epoch: nat,
    pub keys: Seq<u8>,
    pub passkeys: Map<Cred, Passkey>,
    pub devices: Map<Dev, Seq<u8>>,
    pub asks: Map<Rq, Ask>,
    pub items: Map<Id, Item>,
    pub rev: u64,
}

pub struct State { pub users: Map<Uid, User> }

/// strong: issued from an assertion, at that time
pub struct Claims { pub uid: Uid, pub dev: Dev, pub epoch: nat, pub exp: nat, pub strong: Option<nat> }

/// what the verifier hands over once a signature, origin, rp id and user verification check out
pub struct Asserted { pub uid: Uid, pub cred: Cred, pub pk: Seq<u8>, pub issued: nat }

pub enum Req {
    Login { by: Asserted, dev: Dev, refresh: Seq<u8> },
    Refresh { uid: Uid, dev: Dev, refresh: Seq<u8> },
    Knock { uid: Uid, rq: Rq, dev: Dev, code: Seq<u8> },
    Enter { uid: Uid, rq: Rq, code: Seq<u8>, refresh: Seq<u8> },
    Authed { claims: Claims, op: Op },
}

#[allow(inconsistent_fields)]
pub enum Op {
    Sync,
    Put { id: Id, base: Option<u64>, blob: Seq<u8> },
    Delete { id: Id },
    Approve { rq: Rq, key: Seq<u8> },
    AddPasskey { cred: Cred, pk: Seq<u8>, wrapped: Seq<u8> },
    DropPasskey { cred: Cred },
    Rekey { keys: Seq<u8>, items: Map<Id, (u64, Seq<u8>)>, wrapped: Map<Cred, Seq<u8>> },
}

pub enum Resp { Denied, Conflict, Ok, Token(Claims), Vault(Seq<u8>, Map<Id, Item>, u64), Rev(u64) }

pub open spec fn fresh(c: Claims, now: nat) -> bool { c.strong is Some && now <= c.strong->0 + 120 }
pub open spec fn live(u: User, c: Claims, now: nat) -> bool {
    c.epoch == u.epoch && now < c.exp && u.devices.dom().contains(c.dev)
}
pub open spec fn tick(u: User, now: nat) -> u64 {
    if now < u64::MAX && now > u.rev { now as u64 } else { (u.rev + 1) as u64 }
}
pub open spec fn grant(uid: Uid, dev: Dev, u: User, now: nat, strong: Option<nat>) -> Resp {
    Resp::Token(Claims { uid, dev, epoch: u.epoch, exp: now + 3600, strong })
}
pub open spec fn good(u: User, a: Asserted, now: nat) -> bool {
    u.passkeys.dom().contains(a.cred) && u.passkeys[a.cred].pk == a.pk && u.passkeys[a.cred].used < a.issued && a.issued <= now && now <= a.issued + 120
}
pub open spec fn admitted(u: User, rq: Rq, code: Seq<u8>, now: nat) -> bool {
    u.asks.dom().contains(rq) && u.asks[rq].code == code && u.asks[rq].key is Some && now <= u.asks[rq].until
}

pub open spec fn apply(u: User, c: Claims, op: Op, now: nat) -> (User, Resp) {
    let t = tick(u, now);
    match op {
        Op::Sync => (u, Resp::Vault(u.keys, u.items, u.rev)),
        Op::Put { id, base, blob } => {
            let cur = if u.items.dom().contains(id) { Some(u.items[id].rev) } else { None };
            if cur != base { (u, Resp::Conflict) } else { (User { items: u.items.insert(id, Item { rev: t, blob }), rev: t, ..u }, Resp::Rev(t)) }
        },
        Op::Delete { id } => (User { items: u.items.remove(id), rev: t, ..u }, Resp::Rev(t)),
        Op::Approve { rq, key } =>
            if u.asks.dom().contains(rq) && u.asks[rq].key is None && now <= u.asks[rq].until {
                (User { asks: u.asks.insert(rq, Ask { key: Some(key), ..u.asks[rq] }), ..u }, Resp::Ok)
            } else { (u, Resp::Denied) },
        Op::AddPasskey { cred, pk, wrapped } =>
            if fresh(c, now) && !u.passkeys.dom().contains(cred) {
                (User { passkeys: u.passkeys.insert(cred, Passkey { pk, used: now, wrapped }), ..u }, Resp::Ok)
            } else { (u, Resp::Denied) },
        Op::DropPasskey { cred } =>
            if fresh(c, now) && u.passkeys.dom().contains(cred) && u.passkeys.dom().remove(cred) != Set::<Cred>::empty() {
                (User { passkeys: u.passkeys.remove(cred), epoch: u.epoch + 1, devices: Map::empty(), asks: Map::empty(), ..u }, Resp::Ok)
            } else { (u, Resp::Denied) },
        Op::Rekey { keys, items, wrapped } =>
            if !fresh(c, now) { (u, Resp::Denied) }
            else if items.dom() != u.items.dom() || wrapped.dom() != u.passkeys.dom()
                || exists|i: Id| #[trigger] items.dom().contains(i) && items[i].0 != u.items[i].rev { (u, Resp::Conflict) }
            else {
                (User { keys, epoch: u.epoch + 1, devices: Map::empty(), asks: Map::empty(), rev: t,
                    passkeys: Map::new(wrapped.dom(), |k: Cred| Passkey { wrapped: wrapped[k], ..u.passkeys[k] }),
                    items: Map::new(items.dom(), |i: Id| Item { rev: t, blob: items[i].1 }) }, Resp::Rev(t))
            },
    }
}

pub open spec fn subject(r: Req) -> Uid {
    match r { Req::Login { by, .. } => by.uid, Req::Refresh { uid, .. } => uid, Req::Knock { uid, .. } => uid,
        Req::Enter { uid, .. } => uid, Req::Authed { claims, .. } => claims.uid }
}

pub open spec fn serve(u: User, r: Req, now: nat) -> (User, Resp) {
    match r {
        Req::Login { by, dev, refresh } =>
            if good(u, by, now) {
                (User { devices: u.devices.insert(dev, refresh),
                    passkeys: u.passkeys.insert(by.cred, Passkey { used: by.issued, ..u.passkeys[by.cred] }), ..u }, grant(by.uid, dev, u, now, Some(now)))
            } else { (u, Resp::Denied) },
        Req::Refresh { uid, dev, refresh } =>
            if u.devices.dom().contains(dev) && u.devices[dev] == refresh { (u, grant(uid, dev, u, now, None)) } else { (u, Resp::Denied) },
        Req::Knock { uid, rq, dev, code } =>
            if u.asks.dom().contains(rq) { (u, Resp::Denied) } else { (User { asks: u.asks.insert(rq, Ask { dev, code, until: now + 900, key: None }), ..u }, Resp::Ok) },
        Req::Enter { uid, rq, code, refresh } =>
            if admitted(u, rq, code, now) {
                (User { devices: u.devices.insert(u.asks[rq].dev, refresh), asks: u.asks.remove(rq), ..u }, grant(uid, u.asks[rq].dev, u, now, None))
            } else { (u, Resp::Denied) },
        Req::Authed { claims, op } => if live(u, claims, now) { apply(u, claims, op, now) } else { (u, Resp::Denied) },
    }
}

pub open spec fn step(s: State, r: Req, now: nat) -> (State, Resp) {
    let x = subject(r);
    if s.users.dom().contains(x) { let (u, resp) = serve(s.users[x], r, now); (State { users: s.users.insert(x, u) }, resp) } else { (s, Resp::Denied) }
}

pub open spec fn same_user(a: State, b: State, x: Uid) -> bool {
    a.users.dom().contains(x) == b.users.dom().contains(x) && (a.users.dom().contains(x) ==> a.users[x] == b.users[x])
}
pub open spec fn run(s: State, rs: Seq<(Req, nat)>) -> State decreases rs.len() {
    if rs.len() == 0 { s } else { step(run(s, rs.drop_last()), rs.last().0, rs.last().1).0 }
}
pub open spec fn only(rs: Seq<(Req, nat)>, x: Uid) -> Seq<(Req, nat)> decreases rs.len() {
    if rs.len() == 0 { rs } else if subject(rs.last().0) == x { only(rs.drop_last(), x).push(rs.last()) } else { only(rs.drop_last(), x) }
}

/// isolation: other users' requests can be deleted from any history without x noticing
proof fn noninterference(s: State, rs: Seq<(Req, nat)>, x: Uid)
    ensures same_user(run(s, rs), run(s, only(rs, x)), x),
    decreases rs.len(),
{
    if rs.len() > 0 {
        noninterference(s, rs.drop_last(), x);
        if subject(rs.last().0) == x { let o = only(rs.drop_last(), x); assert(o.push(rs.last()).drop_last() =~= o); }
    }
}
proof fn answers_alike(a: State, b: State, r: Req, now: nat)
    requires same_user(a, b, subject(r)),
    ensures step(a, r, now).1 == step(b, r, now).1,
{}

/// every token traces to a passkey assertion, a refresh secret, or an approval
proof fn three_doors(u: User, r: Req, now: nat)
    ensures serve(u, r, now).1 is Token ==> match r {
        Req::Login { by, .. } => u.passkeys.dom().contains(by.cred) && by.pk == u.passkeys[by.cred].pk && now - by.issued <= 120,
        Req::Refresh { dev, refresh, .. } => u.devices.dom().contains(dev) && refresh == u.devices[dev],
        Req::Enter { rq, code, .. } => u.asks.dom().contains(rq) && code == u.asks[rq].code && u.asks[rq].key is Some,
        _ => false },
{}

/// only a live session turns an ask into an approved one
proof fn approval_needs_a_session(u: User, r: Req, now: nat, rq: Rq)
    requires !(u.asks.dom().contains(rq) && u.asks[rq].key is Some),
    ensures ({ let v = serve(u, r, now).0; v.asks.dom().contains(rq) && v.asks[rq].key is Some ==>
        r is Authed && live(u, r->claims, now) }),
{}

/// an assertion logs in once, an approval admits once
proof fn assertion_once(u: User, a: Asserted, d1: Dev, d2: Dev, f1: Seq<u8>, f2: Seq<u8>, t1: nat, t2: nat)
    requires good(u, a, t1),
    ensures serve(serve(u, Req::Login { by: a, dev: d1, refresh: f1 }, t1).0, Req::Login { by: a, dev: d2, refresh: f2 }, t2).1 == Resp::Denied,
{}
proof fn approval_once(u: User, x: Uid, rq: Rq, c: Seq<u8>, f1: Seq<u8>, f2: Seq<u8>, t1: nat, t2: nat)
    requires admitted(u, rq, c, t1),
    ensures serve(serve(u, Req::Enter { uid: x, rq, code: c, refresh: f1 }, t1).0, Req::Enter { uid: x, rq, code: c, refresh: f2 }, t2).1 == Resp::Denied,
{}

/// passkeys and keys change only under a passkey touched in the last two minutes; approved devices cannot
proof fn keys_need_a_touch(u: User, r: Req, now: nat)
    ensures ({ let v = serve(u, r, now).0; v.keys != u.keys || !(v.passkeys.dom() =~= u.passkeys.dom()) ==>
        r is Authed && fresh(r->claims, now) }),
{
    match r { Req::Login { by, .. } => { if good(u, by, now) { assert(u.passkeys.dom().insert(by.cred) =~= u.passkeys.dom()); } } _ => {} }
}

/// the last passkey cannot be removed
proof fn never_locked_out(u: User, r: Req, now: nat)
    requires u.passkeys.dom() != Set::<Cred>::empty(),
    ensures serve(u, r, now).0.passkeys.dom() != Set::<Cred>::empty(),
{
    let k = u.passkeys.dom().choose();
    assert(u.passkeys.dom().contains(k)) by { if forall|j: Cred| !u.passkeys.dom().contains(j) { assert(u.passkeys.dom() =~= Set::<Cred>::empty()); } }
    match r {
        Req::Login { by, .. } => { if good(u, by, now) { assert(serve(u, r, now).0.passkeys.dom().contains(k)); } }
        Req::Authed { claims, op } => { match op {
            Op::AddPasskey { .. } => { assert(serve(u, r, now).0.passkeys.dom().contains(k)); }
            Op::DropPasskey { cred } => { assert(u.passkeys.remove(cred).dom() =~= u.passkeys.dom().remove(cred)); }
            Op::Rekey { wrapped, .. } => { assert(wrapped.dom() == u.passkeys.dom() ==> Map::new(wrapped.dom(), |c: Cred| Passkey { wrapped: wrapped[c], ..u.passkeys[c] }).dom() =~= wrapped.dom()); }
            _ => {} } }
        _ => {} }
}

proof fn epoch_grows(s: State, rs: Seq<(Req, nat)>, x: Uid)
    requires s.users.dom().contains(x),
    ensures run(s, rs).users.dom().contains(x), run(s, rs).users[x].epoch >= s.users[x].epoch,
    decreases rs.len(),
{ if rs.len() > 0 { epoch_grows(s, rs.drop_last(), x); } }

/// a token from before a rekey or a passkey removal is refused in every later state
proof fn revoked_forever(s: State, c: Claims, rs: Seq<(Req, nat)>, op: Op, now: nat)
    requires s.users.dom().contains(c.uid), c.epoch < s.users[c.uid].epoch,
    ensures step(run(s, rs), Req::Authed { claims: c, op }, now).1 == Resp::Denied,
{ epoch_grows(s, rs, c.uid); }
proof fn removal_revokes(u: User, c: Claims, op: Op, now: nat)
    requires op is DropPasskey || op is Rekey,
    ensures ({ let (v, r) = apply(u, c, op, now); v == u && (r == Resp::Denied || r == Resp::Conflict) || v.epoch == u.epoch + 1 && v.devices.dom() =~= Set::<Dev>::empty() && v.asks.dom() =~= Set::<Rq>::empty() }),
{}

pub open spec fn wf(u: User) -> bool { u.rev < u64::MAX && forall|i: Id| #[trigger] u.items.dom().contains(i) ==> u.items[i].rev <= u.rev }
proof fn stale_put_refused(u: User, c: Claims, id: Id, b1: Seq<u8>, b2: Seq<u8>, base: Option<u64>, t1: nat, t2: nat)
    requires wf(u), apply(u, c, Op::Put { id, base, blob: b1 }, t1).1 is Rev,
    ensures apply(apply(u, c, Op::Put { id, base, blob: b1 }, t1).0, c, Op::Put { id, base, blob: b2 }, t2).1 == Resp::Conflict,
{}

/// rekey rewrites every item and every passkey's wrapped key, or nothing
proof fn rekey_total(u: User, c: Claims, op: Op, now: nat)
    requires op is Rekey, apply(u, c, op, now).1 is Rev,
    ensures ({ let v = apply(u, c, op, now).0;
        &&& v.keys == op->Rekey_keys && v.items.dom() =~= u.items.dom() && v.passkeys.dom() =~= u.passkeys.dom()
        &&& forall|i: Id| #[trigger] v.items.dom().contains(i) ==> v.items[i].blob == op->Rekey_items[i].1
        &&& forall|k: Cred| #[trigger] v.passkeys.dom().contains(k) ==> v.passkeys[k].wrapped == op->Rekey_wrapped[k] && v.passkeys[k].pk == u.passkeys[k].pk }),
{}

fn main() {}
}
