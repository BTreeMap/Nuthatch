//! The state that runs. Every function here is proved equal to its line in `model.rs`.

use crate::bytes::{copy, same};
use crate::model;
use crate::model::{ASK_LIFE, LIMIT, MAX_ASKS, TOKEN_LIFE, TOUCH_LIFE};
pub use crate::model::{Claims, Resp};
use crate::table::Table;
#[cfg(verus_keep_ghost)]
use crate::table::unref;
use vstd::prelude::*;

verus! {

broadcast use {vstd::map::group_map_lemmas, vstd::set::group_set_lemmas};

pub struct Item {
    pub rev: u64,
    pub blob: Vec<u8>,
}

pub struct Passkey {
    pub used: u64,
    pub public: Vec<u8>,
    pub info: Vec<u8>,
    pub wrapped: Vec<u8>,
}

pub struct Device {
    pub secret: Vec<u8>,
    pub info: Vec<u8>,
}

pub struct Ask {
    pub dev: u128,
    pub code: Vec<u8>,
    pub until: u64,
    pub info: Vec<u8>,
    pub key: Option<Vec<u8>>,
}

pub struct User {
    pub epoch: u64,
    pub rev: u64,
    pub profile: Vec<u8>,
    pub keys: Vec<u8>,
    pub passkeys: Table<Passkey>,
    pub devices: Table<Device>,
    pub items: Table<Item>,
    pub asks: Table<Ask>,
}

/// The only copy of the state. Its field is private: outside this file it changes through
/// `State::alter` alone.
pub struct State {
    users: Table<User>,
}

pub struct Asserted {
    pub uid: u128,
    pub cred: u128,
    pub public: Vec<u8>,
    pub issued: u64,
}

pub enum Req {
    Join { uid: u128, until: u64, profile: Vec<u8>, keys: Vec<u8>, cred: u128, passkey: Passkey },
    Login { by: Asserted, dev: u128, device: Device },
    Refresh { uid: u128, dev: u128, secret: Vec<u8> },
    Knock { uid: u128, rq: u128, dev: u128, code: Vec<u8>, info: Vec<u8> },
    Enter { uid: u128, rq: u128, code: Vec<u8>, device: Device },
    Authed { claims: Claims, op: Op },
}

pub enum Op {
    Put { id: u128, base: Option<u64>, blob: Vec<u8> },
    Cut { id: u128 },
    Profile { profile: Vec<u8> },
    Answer { rq: u128, key: Option<Vec<u8>> },
    AddPasskey { cred: u128, passkey: Passkey },
    DropPasskey { cred: u128 },
    DropDevice { dev: u128 },
    Rekey { keys: Vec<u8>, items: Table<(u64, Vec<u8>)>, wrapped: Table<Vec<u8>> },
    Leave,
}

pub enum Delta {
    Open { epoch: u64, rev: u64, profile: Vec<u8>, keys: Vec<u8> },
    Join { rev: u64, profile: Vec<u8>, keys: Vec<u8>, cred: u128, passkey: Passkey },
    Profile { rev: u64, profile: Vec<u8> },
    Put { rev: u64, id: u128, item: Item },
    Cut { rev: u64, id: u128 },
    Login { dev: u128, device: Device, cred: u128, used: u64 },
    Enter { dev: u128, device: Device, rq: u128 },
    DropDevice { dev: u128 },
    AddPasskey { cred: u128, passkey: Passkey },
    DropPasskey { cred: u128 },
    Rekey { rev: u64, keys: Vec<u8> },
    Rewrap { cred: u128, wrapped: Vec<u8> },
    Leave,
    Ask { rq: u128, ask: Ask, now: u64 },
    Answer { rq: u128, key: Option<Vec<u8>> },
}

pub open spec fn view_opt(o: Option<Vec<u8>>) -> Option<Seq<u8>> {
    match o {
        Some(v) => Some(v@),
        None => None,
    }
}

impl View for Item {
    type V = model::Item;

    open spec fn view(&self) -> model::Item {
        model::Item { rev: self.rev, blob: self.blob@ }
    }
}

impl View for Passkey {
    type V = model::Passkey;

    open spec fn view(&self) -> model::Passkey {
        model::Passkey { used: self.used, public: self.public@, info: self.info@, wrapped: self.wrapped@ }
    }
}

impl View for Device {
    type V = model::Device;

    open spec fn view(&self) -> model::Device {
        model::Device { secret: self.secret@, info: self.info@ }
    }
}

impl View for Ask {
    type V = model::Ask;

    open spec fn view(&self) -> model::Ask {
        model::Ask { dev: self.dev, code: self.code@, until: self.until, info: self.info@, key: view_opt(self.key) }
    }
}

pub open spec fn views<T: View>(m: Map<u128, T>) -> Map<u128, T::V> {
    m.map_values(|v: T| v@)
}

impl View for User {
    type V = model::User;

    open spec fn view(&self) -> model::User {
        model::User {
            epoch: self.epoch,
            rev: self.rev,
            profile: self.profile@,
            keys: self.keys@,
            passkeys: views(self.passkeys@),
            devices: views(self.devices@),
            items: views(self.items@),
            asks: views(self.asks@),
        }
    }
}

impl View for State {
    type V = model::State;

    closed spec fn view(&self) -> model::State {
        views(self.users@)
    }
}

impl View for Asserted {
    type V = model::Asserted;

    open spec fn view(&self) -> model::Asserted {
        model::Asserted { uid: self.uid, cred: self.cred, public: self.public@, issued: self.issued }
    }
}

impl View for Req {
    type V = model::Req;

    open spec fn view(&self) -> model::Req {
        match *self {
            Req::Join { uid, until, profile, keys, cred, passkey } => model::Req::Join {
                uid,
                until,
                profile: profile@,
                keys: keys@,
                cred,
                passkey: passkey@,
            },
            Req::Login { by, dev, device } => model::Req::Login { by: by@, dev, device: device@ },
            Req::Refresh { uid, dev, secret } => model::Req::Refresh { uid, dev, secret: secret@ },
            Req::Knock { uid, rq, dev, code, info } => model::Req::Knock { uid, rq, dev, code: code@, info: info@ },
            Req::Enter { uid, rq, code, device } => model::Req::Enter { uid, rq, code: code@, device: device@ },
            Req::Authed { claims, op } => model::Req::Authed { claims, op: op@ },
        }
    }
}

impl View for Op {
    type V = model::Op;

    open spec fn view(&self) -> model::Op {
        match *self {
            Op::Put { id, base, blob } => model::Op::Put { id, base, blob: blob@ },
            Op::Cut { id } => model::Op::Cut { id },
            Op::Profile { profile } => model::Op::Profile { profile: profile@ },
            Op::Answer { rq, key } => model::Op::Answer { rq, key: view_opt(key) },
            Op::AddPasskey { cred, passkey } => model::Op::AddPasskey { cred, passkey: passkey@ },
            Op::DropPasskey { cred } => model::Op::DropPasskey { cred },
            Op::DropDevice { dev } => model::Op::DropDevice { dev },
            Op::Rekey { keys, items, wrapped } => model::Op::Rekey {
                keys: keys@,
                items: items@.map_values(|v: (u64, Vec<u8>)| (v.0, v.1@)),
                wrapped: views(wrapped@),
            },
            Op::Leave => model::Op::Leave,
        }
    }
}

impl View for Delta {
    type V = model::Delta;

    open spec fn view(&self) -> model::Delta {
        match *self {
            Delta::Open { epoch, rev, profile, keys } => model::Delta::Open {
                epoch,
                rev,
                profile: profile@,
                keys: keys@,
            },
            Delta::Join { rev, profile, keys, cred, passkey } => model::Delta::Join {
                rev,
                profile: profile@,
                keys: keys@,
                cred,
                passkey: passkey@,
            },
            Delta::Profile { rev, profile } => model::Delta::Profile { rev, profile: profile@ },
            Delta::Put { rev, id, item } => model::Delta::Put { rev, id, item: item@ },
            Delta::Cut { rev, id } => model::Delta::Cut { rev, id },
            Delta::Login { dev, device, cred, used } => model::Delta::Login { dev, device: device@, cred, used },
            Delta::Enter { dev, device, rq } => model::Delta::Enter { dev, device: device@, rq },
            Delta::DropDevice { dev } => model::Delta::DropDevice { dev },
            Delta::AddPasskey { cred, passkey } => model::Delta::AddPasskey { cred, passkey: passkey@ },
            Delta::DropPasskey { cred } => model::Delta::DropPasskey { cred },
            Delta::Rekey { rev, keys } => model::Delta::Rekey { rev, keys: keys@ },
            Delta::Rewrap { cred, wrapped } => model::Delta::Rewrap { cred, wrapped: wrapped@ },
            Delta::Leave => model::Delta::Leave,
            Delta::Ask { rq, ask, now } => model::Delta::Ask { rq, ask: ask@, now },
            Delta::Answer { rq, key } => model::Delta::Answer { rq, key: view_opt(key) },
        }
    }
}

/// what a request did: deltas in order, one unless keys rotate
pub open spec fn deltas(ds: Seq<Delta>) -> Seq<model::Delta> {
    ds.map_values(|d: Delta| d@)
}

impl User {
    fn tick(&self, now: u64) -> (t: u64)
        requires
            self.rev < LIMIT,
        ensures
            t == model::tick(self@, now),
    {
        if now > self.rev { now } else { self.rev + 1 }
    }

    fn live(&self, c: &Claims, now: u64) -> (b: bool)
        ensures
            b == model::live(self@, *c, now),
    {
        c.epoch == self.epoch && now < c.exp && self.devices.has(c.dev)
    }

    fn good(&self, by: &Asserted, now: u64) -> (b: bool)
        requires
            now < LIMIT,
        ensures
            b == model::good(self@, by@, now),
    {
        match self.passkeys.get(by.cred) {
            None => false,
            Some(p) => same(p.public.as_slice(), by.public.as_slice()) && p.used < by.issued && by.issued <= now && now
                <= by.issued + TOUCH_LIFE,
        }
    }

    fn admitted(&self, rq: u128, code: &Vec<u8>, now: u64) -> (dev: Option<u128>)
        ensures
            dev is Some == model::admitted(self@, rq, code@, now),
            dev is Some ==> dev->0 == self@.asks[rq].dev,
    {
        match self.asks.get(rq) {
            Some(a) if same(a.code.as_slice(), code.as_slice()) && a.key.is_some() && now <= a.until => Some(a.dev),
            _ => None,
        }
    }

    fn room(&self, now: u64) -> (b: bool)
        ensures
            b == model::room(self@.asks, now),
    {
        assert(self@.asks.dom() =~= self.asks@.dom());
        if self.asks.len() < MAX_ASKS {
            return true;
        }
        let asks = self.asks.pairs();
        let mut i = 0;
        while i < asks.len()
            invariant
                i <= asks.len(),
                forall|j: int| 0 <= j < asks.len() ==> self.asks@.contains_key((#[trigger] asks@[j]).0)
                    && self.asks@[asks@[j].0] == *asks@[j].1,
                forall|j: int| 0 <= j < i ==> !model::dead((#[trigger] asks@[j]).1@, now),
            decreases asks.len() - i,
        {
            if now > asks[i].1.until {
                assert(self@.asks.contains_key(asks@[i as int].0));
                return true;
            }
            i += 1;
        }
        proof {
            assert forall|k: u128| #[trigger] self@.asks.contains_key(k) implies !model::dead(self@.asks[k], now) by {
                crate::table::gather_from(unref(asks@), k);
                let j = choose|j: int| 0 <= j < asks.len() && unref(asks@)[j].0 == k && unref(asks@)[j].1 == self.asks@[k];
                assert(asks@[j].0 == k);
            }
        }
        false
    }

    fn sweep(asks: Table<Ask>, now: u64) -> (out: Table<Ask>)
        ensures
            views(out@) =~= model::swept(views(asks@), now),
    {
        let ghost all = asks@;
        let mut gone: Vec<u128> = Vec::new();
        let pairs = asks.pairs();
        let ghost flat = unref(pairs@);
        let mut i = 0;
        while i < pairs.len()
            invariant
                i <= pairs.len(),
                all == asks@,
                forall|j: int| 0 <= j < pairs.len() ==> all.contains_key((#[trigger] pairs@[j]).0) && all[pairs@[j].0]
                    == *pairs@[j].1,
                forall|j: int| 0 <= j < gone.len() ==> all.contains_key(#[trigger] gone@[j]) && model::dead(
                    all[gone@[j]]@,
                    now,
                ),
                forall|j: int| 0 <= j < i && model::dead((#[trigger] pairs@[j]).1@, now) ==> gone@.contains(pairs@[j].0),
            decreases pairs.len() - i,
        {
            if now > pairs[i].1.until {
                let ghost before = gone@;
                gone.push(pairs[i].0);
                assert(gone@[before.len() as int] == pairs@[i as int].0);
                assert forall|j: int| 0 <= j < i && model::dead((#[trigger] pairs@[j]).1@, now) implies gone@.contains(
                    pairs@[j].0,
                ) by {
                    let n = choose|n: int| 0 <= n < before.len() && before[n] == pairs@[j].0;
                    assert(gone@[n] == pairs@[j].0);
                }
            }
            i += 1;
        }
        proof {
            assert forall|k: u128| all.contains_key(k) && model::dead(all[k]@, now) implies #[trigger] gone@.contains(k) by {
                crate::table::gather_from(flat, k);
                let j = choose|j: int| 0 <= j < flat.len() && flat[j].0 == k && flat[j].1 == all[k];
                assert(pairs@[j].0 == k);
            }
        }
        let mut out = asks;
        let mut i = 0;
        while i < gone.len()
            invariant
                i <= gone.len(),
                forall|k: u128| #[trigger] out@.contains_key(k) <==> all.contains_key(k) && !gone@.take(i as int).contains(k),
                forall|k: u128| #[trigger] out@.contains_key(k) ==> out@[k] == all[k],
            decreases gone.len() - i,
        {
            let ghost last = gone@[i as int];
            assert(gone@.take(i + 1) =~= gone@.take(i as int).push(last));
            assert forall|k: u128| gone@.take(i + 1).contains(k) <==> k == last || gone@.take(i as int).contains(k) by {
                if gone@.take(i as int).contains(k) {
                    let n = choose|n: int| 0 <= n < i && gone@.take(i as int)[n] == k;
                    assert(gone@.take(i + 1)[n] == k);
                }
                if k == last {
                    assert(gone@.take(i + 1)[i as int] == k);
                }
            }
            out = out.remove(gone[i]).0;
            i += 1;
        }
        assert(gone@.take(gone.len() as int) =~= gone@);
        out
    }

    /// what `model::complete` says
    fn complete(&self, items: &Table<(u64, Vec<u8>)>, wrapped: &Table<Vec<u8>>) -> (b: bool)
        ensures
            b == model::complete(
                self@,
                items@.map_values(|v: (u64, Vec<u8>)| (v.0, v.1@)),
                views(wrapped@),
            ),
    {
        let ghost flat = items@.map_values(|v: (u64, Vec<u8>)| (v.0, v.1@));
        assert(flat.dom() =~= items@.dom());
        assert(views(wrapped@).dom() =~= wrapped@.dom());
        assert(self@.items.dom() =~= self.items@.dom());
        assert(self@.passkeys.dom() =~= self.passkeys@.dom());
        if !crate::table::same_keys(items, &self.items) || !crate::table::same_keys(wrapped, &self.passkeys) {
            return false;
        }
        let new = items.pairs();
        let mut i = 0;
        while i < new.len()
            invariant
                i <= new.len(),
                items@.dom() == self.items@.dom(),
                flat == items@.map_values(|v: (u64, Vec<u8>)| (v.0, v.1@)),
                forall|j: int| 0 <= j < new.len() ==> items@.contains_key((#[trigger] new@[j]).0) && items@[new@[j].0]
                    == *new@[j].1,
                forall|j: int| 0 <= j < i ==> model::same_second((#[trigger] new@[j]).1.0, self.items@[new@[j].0].rev),
            decreases new.len() - i,
        {
            let (id, v) = new[i];
            assert(items@.contains_key(new@[i as int].0));
            match self.items.get(id) {
                Some(item) if item.rev / 1000 == v.0 / 1000 => {},
                _ => {
                    assert(flat.contains_key(id) && !model::same_second(flat[id].0, self@.items[id].rev));
                    return false;
                },
            }
            i += 1;
        }
        proof {
            assert forall|k: u128| #[trigger] flat.contains_key(k) implies model::same_second(
                flat[k].0,
                self@.items[k].rev,
            ) by {
                crate::table::gather_from(unref(new@), k);
                let j = choose|j: int| 0 <= j < new.len() && unref(new@)[j].0 == k && unref(new@)[j].1 == items@[k];
                assert(new@[j].0 == k);
            }
        }
        true
    }

    fn end(self) -> (u: User)
        ensures
            u@ == model::ended(self@),
    {
        let u = User {
            epoch: if self.epoch < LIMIT { self.epoch + 1 } else { self.epoch },
            devices: Table::new(),
            asks: Table::new(),
            ..self
        };
        assert(views(u.devices@) =~= Map::empty());
        assert(views(u.asks@) =~= Map::empty());
        u
    }
}

fn beyond(old: u64, t: u64) -> (r: u64)
    requires
        old < LIMIT,
    ensures
        r == model::beyond(old, t),
{
    let next = (old / 1000 + 1) * 1000;
    if t > next { t } else { next }
}

fn grant(uid: u128, dev: u128, u: &User, now: u64, strong: Option<u64>) -> (r: Resp)
    requires
        now < LIMIT,
    ensures
        r == model::grant(uid, dev, u@, now, strong),
{
    Resp::Token(Claims { uid, dev, epoch: u.epoch, exp: now + TOKEN_LIFE, strong })
}

fn fresh(c: &Claims, now: u64) -> (b: bool)
    requires
        now < LIMIT,
    ensures
        b == model::fresh(*c, now),
{
    match c.strong {
        None => false,
        Some(t) => t >= now || now - t <= TOUCH_LIFE,
    }
}

fn one(d: Delta) -> (v: Vec<Delta>)
    ensures
        deltas(v@) =~= seq![d@],
{
    let mut v = Vec::with_capacity(1);
    v.push(d);
    v
}

/// the deltas say what the change says
pub open spec fn says(u: Option<model::User>, ds: Seq<Delta>, c: model::Change) -> bool {
    model::fold(u, deltas(ds)) == model::effect(u, c)
}

proof fn fold_one(u: Option<model::User>, d: model::Delta)
    ensures
        model::fold(u, seq![d]) == model::alter(u, d),
{
    reveal_with_fuel(model::fold, 2);
    assert(seq![d].drop_last() =~= Seq::empty());
}

proof fn fold_push(u: Option<model::User>, ds: Seq<Delta>, d: Delta)
    ensures
        model::fold(u, deltas(ds.push(d))) == model::alter(model::fold(u, deltas(ds)), d@),
{
    let all = deltas(ds.push(d));
    assert(all.drop_last() =~= deltas(ds));
    assert(all.last() == d@);
}

impl User {
    fn decide_op(&self, c: &Claims, op: Op, now: u64) -> (r: (Vec<Delta>, Resp))
        requires
            now < LIMIT,
            self.rev < LIMIT,
            self.epoch < LIMIT,
        ensures
            says(Some(self@), r.0@, model::decide_op(self@, *c, op@, now).0),
            r.1 == model::decide_op(self@, *c, op@, now).1,
    {
        let t = self.tick(now);
        let ghost want = model::decide_op(self@, *c, op@, now).0;
        proof {
            assert(deltas(Seq::<Delta>::empty()) =~= Seq::empty());
            if let model::Change::One(d) = want {
                fold_one(Some(self@), d);
            }
        }
        match op {
            Op::Put { id, base, blob } => {
                let t = match (self.items.get(id), base) {
                    (Some(item), Some(base)) if base / 1000 == item.rev / 1000 => if item.rev < LIMIT {
                        beyond(item.rev, t)
                    } else {
                        return (Vec::new(), Resp::Denied);
                    },
                    (None, None) => t,
                    _ => return (Vec::new(), Resp::Conflict),
                };
                (one(Delta::Put { rev: t, id, item: Item { rev: t, blob } }), Resp::Rev(t))
            },
            Op::Cut { id } => (one(Delta::Cut { rev: t, id }), Resp::Rev(t)),
            Op::Profile { profile } => (one(Delta::Profile { rev: t, profile }), Resp::Rev(t)),
            Op::Answer { rq, key } => match self.asks.get(rq) {
                Some(a) if a.key.is_none() && now <= a.until => (one(Delta::Answer { rq, key }), Resp::Done),
                _ => (Vec::new(), Resp::Denied),
            },
            Op::AddPasskey { cred, passkey } => if fresh(c, now) && !self.passkeys.has(cred) {
                (one(Delta::AddPasskey { cred, passkey }), Resp::Done)
            } else {
                (Vec::new(), Resp::Denied)
            },
            Op::DropPasskey { cred } => {
                assert(self@.passkeys.dom() =~= self.passkeys@.dom());
                if fresh(c, now) && self.passkeys.has(cred) && self.passkeys.len() > 1 {
                    (one(Delta::DropPasskey { cred }), Resp::Done)
                } else {
                    (Vec::new(), Resp::Denied)
                }
            },
            Op::DropDevice { dev } => (one(Delta::DropDevice { dev }), Resp::Done),
            Op::Rekey { keys, items, wrapped } => if !fresh(c, now) {
                (Vec::new(), Resp::Denied)
            } else if !self.complete(&items, &wrapped) {
                (Vec::new(), Resp::Conflict)
            } else {
                let t = beyond(self.rev, t);
                (self.rotate(t, keys, items, wrapped), Resp::Rev(t))
            },
            Op::Leave => if fresh(c, now) {
                (one(Delta::Leave), Resp::Done)
            } else {
                (Vec::new(), Resp::Denied)
            },
        }
    }

    fn rotate(&self, rev: u64, keys: Vec<u8>, items: Table<(u64, Vec<u8>)>, wrapped: Table<Vec<u8>>) -> (out: Vec<Delta>)
        requires
            model::complete(self@, items@.map_values(|v: (u64, Vec<u8>)| (v.0, v.1@)), views(wrapped@)),
        ensures
            says(
                Some(self@),
                out@,
                model::Change::Rotate {
                    rev,
                    keys: keys@,
                    items: items@.map_values(|v: (u64, Vec<u8>)| (v.0, v.1@)).map_values(
                        |v: (u64, Seq<u8>)| model::Item { rev, blob: v.1 },
                    ),
                    wrapped: views(wrapped@),
                },
            ),
    {
        let ghost u = self@;
        let ghost flat = items@.map_values(|v: (u64, Vec<u8>)| (v.0, v.1@));
        let ghost new = flat.map_values(|v: (u64, Seq<u8>)| model::Item { rev, blob: v.1 });
        let ghost base = model::ended(model::User { rev, keys: keys@, ..u });
        let mut out: Vec<Delta> = Vec::new();
        out.push(Delta::Rekey { rev, keys });
        proof {
            assert(deltas(out@) =~= seq![out@[0]@]);
            fold_one(Some(u), out@[0]@);
            assert(items@.dom() =~= flat.dom());
            assert(wrapped@.dom() =~= views(wrapped@).dom());
        }

        let ghost mut here = u.items;
        let pairs = items.pairs();
        let mut i = 0;
        while i < pairs.len()
            invariant
                i <= pairs.len(),
                base.rev == rev,
                flat == items@.map_values(|v: (u64, Vec<u8>)| (v.0, v.1@)),
                new == flat.map_values(|v: (u64, Seq<u8>)| model::Item { rev, blob: v.1 }),
                flat.dom() == u.items.dom(),
                forall|j: int| 0 <= j < pairs.len() ==> items@.contains_key((#[trigger] pairs@[j]).0)
                    && items@[pairs@[j].0] == *pairs@[j].1,
                model::fold(Some(u), deltas(out@)) is Some,
                model::fold(Some(u), deltas(out@))->0 == (model::User { items: here, ..base }),
                here.dom() == u.items.dom(),
                forall|j: int| 0 <= j < i ==> here[(#[trigger] pairs@[j]).0] == new[pairs@[j].0],
            decreases pairs.len() - i,
        {
            let (id, v) = pairs[i];
            assert(items@.contains_key(pairs@[i as int].0));
            let d = Delta::Put { rev, id, item: Item { rev, blob: copy(&v.1) } };
            proof {
                fold_push(Some(u), out@, d);
                assert(flat.contains_key(id));
                assert(new[id] == d->Put_item@);
                let then = here.insert(id, d->Put_item@);
                assert(then.dom() =~= u.items.dom());
                assert forall|j: int| 0 <= j <= i implies then[(#[trigger] pairs@[j]).0] == new[pairs@[j].0] by {
                    if pairs@[j].0 != id {
                        assert(j < i);
                    }
                }
                here = then;
            }
            out.push(d);
            i += 1;
        }
        let ghost middle = model::fold(Some(u), deltas(out@))->0;
        proof {
            assert forall|k: u128| new.contains_key(k) implies middle.items[k] == #[trigger] new[k] by {
                crate::table::gather_from(unref(pairs@), k);
                let j = choose|j: int| 0 <= j < pairs.len() && unref(pairs@)[j].0 == k && unref(pairs@)[j].1 == items@[k];
                assert(pairs@[j].0 == k);
            }
            assert(middle.items =~= new);
        }

        let wraps = wrapped.pairs();
        let ghost goal = model::rewrapped(u, views(wrapped@));
        let mut i = 0;
        while i < wraps.len()
            invariant
                i <= wraps.len(),
                goal == model::rewrapped(u, views(wrapped@)),
                views(wrapped@).dom() == u.passkeys.dom(),
                middle.passkeys == u.passkeys,
                forall|j: int| 0 <= j < wraps.len() ==> wrapped@.contains_key((#[trigger] wraps@[j]).0)
                    && wrapped@[wraps@[j].0] == *wraps@[j].1,
                model::fold(Some(u), deltas(out@)) is Some,
                ({
                    let now = model::fold(Some(u), deltas(out@))->0;
                    &&& now == model::User { passkeys: now.passkeys, ..middle }
                    &&& now.passkeys.dom() == u.passkeys.dom()
                    &&& forall|k: u128| #[trigger] now.passkeys.contains_key(k) ==> now.passkeys[k] == u.passkeys[k]
                        || now.passkeys[k] == goal[k]
                    &&& forall|j: int| 0 <= j < i ==> now.passkeys[(#[trigger] wraps@[j]).0] == goal[wraps@[j].0]
                }),
            decreases wraps.len() - i,
        {
            let (cred, v) = wraps[i];
            assert(wrapped@.contains_key(wraps@[i as int].0));
            let d = Delta::Rewrap { cred, wrapped: copy(v) };
            proof {
                let was = model::fold(Some(u), deltas(out@))->0;
                fold_push(Some(u), out@, d);
                assert(views(wrapped@).contains_key(cred));
                assert(was.passkeys.contains_key(cred));
                let then = model::Passkey { wrapped: d->Rewrap_wrapped@, ..was.passkeys[cred] };
                assert(then == goal[cred]);
                assert(was.passkeys.insert(cred, then).dom() =~= u.passkeys.dom());
            }
            out.push(d);
            i += 1;
        }
        proof {
            let last = model::fold(Some(u), deltas(out@))->0;
            assert forall|k: u128| goal.contains_key(k) implies last.passkeys[k] == #[trigger] goal[k] by {
                assert(wrapped@.contains_key(k));
                crate::table::gather_from(unref(wraps@), k);
                let j = choose|j: int| 0 <= j < wraps.len() && unref(wraps@)[j].0 == k && unref(wraps@)[j].1 == wrapped@[k];
                assert(wraps@[j].0 == k);
            }
            assert(last.passkeys =~= goal);
        }
        out
    }

    fn alter(u: Option<User>, d: Delta) -> (r: Option<User>)
        ensures
            opt(r) == model::alter(opt(u), d@),
    {
        let ghost before = opt(u);
        let ghost want = model::alter(before, d@);
        let r = match u {
            None => match d {
                Delta::Open { epoch, rev, profile, keys } => Some(
                    User {
                        epoch,
                        rev,
                        profile,
                        keys,
                        passkeys: Table::new(),
                        devices: Table::new(),
                        items: Table::new(),
                        asks: Table::new(),
                    },
                ),
                Delta::Join { rev, profile, keys, cred, passkey } => Some(
                    User {
                        epoch: 0,
                        rev,
                        profile,
                        keys,
                        passkeys: Table::new().insert(cred, passkey),
                        devices: Table::new(),
                        items: Table::new(),
                        asks: Table::new(),
                    },
                ),
                _ => None,
            },
            Some(mut u) => match d {
                Delta::Open { .. } | Delta::Join { .. } => Some(u),
                Delta::Leave => None,
                Delta::Profile { rev, profile } => Some(User { rev, profile, ..u }),
                Delta::Put { rev, id, item } => {
                    u.rev = rev;
                    u.items = u.items.insert(id, item);
                    Some(u)
                },
                Delta::Cut { rev, id } => {
                    u.rev = rev;
                    u.items = u.items.remove(id).0;
                    Some(u)
                },
                Delta::Login { dev, device, cred, used } => {
                    u.devices = u.devices.insert(dev, device);
                    let (keys, key) = u.passkeys.remove(cred);
                    u.passkeys = match key {
                        Some(key) => keys.insert(cred, Passkey { used, ..key }),
                        None => keys,
                    };
                    Some(u)
                },
                Delta::Enter { dev, device, rq } => {
                    u.devices = u.devices.insert(dev, device);
                    u.asks = u.asks.remove(rq).0;
                    Some(u)
                },
                Delta::DropDevice { dev } => {
                    u.devices = u.devices.remove(dev).0;
                    Some(u)
                },
                Delta::AddPasskey { cred, passkey } => {
                    u.passkeys = u.passkeys.insert(cred, passkey);
                    Some(u)
                },
                Delta::DropPasskey { cred } => {
                    u.passkeys = u.passkeys.remove(cred).0;
                    assert(views(u.passkeys@) =~= before->0.passkeys.remove(cred));
                    Some(u.end())
                },
                Delta::Rekey { rev, keys } => Some(User { rev, keys, ..u }.end()),
                Delta::Rewrap { cred, wrapped } => {
                    let (keys, key) = u.passkeys.remove(cred);
                    u.passkeys = match key {
                        Some(key) => keys.insert(cred, Passkey { wrapped, ..key }),
                        None => keys,
                    };
                    Some(u)
                },
                Delta::Ask { rq, ask, now } => {
                    let swept = User::sweep(u.asks, now);
                    u.asks = swept.insert(rq, ask);
                    assert(views(u.asks@) =~= views(swept@).insert(rq, ask@));
                    Some(u)
                },
                Delta::Answer { rq, key } => {
                    let (asks, ask) = u.asks.remove(rq);
                    u.asks = match (ask, key) {
                        (Some(ask), Some(key)) => asks.insert(rq, Ask { key: Some(key), ..ask }),
                        _ => asks,
                    };
                    Some(u)
                },
            },
        };
        proof {
            if r is Some && want is Some {
                assert(r->0@.passkeys =~= want->0.passkeys);
                assert(r->0@.devices =~= want->0.devices);
                assert(r->0@.items =~= want->0.items);
                assert(r->0@.asks =~= want->0.asks);
            }
        }
        r
    }
}

pub open spec fn opt(u: Option<User>) -> Option<model::User> {
    match u {
        Some(u) => Some(u@),
        None => None,
    }
}

impl State {
    pub fn new() -> (s: State)
        ensures
            s@ == Map::<u128, model::User>::empty(),
    {
        let s = State { users: Table::new() };
        assert(s@ =~= Map::<u128, model::User>::empty());
        s
    }

    /// What a request would do, and its answer. Changes nothing.
    pub fn decide(&self, r: Req, now: u64) -> (out: (Vec<Delta>, Resp))
        ensures
            ({
                let u = self@.get(model::subject(r@));
                let (change, resp) = model::decide(u, r@, now);
                says(u, out.0@, change) && out.1 == resp
            }),
    {
        let ghost want = model::decide(self@.get(model::subject(r@)), r@, now).0;
        proof {
            let u = self@.get(model::subject(r@));
            assert(deltas(Seq::<Delta>::empty()) =~= Seq::empty());
            if let model::Change::One(d) = want {
                fold_one(u, d);
            }
        }
        if now >= LIMIT {
            return (Vec::new(), Resp::Denied);
        }
        let uid = match &r {
            Req::Join { uid, .. } => *uid,
            Req::Login { by, .. } => by.uid,
            Req::Refresh { uid, .. } => *uid,
            Req::Knock { uid, .. } => *uid,
            Req::Enter { uid, .. } => *uid,
            Req::Authed { claims, .. } => claims.uid,
        };
        let u = match self.users.get(uid) {
            None => {
                return match r {
                    Req::Join { until, profile, keys, cred, passkey, .. } if now < until => (
                        one(Delta::Join { rev: now, profile, keys, cred, passkey }),
                        Resp::Done,
                    ),
                    _ => (Vec::new(), Resp::Denied),
                };
            },
            Some(u) => u,
        };
        if u.rev >= LIMIT || u.epoch >= LIMIT {
            return (Vec::new(), Resp::Denied);
        }
        match r {
            Req::Join { .. } => (Vec::new(), Resp::Denied),
            Req::Login { by, dev, device } => if u.good(&by, now) {
                (one(Delta::Login { dev, device, cred: by.cred, used: by.issued }), grant(uid, dev, u, now, Some(now)))
            } else {
                (Vec::new(), Resp::Denied)
            },
            Req::Refresh { dev, secret, .. } => match u.devices.get(dev) {
                Some(d) if same(d.secret.as_slice(), secret.as_slice()) => (Vec::new(), grant(uid, dev, u, now, None)),
                _ => (Vec::new(), Resp::Denied),
            },
            Req::Knock { rq, dev, code, info, .. } => if u.asks.has(rq) || !u.room(now) {
                (Vec::new(), Resp::Denied)
            } else {
                let ask = Ask { dev, code, until: now + ASK_LIFE, info, key: None };
                (one(Delta::Ask { rq, ask, now }), Resp::Done)
            },
            Req::Enter { rq, code, device, .. } => match u.admitted(rq, &code, now) {
                Some(dev) => (one(Delta::Enter { dev, device, rq }), grant(uid, dev, u, now, None)),
                None => (Vec::new(), Resp::Denied),
            },
            Req::Authed { claims, op } => if u.live(&claims, now) {
                u.decide_op(&claims, op, now)
            } else {
                (Vec::new(), Resp::Denied)
            },
        }
    }

    /// The only way state changes, for requests and for the log alike.
    pub fn alter(self, uid: u128, d: Delta) -> (s: State)
        ensures
            s@ == model::set(self@, uid, model::alter(self@.get(uid), d@)),
    {
        let ghost before = self@;
        let (users, u) = self.users.remove(uid);
        assert(opt(u) == before.get(uid));
        let s = State {
            users: match User::alter(u, d) {
                Some(u) => users.insert(uid, u),
                None => users,
            },
        };
        assert(s@ =~= model::set(before, uid, model::alter(before.get(uid), d@)));
        s
    }

    /// The user a live session belongs to. Handlers get no other view of a vault.
    pub fn session(&self, c: &Claims, now: u64) -> (u: Option<&User>)
        ensures
            u is Some <==> self@.contains_key(c.uid) && model::live(self@[c.uid], *c, now),
            u is Some ==> u->0@ == self@[c.uid],
    {
        match self.users.get(c.uid) {
            Some(u) if u.live(c, now) => Some(u),
            _ => None,
        }
    }

    /// Public key a passkey response must verify under.
    pub fn passkey(&self, uid: u128, cred: u128) -> (p: Option<&Passkey>)
        ensures
            match p {
                Some(p) => self@.contains_key(uid) && self@[uid].passkeys.contains_key(cred)
                    && self@[uid].passkeys[cred] == p@,
                None => !(self@.contains_key(uid) && self@[uid].passkeys.contains_key(cred)),
            },
    {
        match self.users.get(uid) {
            Some(u) => u.passkeys.get(cred),
            None => None,
        }
    }

    /// A request to join, for whoever knows its access code.
    pub fn ask(&self, uid: u128, rq: u128, code: &Vec<u8>) -> (a: Option<&Ask>)
        ensures
            a is Some ==> self@.contains_key(uid) && self@[uid].asks.contains_key(rq) && self@[uid].asks[rq] == a->0@
                && a->0.code@ == code@,
    {
        match self.users.get(uid) {
            Some(u) => match u.asks.get(rq) {
                Some(a) if same(a.code.as_slice(), code.as_slice()) => Some(a),
                _ => None,
            },
            None => None,
        }
    }

    /// Everyone, for building lookups at start and for snapshots.
    pub fn users(&self) -> (out: Vec<(u128, &User)>)
        ensures
            forall|j: int| 0 <= j < out.len() ==> self@.contains_key((#[trigger] out@[j]).0) && self@[out@[j].0]
                == out@[j].1@,
            forall|j: int, k: int| 0 <= j < k < out.len() ==> out@[j].0 != out@[k].0,
            forall|k: u128| self@.contains_key(k) ==> exists|j: int| 0 <= j < out.len() && (#[trigger] out@[j]).0 == k,
    {
        let out = self.users.pairs();
        proof {
            crate::table::pairs_cover(self.users@, out@);
            assert forall|j: int| 0 <= j < out.len() implies self@.contains_key((#[trigger] out@[j]).0) && self@[out@[j].0]
                == out@[j].1@ by {
                assert(self.users@.contains_key(out@[j].0));
            }
        }
        out
    }
}

} // verus!
