//! State, the log bytes that rebuild it, and how a restart reads them.
//!
//! file  = magic, blocks, zeros
//! block = SHA-384 of the rest, own offset, payload length, payload
//!
//! One block per batch: a batch is whole on disk or absent.

use crate::bytes::{copy, same};
use crate::crypto::{TAG, hash2, sha384};
use crate::model;
use crate::state::{Delta, Device, Item, Passkey, Req, Resp, State, User, deltas};
#[cfg(verus_keep_ghost)]
use crate::state::{opt, says};
use crate::wire::{self, Rec, encoded, encoded_all};
use vstd::bytes::*;
use vstd::prelude::*;
use vstd::slice::slice_subrange;

verus! {

broadcast use vstd::map::group_map_lemmas;

pub const HEAD: usize = TAG + 16;

pub const MAGIC: [u8; 16] = *b"NUTHATCH log 1\n\0";

pub open spec fn apply(s: model::State, r: Rec) -> model::State {
    model::set(s, r.0, model::alter(s.get(r.0), r.1))
}

/// state after a log, from nothing
pub open spec fn replay(rs: Seq<Rec>) -> model::State
    decreases rs.len(),
{
    if rs.len() == 0 {
        Map::empty()
    } else {
        apply(replay(rs.drop_last()), rs.last())
    }
}

/// what a restart keeps: everything but unanswered requests to join
pub open spec fn kept(s: model::State) -> model::State {
    s.map_values(|u: model::User| model::forget(Some(u))->0)
}

pub open spec fn sound(rs: Seq<Rec>) -> bool {
    forall|i: int| 0 <= i < rs.len() ==> wire::sound(#[trigger] rs[i])
}

pub open spec fn block(at: int, payload: Seq<u8>) -> Seq<u8> {
    let rest = spec_u64_to_le_bytes(at as u64) + spec_u64_to_le_bytes(payload.len() as u64) + payload;
    sha384(rest) + rest
}

pub open spec fn layout(at: int, bs: Seq<Seq<Rec>>) -> Seq<u8>
    decreases bs.len(),
{
    if bs.len() == 0 {
        Seq::empty()
    } else {
        let payload = encoded_all(bs[0]);
        block(at, payload) + layout(at + HEAD + payload.len(), bs.skip(1))
    }
}

pub open spec fn flat(bs: Seq<Seq<Rec>>) -> Seq<Rec>
    decreases bs.len(),
{
    if bs.len() == 0 {
        Seq::empty()
    } else {
        bs[0] + flat(bs.skip(1))
    }
}

/// a whole block starts here
pub open spec fn opens(b: Seq<u8>, at: int) -> bool {
    let len = spec_u64_from_le_bytes(b.subrange(TAG + 8, HEAD as int));
    &&& b.len() >= HEAD
    &&& spec_u64_from_le_bytes(b.subrange(TAG as int, TAG + 8)) == at
    &&& HEAD + len <= b.len()
    &&& b.take(TAG as int) == sha384(b.subrange(TAG as int, HEAD + len))
}

/// a file holding these blocks, then bytes that are no block
pub open spec fn written(file: Seq<u8>, bs: Seq<Seq<Rec>>, tail: Seq<u8>) -> bool {
    &&& file == MAGIC@ + layout(MAGIC@.len() as int, bs) + tail
    &&& !opens(tail, file.len() - tail.len())
    &&& forall|i: int| 0 <= i < bs.len() ==> sound(#[trigger] bs[i])
    &&& forall|m: Seq<u8>| (#[trigger] sha384(m)).len() == TAG
}

pub struct Engine {
    state: State,
    /// records decided but not yet in a block
    payload: Vec<u8>,
    synced: Ghost<Seq<Rec>>,
    fresh: Ghost<Seq<Rec>>,
}

pub struct Block {
    pub head: Vec<u8>,
    pub payload: Vec<u8>,
}

impl Block {
    pub open spec fn view(&self) -> Seq<u8> {
        self.head@ + self.payload@
    }
}

proof fn kept_apply(s: model::State, r: Rec)
    ensures
        kept(apply(s, r)) =~= if model::durable(r.1) { apply(kept(s), r) } else { kept(s) },
{
    let (x, d) = r;
    let (u, k) = (s.get(x), kept(s).get(x));
    assert(k == model::forget(u));
    let (v, w) = (model::alter(u, d), model::alter(k, d));
    if model::durable(d) {
        if v is Some && w is Some {
            assert(w->0.asks =~= Map::<u128, model::Ask>::empty());
        }
        assert(model::forget(v) == w);
    } else {
        assert(model::forget(v) == k);
    }
}

proof fn replay_push(rs: Seq<Rec>, r: Rec)
    ensures
        replay(rs.push(r)) == apply(replay(rs), r),
{
    assert(rs.push(r).drop_last() =~= rs);
}

impl Engine {
    #[verifier::type_invariant]
    spec fn well_formed(&self) -> bool {
        &&& self.payload@ == encoded_all(self.fresh@)
        &&& sound(self.fresh@)
        &&& kept(self.state@) == replay(self.synced@ + self.fresh@)
    }

    pub closed spec fn view(&self) -> model::State {
        self.state@
    }

    /// records in blocks so far
    pub closed spec fn log(&self) -> Seq<Rec> {
        self.synced@
    }

    /// records waiting for a block
    pub closed spec fn waiting(&self) -> Seq<Rec> {
        self.fresh@
    }

    pub fn new() -> (e: Engine)
        ensures
            e@ == Map::<u128, model::User>::empty(),
            e.log() == Seq::<Rec>::empty(),
            e.waiting() == Seq::<Rec>::empty(),
    {
        let state = State::new();
        proof {
            assert(kept(state@) =~= Map::empty());
            assert(Seq::<Rec>::empty() + Seq::<Rec>::empty() =~= Seq::empty());
        }
        Engine { state, payload: Vec::new(), synced: Ghost(Seq::empty()), fresh: Ghost(Seq::empty()) }
    }

    pub fn state(&self) -> (s: &State)
        ensures
            s@ == self@,
    {
        &self.state
    }

    /// Something must reach the disk before the answers leave.
    pub fn dirty(&self) -> bool {
        self.payload.len() > 0
    }

    /// One request: exactly `model::step`.
    pub fn serve(self, r: Req, now: u64) -> (out: (Engine, Resp))
        ensures
            (out.0@, out.1) == model::step(self@, r@, now),
            out.0.log() == self.log(),
    {
        proof { use_type_invariant(&self); }
        let ghost start = self@;
        let ghost x = model::subject(r@);
        let ghost change = model::decide(start.get(x), r@, now).0;
        let uid = match &r {
            Req::Join { uid, .. } => *uid,
            Req::Login { by, .. } => by.uid,
            Req::Refresh { uid, .. } => *uid,
            Req::Knock { uid, .. } => *uid,
            Req::Enter { uid, .. } => *uid,
            Req::Authed { claims, .. } => claims.uid,
        };
        let (ds, resp) = self.state.decide(r, now);
        let ghost all = ds@;
        let mut e = self;
        proof {
            assert(deltas(all.take(0)) =~= Seq::empty());
            assert(start =~= model::set(start, x, start.get(x)));
        }
        for d in it: ds
            invariant
                it.seq() == all,
                uid == x,
                e.log() == self.log(),
                e@ == model::set(start, x, model::fold(start.get(x), deltas(all.take(it.index@)))),
        {
            proof {
                let i = it.index@;
                assert(all.take(i + 1).drop_last() =~= all.take(i));
                assert(deltas(all.take(i + 1)).drop_last() =~= deltas(all.take(i)));
                assert(deltas(all.take(i + 1)).last() == all[i]@);
            }
            let ghost before = e@;
            e = e.record(uid, d);
            assert(e@ =~= model::set(start, x, model::fold(start.get(x), deltas(all.take(it.index@ + 1)))));
        }
        assert(all.take(all.len() as int) =~= all);
        (e, resp)
    }

    /// Writes a delta down, then does it.
    fn record(self, uid: u128, d: Delta) -> (e: Engine)
        ensures
            e@ == apply(self@, (uid, d@)),
            e.log() == self.log(),
    {
        proof {
            use_type_invariant(&self);
            kept_apply(self@, (uid, d@));
        }
        let ghost r = (uid, d@);
        let ghost before = self.fresh@;
        let mut payload = self.payload;
        let mut fresh = self.fresh;
        if !matches!(d, Delta::Ask { .. } | Delta::Answer { .. }) {
            wire::put(&mut payload, uid, &d);
            proof {
                wire::encoded_append(before, seq![r]);
                wire::encoded_one(r);
                fresh@ = before.push(r);
                assert(before + seq![r] =~= before.push(r));
                replay_push(self.synced@ + before, r);
                assert(self.synced@ + before.push(r) =~= (self.synced@ + before).push(r));
            }
        }
        Engine { state: self.state.alter(uid, d), payload, synced: self.synced, fresh }
    }

    /// Takes what is waiting as one block for this offset. The caller appends it, syncs, then answers.
    pub fn seal(self, at: u64) -> (out: (Engine, Block))
        ensures
            out.0@ == self@,
            out.0.log() == self.log() + self.waiting(),
            out.0.waiting() == Seq::<Rec>::empty(),
            out.1@ == block(at as int, encoded_all(self.waiting())),
    {
        proof { use_type_invariant(&self); }
        let ghost synced = self.synced@ + self.fresh@;
        assert(synced + Seq::<Rec>::empty() =~= synced);
        let block = enclose(at, self.payload);
        (Engine { state: self.state, payload: Vec::with_capacity(4096), synced: Ghost(synced), fresh: Ghost(Seq::empty()) }, block)
    }

    /// The whole state as one block for a new file, in place of the log so far.
    pub fn compact(self) -> (out: (Engine, Block))
        ensures
            out.0@ == self@,
            out.0.waiting() == Seq::<Rec>::empty(),
            sound(out.0.log()),
            out.1@ == block(MAGIC@.len() as int, encoded_all(out.0.log())),
    {
        let (payload, log) = snapshot(&self.state);
        assert(log@ + Seq::<Rec>::empty() =~= log@);
        let block = enclose(16, payload);
        (Engine { state: self.state, payload: Vec::with_capacity(4096), synced: log, fresh: Ghost(Seq::empty()) }, block)
    }
}

fn enclose(at: u64, payload: Vec<u8>) -> (b: Block)
    ensures
        b@ == block(at as int, payload@),
        b.head.len() == HEAD,
{
    proof { lemma_auto_spec_u64_to_from_le_bytes(); }
    let mut place = u64_to_le_bytes(at);
    place.extend_from_slice(u64_to_le_bytes(payload.len() as u64).as_slice());
    let mut head = hash2(place.as_slice(), payload.as_slice());
    head.extend_from_slice(place.as_slice());
    let b = Block { head, payload };
    assert(place@ =~= spec_u64_to_le_bytes(at) + spec_u64_to_le_bytes(payload@.len() as u64));
    assert(b@ =~= block(at as int, payload@));
    b
}

/// Appends a record to a snapshot.
fn note(out: &mut Vec<u8>, log: &mut Ghost<Seq<Rec>>, uid: u128, d: Delta)
    requires
        model::durable(d@),
        old(out)@ == encoded_all(old(log)@),
        sound(old(log)@),
    ensures
        final(out)@ == encoded_all(final(log)@),
        sound(final(log)@),
        final(log)@ == old(log)@.push((uid, d@)),
        replay(final(log)@) == apply(replay(old(log)@), (uid, d@)),
{
    let ghost r = (uid, d@);
    let ghost before = log@;
    wire::put(out, uid, &d);
    proof {
        wire::encoded_append(before, seq![r]);
        wire::encoded_one(r);
        assert(before + seq![r] =~= before.push(r));
        replay_push(before, r);
        log@ = before.push(r);
    }
}

fn snapshot(s: &State) -> (out: (Vec<u8>, Ghost<Seq<Rec>>))
    ensures
        out.0@ == encoded_all(out.1@),
        sound(out.1@),
        replay(out.1@) == kept(s@),
{
    let mut out = Vec::new();
    let mut log: Ghost<Seq<Rec>> = Ghost(Seq::empty());
    let users = s.users();
    let ghost want = kept(s@);
    let mut i = 0;
    assert(replay(log@) =~= Map::empty());
    while i < users.len()
        invariant
            i <= users.len(),
            out@ == encoded_all(log@),
            sound(log@),
            want == kept(s@),
            forall|j: int| 0 <= j < users.len() ==> s@.contains_key((#[trigger] users@[j]).0) && s@[users@[j].0]
                == users@[j].1@,
            forall|j: int, k: int| 0 <= j < k < users.len() ==> users@[j].0 != users@[k].0,
            forall|k: u128| s@.contains_key(k) ==> exists|j: int| 0 <= j < users.len() && (#[trigger] users@[j]).0 == k,
            forall|k: u128| #[trigger] replay(log@).contains_key(k) <==> exists|j: int|
                0 <= j < i && (#[trigger] users@[j]).0 == k,
            forall|k: u128| #[trigger] replay(log@).contains_key(k) ==> want.contains_key(k) && replay(log@)[k] == want[k],
        decreases users.len() - i,
    {
        let (uid, u) = users[i];
        let ghost before = replay(log@);
        assert(s@.contains_key(users@[i as int].0));
        proof {
            if before.contains_key(uid) {
                let j = choose|j: int| 0 <= j < i && (#[trigger] users@[j]).0 == uid;
                assert(users@[j].0 != users@[i as int].0);
            }
        }
        save(&mut out, &mut log, uid, u);
        proof {
            let after = replay(log@);
            assert(after == before.insert(uid, want[uid]));
            assert forall|k: u128| #[trigger] after.contains_key(k) <==> exists|j: int|
                0 <= j < i + 1 && (#[trigger] users@[j]).0 == k by {
                if after.contains_key(k) {
                    if k == uid {
                        assert(users@[i as int].0 == k);
                    } else {
                        let j = choose|j: int| 0 <= j < i && (#[trigger] users@[j]).0 == k;
                        assert(users@[j].0 == k);
                    }
                }
            }
        }
        i += 1;
    }
    assert(replay(log@) =~= want);
    (out, log)
}

/// One user as records: account, passkeys, devices, items.
#[verifier::loop_isolation(false)]
fn save(out: &mut Vec<u8>, log: &mut Ghost<Seq<Rec>>, uid: u128, u: &User)
    requires
        old(out)@ == encoded_all(old(log)@),
        sound(old(log)@),
        !replay(old(log)@).contains_key(uid),
    ensures
        final(out)@ == encoded_all(final(log)@),
        sound(final(log)@),
        replay(final(log)@) == replay(old(log)@).insert(uid, model::forget(Some(u@))->0),
{
    let ghost others = replay(log@);
    let ghost want = model::forget(Some(u@))->0;
    note(out, log, uid, Delta::Open { epoch: u.epoch, rev: u.rev, profile: copy(&u.profile), keys: copy(&u.keys) });
    let ghost base = replay(log@)[uid];
    assert(replay(log@) =~= others.insert(uid, base));

    let list = u.passkeys.pairs();
    let ghost mut done: Map<u128, model::Passkey> = Map::empty();
    let mut i = 0;
    while i < list.len()
        invariant
            i <= list.len(),
            out@ == encoded_all(log@),
            sound(log@),
            replay(log@) == others.insert(uid, model::User { passkeys: done, ..base }),
            forall|k: u128| #[trigger] done.contains_key(k) ==> want.passkeys.contains_key(k) && done[k] == want.passkeys[k],
            forall|j: int| 0 <= j < i ==> done.contains_key((#[trigger] list@[j]).0),
        decreases list.len() - i,
    {
        let (cred, p) = list[i];
        assert(u.passkeys@.contains_key(list@[i as int].0));
        let passkey = Passkey { used: p.used, public: copy(&p.public), info: copy(&p.info), wrapped: copy(&p.wrapped) };
        assert(passkey@ == want.passkeys[cred]);
        note(out, log, uid, Delta::AddPasskey { cred, passkey });
        proof {
            done = done.insert(cred, want.passkeys[cred]);
            assert(replay(log@) =~= others.insert(uid, model::User { passkeys: done, ..base }));
        }
        i += 1;
    }
    proof {
        crate::table::pairs_cover(u.passkeys@, list@);
        assert(done =~= want.passkeys);
    }

    let ghost base = model::User { passkeys: want.passkeys, ..base };
    let list = u.devices.pairs();
    let ghost mut done: Map<u128, model::Device> = Map::empty();
    let mut i = 0;
    while i < list.len()
        invariant
            i <= list.len(),
            out@ == encoded_all(log@),
            sound(log@),
            replay(log@) == others.insert(uid, model::User { devices: done, ..base }),
            forall|k: u128| #[trigger] done.contains_key(k) ==> want.devices.contains_key(k) && done[k] == want.devices[k],
            forall|j: int| 0 <= j < i ==> done.contains_key((#[trigger] list@[j]).0),
        decreases list.len() - i,
    {
        let (dev, d) = list[i];
        assert(u.devices@.contains_key(list@[i as int].0));
        let device = Device { secret: copy(&d.secret), info: copy(&d.info) };
        assert(device@ == want.devices[dev]);
        note(out, log, uid, Delta::Enter { dev, device, rq: 0 });
        proof {
            done = done.insert(dev, want.devices[dev]);
            assert(base.asks.remove(0) =~= base.asks);
            assert(replay(log@) =~= others.insert(uid, model::User { devices: done, ..base }));
        }
        i += 1;
    }
    proof {
        crate::table::pairs_cover(u.devices@, list@);
        assert(done =~= want.devices);
    }

    let ghost base = model::User { devices: want.devices, ..base };
    let list = u.items.pairs();
    let ghost mut done: Map<u128, model::Item> = Map::empty();
    let mut i = 0;
    while i < list.len()
        invariant
            i <= list.len(),
            out@ == encoded_all(log@),
            sound(log@),
            replay(log@) == others.insert(uid, model::User { items: done, ..base }),
            forall|k: u128| #[trigger] done.contains_key(k) ==> want.items.contains_key(k) && done[k] == want.items[k],
            forall|j: int| 0 <= j < i ==> done.contains_key((#[trigger] list@[j]).0),
        decreases list.len() - i,
    {
        let (id, it) = list[i];
        assert(u.items@.contains_key(list@[i as int].0));
        let item = Item { rev: it.rev, blob: copy(&it.blob) };
        assert(item@ == want.items[id]);
        note(out, log, uid, Delta::Put { rev: u.rev, id, item });
        proof {
            done = done.insert(id, want.items[id]);
            assert(replay(log@) =~= others.insert(uid, model::User { items: done, ..base }));
        }
        i += 1;
    }
    proof {
        crate::table::pairs_cover(u.items@, list@);
        assert(done =~= want.items);
        assert(model::User { items: done, ..base } == want);
    }
}

pub enum Fault {
    /// not a Nuthatch log, or one from a newer version
    Foreign,
    /// a block is damaged and a later one is whole: synced data is gone
    Damaged { at: usize },
}

pub struct Recovered {
    pub engine: Engine,
    /// offset after the last whole block
    pub end: usize,
    /// a batch was cut short; nobody was told it succeeded
    pub torn: bool,
}

/// Length of the payload of the block here, if a whole one starts here.
fn opened(buf: &[u8], at: usize) -> (len: Option<usize>)
    requires
        at <= buf.len(),
    ensures
        len is Some == opens(buf@.skip(at as int), at as int),
        len is Some ==> at + HEAD + len->0 <= buf.len() && len->0 == spec_u64_from_le_bytes(
            buf@.skip(at as int).subrange(TAG + 8, HEAD as int),
        ),
{
    let ghost b = buf@.skip(at as int);
    if buf.len() - at < HEAD {
        return None;
    }
    assert(b.subrange(TAG as int, TAG + 8) =~= buf@.subrange(at + TAG, at + TAG + 8));
    if u64_from_le_bytes(slice_subrange(buf, at + TAG, at + TAG + 8)) != at as u64 {
        return None;
    }
    assert(b.subrange(TAG + 8, HEAD as int) =~= buf@.subrange(at + TAG + 8, at + HEAD));
    let len = u64_from_le_bytes(slice_subrange(buf, at + TAG + 8, at + HEAD));
    if len > (buf.len() - at - HEAD) as u64 {
        return None;
    }
    let len = len as usize;
    let place = slice_subrange(buf, at + TAG, at + HEAD);
    let hash = hash2(place, slice_subrange(buf, at + HEAD, at + HEAD + len));
    assert(place@ + buf@.subrange(at + HEAD, at + HEAD + len) =~= b.subrange(TAG as int, HEAD + len));
    assert(b.take(TAG as int) =~= buf@.subrange(at as int, at + TAG));
    if same(hash.as_slice(), slice_subrange(buf, at, at + TAG)) {
        Some(len)
    } else {
        None
    }
}

/// Replays the records of one block onto a state.
#[verifier::loop_isolation(false)]
fn load(payload: &[u8], state: State, log: Ghost<Seq<Rec>>, Ghost(recs): Ghost<Seq<Rec>>) -> (out: Option<
    (State, Ghost<Seq<Rec>>),
>)
    requires
        state@ == replay(log@),
        all_durable(log@),
    ensures
        match out {
            Some((s, l)) => s@ == replay(l@) && all_durable(l@),
            None => true,
        },
        sound(recs) && payload@ == encoded_all(recs) ==> out is Some && ({
            let (_, l) = out->0;
            l@ == log@ + recs
        }),
{
    let ghost holds = sound(recs) && payload@ == encoded_all(recs);
    let ghost before = log@;
    let mut state = state;
    let mut log = log;
    let mut p = 0;
    let ghost mut j: int = 0;
    proof {
        assert(payload@.skip(0) =~= payload@);
        assert(recs.skip(0) =~= recs);
        assert(recs.take(0) =~= Seq::empty());
        assert(before + recs.take(0) =~= before);
    }
    while p < payload.len()
        invariant
            p <= payload.len(),
            state@ == replay(log@),
            all_durable(log@),
            holds ==> {
                &&& 0 <= j <= recs.len()
                &&& payload@.skip(p as int) =~= encoded_all(recs.skip(j))
                &&& log@ =~= before + recs.take(j)
            },
        decreases payload.len() - p,
    {
        let ghost rest = recs.skip(j);
        let ghost want = rest[0];
        proof {
            if holds {
                assert(payload@.skip(p as int).len() > 0);
                assert(rest.len() > 0);
                assert(want == recs[j]);
                assert(rest.skip(1) =~= recs.skip(j + 1));
            }
        }
        let read = match wire::get(payload, p, Ghost(want), Ghost(encoded_all(rest.skip(1)))) {
            Some(read) => read,
            None => return None,
        };
        let ghost r = (read.uid, read.delta@);
        p = read.next;
        state = state.alter(read.uid, read.delta);
        proof {
            replay_push(log@, r);
            log@ = log@.push(r);
            if holds {
                assert(recs.take(j + 1) =~= recs.take(j).push(recs[j]));
            }
            j = j + 1;
        }
    }
    proof {
        if holds {
            assert(payload@.skip(p as int) =~= Seq::empty());
            if recs.skip(j).len() > 0 {
                assert(encoded(recs.skip(j)[0]).len() > 0);
            }
            assert(recs.take(j) =~= recs);
        }
    }
    Some((state, log))
}

pub open spec fn all_durable(rs: Seq<Rec>) -> bool {
    forall|i: int| 0 <= i < rs.len() ==> model::durable((#[trigger] rs[i]).1)
}

/// Reads a log. Whatever the bytes, the state is what the records read say; when the file holds `bs`, those are
/// exactly the records of `bs`.
#[verifier::loop_isolation(false)]
pub fn recover(buf: &[u8], Ghost(bs): Ghost<Seq<Seq<Rec>>>, Ghost(tail): Ghost<Seq<u8>>) -> (r: Result<Recovered, Fault>)
    ensures
        r is Ok ==> r->Ok_0.engine@ == replay(r->Ok_0.engine.log()) && r->Ok_0.engine.waiting() == Seq::<Rec>::empty(),
        written(buf@, bs, tail) ==> match r {
            Ok(r) => r.engine.log() == flat(bs) && r.end == buf.len() - tail.len(),
            // only bytes after the end can look like a later block
            Err(f) => f is Damaged,
        },
{
    let ghost holds = written(buf@, bs, tail);
    let start = 16;
    proof {
        if holds {
            assert(buf@.take(16) =~= MAGIC@);
            assert(buf@.skip(16) =~= layout(16, bs) + tail);
        }
        assert(bs.skip(0) =~= bs);
        lemma_auto_spec_u64_to_from_le_bytes();
    }
    if buf.len() < start || !same(slice_subrange(buf, 0, start), MAGIC.as_slice()) {
        return Err(Fault::Foreign);
    }
    let mut state = State::new();
    let mut log: Ghost<Seq<Rec>> = Ghost(Seq::empty());
    let mut at = start;
    let ghost mut i: int = 0;
    proof {
        assert(state@ =~= replay(log@));
        assert(flat(bs) =~= log@ + flat(bs.skip(0)));
    }
    #[verifier::allow_complex_invariants]
    loop
        invariant
            start <= at <= buf.len(),
            state@ == replay(log@),
            all_durable(log@),
            holds ==> {
                &&& 0 <= i <= bs.len()
                &&& buf@.skip(at as int) =~= layout(at as int, bs.skip(i)) + tail
                &&& flat(bs) =~= log@ + flat(bs.skip(i))
            },
        ensures
            holds ==> bs.skip(i).len() == 0,
        decreases buf.len() - at,
    {
        let ghost left = bs.skip(i);
        let ghost recs = left[0];
        let ghost here = buf@.skip(at as int);
        let ghost body = encoded_all(recs);
        proof {
            if holds && left.len() > 0 {
                block_opens(at as int, body, layout(at + HEAD + body.len(), left.skip(1)) + tail);
                assert(here =~= block(at as int, body) + (layout(at + HEAD + body.len(), left.skip(1)) + tail));
                assert(left.skip(1) =~= bs.skip(i + 1));
                assert(recs == bs[i]);
            }
            if holds && left.len() == 0 {
                assert(here =~= tail);
            }
        }
        let len = match opened(buf, at) {
            Some(len) => len,
            None => break,
        };
        let payload = slice_subrange(buf, at + HEAD, at + HEAD + len);
        proof {
            if holds {
                assert(payload@ =~= body) by {
                    assert(payload@ =~= here.subrange(HEAD as int, HEAD + len));
                }
                assert(recs.skip(0) =~= recs);
            }
        }
        let ghost before = log@;
        let (next, more) = match load(payload, state, log, Ghost(recs)) {
            Some(loaded) => loaded,
            None => return Err(Fault::Foreign),
        };
        state = next;
        log = more;
        proof {
            if holds {
                assert(log@ == before + recs);
                assert(flat(left) == recs + flat(left.skip(1)));
                assert(buf@.skip(at + HEAD + len) =~= here.skip(HEAD + len));
            }
            i = i + 1;
        }
        at += HEAD + len;
    }
    proof {
        if holds {
            assert(buf@.skip(at as int) =~= tail);
            assert(flat(bs) =~= log@);
        }
        assert(log@ + Seq::<Rec>::empty() =~= log@);
        replayed_is_kept(log@);
    }
    let end = at;
    let engine = Engine { state, payload: Vec::with_capacity(4096), synced: log, fresh: Ghost(Seq::empty()) };
    let mut torn = false;
    while at < buf.len()
        invariant
            end <= at <= buf.len(),
        decreases buf.len() - at,
    {
        if buf[at] != 0 {
            torn = true;
        }
        if torn && at > end && opened(buf, at).is_some() {
            return Err(Fault::Damaged { at: end });
        }
        at += 1;
    }
    Ok(Recovered { engine, end, torn })
}

proof fn block_opens(at: int, payload: Seq<u8>, rest: Seq<u8>)
    requires
        0 <= at <= u64::MAX,
        payload.len() <= u64::MAX,
        forall|m: Seq<u8>| (#[trigger] sha384(m)).len() == TAG,
    ensures
        opens(block(at, payload) + rest, at),
        spec_u64_from_le_bytes((block(at, payload) + rest).subrange(TAG + 8, HEAD as int)) == payload.len(),
        block(at, payload).len() == HEAD + payload.len(),
        (block(at, payload) + rest).subrange(HEAD as int, HEAD + payload.len()) == payload,
{
    lemma_auto_spec_u64_to_from_le_bytes();
    let b = block(at, payload) + rest;
    let (a, l) = (spec_u64_to_le_bytes(at as u64), spec_u64_to_le_bytes(payload.len() as u64));
    let inner = a + l + payload;
    assert(b.subrange(TAG as int, TAG + 8) =~= a);
    assert(b.subrange(TAG + 8, HEAD as int) =~= l);
    assert(b.take(TAG as int) =~= sha384(inner));
    assert(b.subrange(TAG as int, HEAD + payload.len()) =~= inner);
    assert(b.subrange(HEAD as int, HEAD + payload.len()) =~= payload);
}

/// a replayed log without asks has nothing to forget
proof fn replayed_is_kept(rs: Seq<Rec>)
    requires
        all_durable(rs),
    ensures
        kept(replay(rs)) == replay(rs),
    decreases rs.len(),
{
    if rs.len() == 0 {
        assert(kept(replay(rs)) =~= replay(rs));
    } else {
        let init = rs.drop_last();
        assert(all_durable(init)) by {
            assert forall|i: int| 0 <= i < init.len() implies model::durable((#[trigger] init[i]).1) by {
                assert(init[i] == rs[i]);
            }
        }
        replayed_is_kept(init);
        assert(model::durable(rs[rs.len() - 1].1));
        kept_apply(replay(init), rs.last());
    }
}

} // verus!
