//! Users in memory, and the rows that rebuild each.
//!
//! A user's rows have versions one apart. The first holds the whole user, each later one what changed since.
//!
//! row     = format, kind, BLAKE3 of (format, kind, user, version, payload), payload
//! payload = records, as in `wire.rs`
//!
//! What is in memory is a copy: a user may be dropped and opened again at any time between two saves.

#[cfg(verus_keep_ghost)]
use crate::crypto::hash_of;
use crate::crypto::{TAG, hash2};
use crate::model;
use crate::state::{Ask, Claims, Delta, Device, Item, Passkey, Req, Resp, State, User};
#[cfg(verus_keep_ghost)]
use crate::state::{deltas, opt, says, views};
#[cfg(verus_keep_ghost)]
use crate::stdlib::group_bytes_eq;
use crate::table::Table;
use crate::wire;
#[cfg(verus_keep_ghost)]
use crate::wire::{encoded, encoded_all};
use vstd::bytes::*;
use vstd::prelude::*;
use vstd::slice::{slice_subrange, slice_to_vec};

verus! {

broadcast use {vstd::map::group_map_lemmas, group_bytes_eq};

/// How rows are written. Another number for every change to it.
pub const FORMAT: u8 = 1;

pub const HEAD: usize = 2 + TAG;

/// Bytes of changes worth another copy of the whole user.
const SLACK: u64 = 1 << 20;

/// A row is one value, and PostgreSQL takes values up to 1 GiB.
const LARGEST: u64 = 512 << 20;

pub open spec fn start(uid: u128, version: u64, first: bool) -> Seq<u8> {
    seq![FORMAT, if first { 0u8 } else { 1u8 }] + spec_u128_to_le_bytes(uid) + spec_u64_to_le_bytes(version)
}

pub open spec fn row(uid: u128, version: u64, first: bool, payload: Seq<u8>) -> Seq<u8> {
    let start = start(uid, version, first);
    start.take(2) + hash_of(start + payload) + payload
}

/// Nothing is missing between the first row and the last, and each is as it was written, in its place. Assumes that
/// no two texts have one hash.
pub open spec fn intact(uid: u128, rows: Seq<(u64, Seq<u8>)>) -> bool {
    forall|i: int| 0 <= i < rows.len() ==> (#[trigger] rows[i]).0 == rows[0].0 + i && rows[i].1.len() >= HEAD
        && rows[i].1 == row(uid, rows[i].0, i == 0, rows[i].1.skip(HEAD as int))
}

/// these rows hold these changes, one run in each
pub open spec fn written(uid: u128, rows: Seq<(u64, Seq<u8>)>, runs: Seq<Seq<model::Delta>>) -> bool {
    &&& rows.len() == runs.len()
    &&& forall|i: int| 0 <= i < rows.len() ==> (#[trigger] rows[i]).0 == rows[0].0 + i && rows[i].0 > 0 && holds(
        uid,
        rows[i],
        i == 0,
        runs[i],
    )
}

pub open spec fn holds(uid: u128, r: (u64, Seq<u8>), first: bool, run: Seq<model::Delta>) -> bool {
    &&& r.1 == row(uid, r.0, first, encoded_all(run))
    &&& r.1.len() == HEAD + encoded_all(run).len()
    &&& sound(run)
}

pub open spec fn sound(ds: Seq<model::Delta>) -> bool {
    forall|i: int| 0 <= i < ds.len() ==> wire::fits(#[trigger] ds[i])
}

/// the user these changes make, from nothing
pub open spec fn replay(runs: Seq<Seq<model::Delta>>) -> Option<model::User>
    decreases runs.len(),
{
    if runs.len() == 0 {
        None
    } else {
        model::fold(replay(runs.drop_last()), runs.last())
    }
}

#[cfg_attr(not(verus_keep_ghost), expect(dead_code, reason = "the proofs read the rest"))]
struct Log {
    /// of the newest row; zero without rows
    version: u64,
    /// how the newest row begins
    tip: Vec<u8>,
    /// bytes of the first row, and of those after it
    base: u64,
    grown: u64,
    /// there is a user after the newest row
    there: bool,
    /// changes for the next row
    payload: Vec<u8>,
    fresh: Ghost<Seq<model::Delta>>,
    then: Ghost<Option<model::User>>,
    /// the rows, if this program wrote them, and what they hold
    known: Ghost<bool>,
    rows: Ghost<Seq<(u64, Seq<u8>)>>,
    runs: Ghost<Seq<Seq<model::Delta>>>,
}

impl Log {
    spec fn rebuilds(&self, uid: u128, u: Option<model::User>) -> bool {
        &&& model::fold(self.then@, self.fresh@) == u
        &&& self.payload@ == encoded_all(self.fresh@)
        &&& sound(self.fresh@)
        &&& self.there == (self.then@ is Some)
        &&& self.known@ ==> {
            &&& written(uid, self.rows@, self.runs@)
            &&& replay(self.runs@) == self.then@
            &&& self.version == if self.rows@.len() == 0 { 0 } else { self.rows@.last().0 }
        }
    }
}

pub struct Engine {
    state: State,
    /// one for each user in memory, and for each who is known not to exist
    logs: Table<Log>,
}

pub struct Row {
    pub version: u64,
    pub head: Vec<u8>,
    pub payload: Vec<u8>,
}

impl Row {
    pub open spec fn view(&self) -> (u64, Seq<u8>) {
        (self.version, self.head@ + self.payload@)
    }
}

/// What is to be saved of one user.
pub struct Sealed {
    pub row: Row,
    /// The whole user. Takes the place of `row` and of all rows before it.
    pub whole: Option<Row>,
    /// whether there was a user before, and is one after
    pub before: bool,
    pub after: bool,
}

/// Why rows cannot be read.
pub struct Fault {
    pub version: u64,
    /// a later release wrote it
    pub newer: bool,
}

proof fn fold_push(u: Option<model::User>, ds: Seq<model::Delta>, d: model::Delta)
    ensures
        model::fold(u, ds.push(d)) == model::alter(model::fold(u, ds), d),
{
    assert(ds.push(d).drop_last() =~= ds);
}

/// Appends a record.
fn note(out: &mut Vec<u8>, log: &mut Ghost<Seq<model::Delta>>, d: &Delta)
    requires
        old(out)@ == encoded_all(old(log)@),
        sound(old(log)@),
    ensures
        final(out)@ == encoded_all(final(log)@),
        sound(final(log)@),
        final(log)@ == old(log)@.push(d@),
        forall|u: Option<model::User>| #[trigger]
            model::fold(u, final(log)@) == model::alter(model::fold(u, old(log)@), d@),
{
    let ghost before = log@;
    wire::put(out, d);
    proof {
        wire::encoded_append(before, seq![d@]);
        wire::encoded_one(d@);
        assert(before + seq![d@] =~= before.push(d@));
        log@ = before.push(d@);
        assert forall|u: Option<model::User>| #[trigger]
            model::fold(u, log@) == model::alter(model::fold(u, before), d@) by {
            fold_push(u, before, d@);
        }
    }
}

impl Engine {
    #[verifier::type_invariant]
    spec fn well_formed(&self) -> bool {
        &&& forall|x: u128| #[trigger] self.logs@.contains_key(x) ==> self.logs@[x].rebuilds(x, self.state@.get(x))
        &&& forall|x: u128| #[trigger] self.state@.contains_key(x) ==> self.logs@.contains_key(x)
    }

    /// the users in memory
    pub closed spec fn view(&self) -> model::State {
        self.state@
    }

    /// in memory, or known not to exist
    pub closed spec fn has(&self, x: u128) -> bool {
        self.logs@.contains_key(x)
    }

    /// all that is in memory is as in `all`
    pub open spec fn copies(&self, all: model::State) -> bool {
        forall|x: u128| #[trigger] self.has(x) ==> self@.get(x) == all.get(x)
    }

    /// The database holds these rows once all that was sealed is saved, or a folding of them.
    pub closed spec fn rows(&self, x: u128) -> Seq<(u64, Seq<u8>)> {
        self.logs@[x].rows@
    }

    pub closed spec fn runs(&self, x: u128) -> Seq<Seq<model::Delta>> {
        self.logs@[x].runs@
    }

    /// This program wrote the rows, and `open` makes this user of them.
    pub open spec fn saves(&self, x: u128, u: Option<model::User>) -> bool {
        self.known(x) && written(x, self.rows(x), self.runs(x)) && replay(self.runs(x)) == u
    }

    pub closed spec fn known(&self, x: u128) -> bool {
        self.logs@[x].known@
    }

    /// everyone but x is as in `old`
    pub open spec fn differs_only_at(&self, old: Engine, x: u128) -> bool {
        forall|y: u128| y != x ==> {
            &&& #[trigger] self.has(y) == old.has(y)
            &&& self@.get(y) == old@.get(y)
            &&& self.rows(y) == old.rows(y)
            &&& self.runs(y) == old.runs(y)
            &&& self.known(y) == old.known(y)
        }
    }

    pub fn new() -> (e: Engine)
        ensures
            forall|x: u128| !e.has(x),
    {
        Engine { state: State::new(), logs: Table::new() }
    }

    /// The users, if this one is known. Without an answer, open it first.
    pub fn at(&self, uid: u128) -> (s: Option<&State>)
        ensures
            s is Some == self.has(uid),
            s is Some ==> s->0@ == self@,
    {
        if self.logs.has(uid) { Some(&self.state) } else { None }
    }

    /// The user a live session belongs to, if in memory.
    pub fn session(&self, c: &Claims, now: u64) -> (u: Option<&User>)
        ensures
            u is Some <==> self@.contains_key(c.uid) && model::live(self@[c.uid], *c, now),
            u is Some ==> u->0@ == self@[c.uid],
    {
        self.state.session(c, now)
    }

    /// One request: exactly `model::step`. No answer if the user is not in memory. With the answer comes whether
    /// there is something to save.
    pub fn serve(self, r: Req, now: u64) -> (out: (Engine, Option<(Resp, bool)>))
        ensures
            out.1 is Some == self.has(model::subject(r@)),
            out.1 is Some ==> (out.0@, (out.1->0).0) == model::step(self@, r@, now),
            out.1 is None ==> out.0@ == self@,
            forall|x: u128| #[trigger] out.0.has(x) == self.has(x),
            forall|x: u128| #[trigger] out.0.rows(x) == self.rows(x),
            forall|x: u128| #[trigger] out.0.runs(x) == self.runs(x),
            forall|x: u128| #[trigger] out.0.known(x) == self.known(x),
    {
        proof { use_type_invariant(&self); }
        let uid = r.subject();
        let ghost u = self@.get(uid);
        let ghost change = model::decide(u, r@, now).0;
        let (ds, resp) = self.state.decide(r, now);
        let ghost all = ds@;
        if ds.len() == 0 {
            assert(deltas(all) =~= Seq::empty());
            assert(model::set(self@, uid, u) =~= self@);
            // only then can it be that nothing is known of the user
            if matches!(resp, Resp::Denied) && !self.logs.has(uid) {
                return (self, None);
            }
            return (self, Some((resp, false)));
        }
        let (state, mut user) = self.state.take(uid);
        let (logs, log) = self.logs.remove(uid);
        let mut log = match log {
            Some(log) => log,
            None => {
                let e = Engine { state: state.put(uid, user), logs };
                assert(e@ =~= self@);
                assert(self.logs@.remove(uid) =~= self.logs@);
                return (e, None);
            },
        };
        let ghost was = log;
        let mut payload = log.payload;
        let mut fresh = log.fresh;
        proof {
            assert(deltas(all.take(0)) =~= Seq::empty());
        }
        for d in it: ds
            invariant
                it.seq() == all,
                opt(user) == model::fold(u, deltas(all.take(it.index@))),
                payload@ == encoded_all(fresh@),
                sound(fresh@),
                model::fold(was.then@, fresh@) == opt(user),
        {
            proof {
                let i = it.index@;
                assert(all.take(i + 1).drop_last() =~= all.take(i));
                assert(deltas(all.take(i + 1)).drop_last() =~= deltas(all.take(i)));
                assert(deltas(all.take(i + 1)).last() == all[i]@);
            }
            note(&mut payload, &mut fresh, &d);
            user = User::alter(user, d);
        }
        assert(all.take(all.len() as int) =~= all);
        log.payload = payload;
        log.fresh = fresh;
        let e = Engine { state: state.put(uid, user), logs: logs.insert(uid, log) };
        assert(e@ =~= model::set(self@, uid, opt(user)));
        (e, Some((resp, true)))
    }

    /// Of the user's newest row. Zero without any.
    pub fn version(&self, uid: u128) -> u64 {
        match self.logs.get(uid) {
            Some(log) => log.version,
            None => 0,
        }
    }

    /// How the user's newest row begins: no other row begins like it.
    pub fn tip(&self, uid: u128) -> &[u8] {
        match self.logs.get(uid) {
            Some(log) => log.tip.as_slice(),
            None => &[],
        }
    }

    /// Takes what waits as the user's next row. The caller saves it, then answers.
    pub fn seal(self, uid: u128) -> (out: (Engine, Option<Sealed>))
        ensures
            out.0@ == self@,
            out.0.has(uid) == self.has(uid),
            out.0.differs_only_at(self, uid),
            match out.1 {
                None => out.0.rows(uid) == self.rows(uid),
                Some(s) => {
                    &&& self.known(uid) ==> out.0.saves(uid, self@.get(uid))
                    &&& out.0.rows(uid) == match s.whole {
                        None => self.rows(uid).push(s.row@),
                        Some(whole) => seq![whole@],
                    }
                    &&& s.whole is Some ==> s.whole->0.version == s.row.version
                },
            },
    {
        proof { use_type_invariant(&self); }
        let (logs, log) = match self.logs.remove(uid) {
            (logs, Some(log)) => (logs, log),
            (logs, None) => {
                let e = Engine { state: self.state, logs };
                assert(self.logs@.remove(uid) =~= self.logs@);
                return (e, None);
            },
        };
        if log.payload.len() == 0 || log.version >= model::LIMIT {
            let e = Engine { state: self.state, logs: logs.insert(uid, log) };
            assert(self.logs@.remove(uid).insert(uid, log) =~= self.logs@);
            return (e, None);
        }
        let ghost u = self@.get(uid);
        let ghost (rows, runs, fresh) = (log.rows@, log.runs@, log.fresh@);
        let version = log.version + 1;
        let first = log.version == 0;
        let row = enclose(uid, version, first, log.payload);
        let user = self.state.user(uid);
        let after = user.is_some();
        let (base, grown) = if first { (row.size(), 0) } else { (log.base, log.grown.saturating_add(row.size())) };
        let ghost known = log.known@;
        let ghost mut now_rows = rows.push(row@);
        let ghost mut now_runs = runs.push(fresh);
        proof {
            assert(now_runs.drop_last() =~= runs);
            if known {
                assert(first == (rows.len() == 0));
                assert forall|i: int| 0 <= i < now_rows.len() implies (#[trigger] now_rows[i]).0 == now_rows[0].0 + i
                    && now_rows[i].0 > 0 && holds(uid, now_rows[i], i == 0, now_runs[i]) by {
                    if i < rows.len() {
                        assert(now_rows[i] == rows[i]);
                        assert(now_rows[0] == rows[0]);
                    } else if rows.len() > 0 {
                        assert(rows[rows.len() - 1].0 == rows[0].0 + rows.len() - 1);
                    }
                }
            }
        }
        let large = grown > base.saturating_add(SLACK) && base.saturating_add(grown) < LARGEST;
        let (whole, base, grown) = if large || !after {
            let (payload, run) = snapshot(user);
            let whole = enclose(uid, version, true, payload);
            proof {
                now_rows = seq![whole@];
                now_runs = seq![run@];
                reveal_with_fuel(replay, 2);
                assert(now_runs.drop_last() =~= Seq::empty());
            }
            let size = whole.size();
            (Some(whole), size, 0)
        } else {
            (None, base, grown)
        };
        let tip = match &whole {
            Some(whole) => whole.head.clone(),
            None => row.head.clone(),
        };
        let before = log.there;
        let log = Log {
            version,
            tip,
            base,
            grown,
            there: after,
            payload: Vec::new(),
            fresh: Ghost(Seq::empty()),
            then: Ghost(u),
            known: Ghost(known),
            rows: Ghost(now_rows),
            runs: Ghost(now_runs),
        };
        assert(replay(now_runs) == u || !known);
        assert(log.rebuilds(uid, u));
        (Engine { state: self.state, logs: logs.insert(uid, log) }, Some(Sealed { row, whole, before, after }))
    }

    /// Takes a user into memory from its rows, oldest first; without rows, there is none. The only way in.
    ///
    /// Nothing in between is missing, changed or out of place, or this fails. If this program wrote the rows, it does
    /// not fail, and the user is the one that was saved.
    #[verifier::loop_isolation(false)]
    pub fn open(self, uid: u128, rows: &Vec<(u64, &[u8])>, Ghost(runs): Ghost<Seq<Seq<model::Delta>>>) -> (out: (
        Engine,
        Result<(), Fault>,
    ))
        ensures
            out.0.differs_only_at(self, uid),
            out.1 is Ok ==> out.0.has(uid) && intact(uid, plain(rows@)),
            out.1 is Err ==> !out.0.has(uid),
            written(uid, plain(rows@), runs) ==> out.1 is Ok && out.0@.get(uid) == replay(runs) && out.0.saves(
                uid,
                replay(runs),
            ) && out.0.rows(uid) == plain(rows@),
    {
        let ghost stored = plain(rows@);
        let ghost sure = written(uid, stored, runs);
        let e = self.drop(uid);
        proof { use_type_invariant(&e); }
        assert(e.differs_only_at(self, uid));
        let mut user: Option<User> = None;
        let (mut base, mut grown): (u64, u64) = (0, 0);
        let mut last = 0;
        let mut i = 0;
        assert(runs.take(0) =~= Seq::empty());
        while i < rows.len()
            invariant
                i <= rows.len(),
                forall|j: int| 0 <= j < i ==> (#[trigger] stored[j]).0 == stored[0].0 + j && stored[j].1.len() >= HEAD
                    && stored[j].1 == row(uid, stored[j].0, j == 0, stored[j].1.skip(HEAD as int)),
                last == if i == 0 { 0 } else { stored[i - 1].0 },
                sure ==> opt(user) == replay(runs.take(i as int)),
            decreases rows.len() - i,
        {
            let (version, body) = rows[i];
            assert(stored[i as int] == (version, body@));
            let follows = if i == 0 { version > 0 } else { version > last && version - last == 1 };
            proof {
                if sure {
                    assert(stored[i as int].0 == stored[0].0 + i);
                    assert(i > 0 ==> stored[i - 1].0 == stored[0].0 + i - 1);
                }
            }
            if !follows || !authentic(uid, version, i == 0, body, Ghost(encoded_all(runs[i as int]))) {
                let newer = body.len() > 0 && body[0] > FORMAT;
                return (e, Err(Fault { version, newer }));
            }
            let payload = slice_subrange(body, HEAD, body.len());
            assert(payload@ =~= body@.skip(HEAD as int));
            user = match load(payload, user, Ghost(runs[i as int])) {
                Some(user) => user,
                None => return (e, Err(Fault { version, newer: false })),
            };
            if i == 0 {
                base = body.len() as u64;
            } else {
                grown = grown.saturating_add(body.len() as u64);
            }
            proof {
                if sure {
                    assert(runs.take(i + 1).drop_last() =~= runs.take(i as int));
                    assert(runs.take(i + 1).last() == runs[i as int]);
                }
            }
            last = version;
            i += 1;
        }
        proof {
            if sure {
                assert(runs.take(rows.len() as int) =~= runs);
            }
        }
        let tip = if rows.len() > 0 {
            slice_to_vec(slice_subrange(rows[rows.len() - 1].1, 0, HEAD))
        } else {
            Vec::new()
        };
        let log = Log {
            version: last,
            tip,
            base,
            grown,
            there: user.is_some(),
            payload: Vec::new(),
            fresh: Ghost(Seq::empty()),
            then: Ghost(opt(user)),
            known: Ghost(sure),
            rows: Ghost(stored),
            runs: Ghost(runs),
        };
        assert(log.rebuilds(uid, opt(user)));
        let ghost u = opt(user);
        let out = Engine { state: e.state.put(uid, user), logs: e.logs.insert(uid, log) };
        assert(out@.get(uid) == u);
        assert forall|y: u128| y != uid implies {
            &&& #[trigger] out.has(y) == self.has(y)
            &&& out@.get(y) == self@.get(y)
            &&& out.rows(y) == self.rows(y)
            &&& out.runs(y) == self.runs(y)
            &&& out.known(y) == self.known(y)
        } by {
            assert(e.has(y) == self.has(y));
        }
        assert(out.differs_only_at(self, uid));
        (out, Ok(()))
    }

    /// Takes a user from another engine, which opened it elsewhere.
    pub fn adopt(self, uid: u128, other: Engine) -> (e: Engine)
        ensures
            e.differs_only_at(self, uid),
            e.has(uid) == other.has(uid),
            e@.get(uid) == other@.get(uid),
            e.rows(uid) == other.rows(uid) && e.runs(uid) == other.runs(uid) && e.known(uid) == other.known(uid)
                || !other.has(uid),
    {
        proof {
            use_type_invariant(&self);
            use_type_invariant(&other);
        }
        let (_, u) = other.state.take(uid);
        let (_, log) = other.logs.remove(uid);
        Engine {
            state: self.state.put(uid, u),
            logs: match log {
                Some(log) => self.logs.insert(uid, log),
                None => self.logs.remove(uid).0,
            },
        }
    }

    /// Bytes in the user's first row, and in those after it.
    pub fn stored(&self, uid: u128) -> (u64, u64) {
        match self.logs.get(uid) {
            Some(log) => (log.base, log.grown),
            None => (0, 0),
        }
    }

    /// Bytes of changes that wait for the user's next row.
    pub fn waiting(&self, uid: u128) -> usize {
        match self.logs.get(uid) {
            Some(log) => log.payload.len(),
            None => 0,
        }
    }

    /// Takes note that `grown` bytes of rows went into a first one, which now has `base`.
    pub fn folded(self, uid: u128, base: u64, grown: u64) -> (e: Engine)
        ensures
            e@ == self@,
            e.has(uid) == self.has(uid) && e.rows(uid) == self.rows(uid) && e.runs(uid) == self.runs(uid)
                && e.known(uid) == self.known(uid),
            e.differs_only_at(self, uid),
    {
        proof { use_type_invariant(&self); }
        let (logs, log) = self.logs.remove(uid);
        let logs = match log {
            Some(mut log) => {
                log.base = base;
                log.grown = log.grown.saturating_sub(grown);
                logs.insert(uid, log)
            },
            None => {
                assert(self.logs@.remove(uid) =~= self.logs@);
                logs
            },
        };
        Engine { state: self.state, logs }
    }

    /// Forgets a user. What was not saved is lost.
    pub fn drop(self, uid: u128) -> (e: Engine)
        ensures
            !e.has(uid),
            e.differs_only_at(self, uid),
    {
        proof { use_type_invariant(&self); }
        Engine { state: self.state.take(uid).0, logs: self.logs.remove(uid).0 }
    }
}

/// A copy that is missing changes no answer: with all users in memory it would be the same.
proof fn answers_do_not_depend_on_memory(tracked some: Engine, all: model::State, r: model::Req, now: u64)
    requires
        some.copies(all),
        some.has(model::subject(r)),
    ensures
        model::step(some@, r, now).1 == model::step(all, r, now).1,
        forall|x: u128| #[trigger]
            some.has(x) ==> model::step(some@, r, now).0.get(x) == model::step(all, r, now).0.get(x),
{
    let x = model::subject(r);
    assert(some.has(x));
    assert(some@.get(x) == all.get(x));
}

/// this row alone makes the user that these runs make
pub open spec fn folds(uid: u128, whole: (u64, Seq<u8>), runs: Seq<Seq<model::Delta>>) -> bool {
    exists|run: Seq<model::Delta>| holds(uid, whole, true, run) && #[trigger] model::fold(None, run) == replay(runs)
}

/// One row for the place of the newest of these and of all before it. An error if they cannot be read, or if there
/// are none.
fn fold_rows(uid: u128, rows: &Vec<(u64, &[u8])>, Ghost(runs): Ghost<Seq<Seq<model::Delta>>>) -> (out: Result<Row, Fault>)
    ensures
        out is Ok ==> rows.len() > 0 && out->Ok_0.version == rows@.last().0 && intact(uid, plain(rows@)),
        rows.len() > 0 && written(uid, plain(rows@), runs) ==> out is Ok && folds(uid, out->Ok_0@, runs),
{
    if rows.len() == 0 {
        return Err(Fault { version: 0, newer: false });
    }
    let (e, result) = Engine::new().open(uid, rows, Ghost(runs));
    if let Err(fault) = result {
        return Err(fault);
    }
    proof { use_type_invariant(&e); }
    let (payload, run) = snapshot(e.state.user(uid));
    let whole = enclose(uid, rows[rows.len() - 1].0, true, payload);
    proof {
        if written(uid, plain(rows@), runs) {
            assert(holds(uid, whole@, true, run@));
            assert(model::fold(None, run@) == replay(runs));
        }
    }
    Ok(whole)
}

/// What `fold_rows` makes of the oldest rows can take their place at any time, whatever was added behind them meanwhile:
/// `open` finds nothing missing, and the same user.
proof fn folding_changes_nothing(
    uid: u128,
    rows: Seq<(u64, Seq<u8>)>,
    runs: Seq<Seq<model::Delta>>,
    n: int,
    whole: (u64, Seq<u8>),
)
    requires
        written(uid, rows, runs),
        0 < n <= rows.len(),
        whole.0 == rows[n - 1].0,
        folds(uid, whole, runs.take(n)),
    ensures
        exists|run: Seq<model::Delta>| written(uid, seq![whole] + rows.skip(n), #[trigger] (seq![run] + runs.skip(n)))
            && replay(seq![run] + runs.skip(n)) == replay(runs),
{
    let run = choose|run: Seq<model::Delta>|
        holds(uid, whole, true, run) && #[trigger] model::fold(None, run) == replay(runs.take(n));
    folded_rows_fit(uid, rows, runs, n, whole, run);
    folded_runs_do_the_same(runs, n, run);
}

proof fn folded_runs_do_the_same(runs: Seq<Seq<model::Delta>>, n: int, run: Seq<model::Delta>)
    requires
        0 <= n <= runs.len(),
        model::fold(None, run) == replay(runs.take(n)),
    ensures
        replay(seq![run] + runs.skip(n)) == replay(runs),
{
    assert(seq![run].drop_last() =~= Seq::empty());
    reveal_with_fuel(replay, 2);
    replay_from(seq![run], runs.skip(n), runs.take(n));
    assert(runs.take(n) + runs.skip(n) =~= runs);
}

proof fn folded_rows_fit(
    uid: u128,
    rows: Seq<(u64, Seq<u8>)>,
    runs: Seq<Seq<model::Delta>>,
    n: int,
    whole: (u64, Seq<u8>),
    run: Seq<model::Delta>,
)
    requires
        written(uid, rows, runs),
        0 < n <= rows.len(),
        whole.0 == rows[n - 1].0,
        holds(uid, whole, true, run),
    ensures
        written(uid, seq![whole] + rows.skip(n), seq![run] + runs.skip(n)),
{
    let now = seq![whole] + rows.skip(n);
    let then = seq![run] + runs.skip(n);
    assert(rows[n - 1].0 == rows[0].0 + n - 1);
    assert forall|i: int| 0 <= i < now.len() implies (#[trigger] now[i]).0 == now[0].0 + i && now[i].0 > 0 && holds(
        uid,
        now[i],
        i == 0,
        then[i],
    ) by {
        if i > 0 {
            assert(now[i] == rows[n + i - 1]);
            assert(then[i] == runs[n + i - 1]);
        }
    }
}

/// what follows does the same to the same user, wherever that came from
proof fn replay_from(a: Seq<Seq<model::Delta>>, rest: Seq<Seq<model::Delta>>, b: Seq<Seq<model::Delta>>)
    ensures
        replay(a) == replay(b) ==> replay(a + rest) == replay(b + rest),
    decreases rest.len(),
{
    if rest.len() == 0 {
        assert(a + rest =~= a);
        assert(b + rest =~= b);
    } else {
        replay_from(a, rest.drop_last(), b);
        assert((a + rest).drop_last() =~= a + rest.drop_last());
        assert((b + rest).drop_last() =~= b + rest.drop_last());
    }
}

pub open spec fn plain(rows: Seq<(u64, &[u8])>) -> Seq<(u64, Seq<u8>)> {
    rows.map_values(|r: (u64, &[u8])| (r.0, r.1@))
}

/// `open` for callers outside the proofs.
pub fn open(e: Engine, uid: u128, rows: &Vec<(u64, &[u8])>) -> (Engine, Result<(), Fault>) {
    e.open(uid, rows, Ghost(arbitrary()))
}

/// `fold_rows` for callers outside the proofs.
pub fn fold(uid: u128, rows: &Vec<(u64, &[u8])>) -> Result<Row, Fault> {
    fold_rows(uid, rows, Ghost(arbitrary()))
}

fn begin(uid: u128, version: u64, first: bool) -> (b: Vec<u8>)
    ensures
        b@ == start(uid, version, first),
        b.len() == 26,
{
    proof {
        lemma_auto_spec_u64_to_from_le_bytes();
        lemma_auto_spec_u128_to_from_le_bytes();
    }
    let mut b = Vec::with_capacity(26);
    b.push(FORMAT);
    b.push(if first { 0 } else { 1 });
    b.extend_from_slice(uid.to_le_bytes().as_slice());
    b.extend_from_slice(version.to_le_bytes().as_slice());
    assert(b@ =~= start(uid, version, first));
    b
}

fn enclose(uid: u128, version: u64, first: bool, payload: Vec<u8>) -> (r: Row)
    ensures
        r@ == (version, row(uid, version, first, payload@)),
        r@.1.len() == HEAD + payload@.len(),
{
    let start = begin(uid, version, first);
    let hash = hash2(start.as_slice(), payload.as_slice());
    let mut head = Vec::with_capacity(HEAD);
    head.extend_from_slice(slice_subrange(start.as_slice(), 0, 2));
    head.extend_from_slice(hash.as_slice());
    assert(head@ =~= start@.take(2) + hash@);
    let r = Row { version, head, payload };
    assert(r@.1 =~= row(uid, version, first, payload@));
    r
}

/// Whether this is a row of this user, at this place, unchanged. `payload`: what was written, if anything was.
fn authentic(uid: u128, version: u64, first: bool, body: &[u8], Ghost(payload): Ghost<Seq<u8>>) -> (ok: bool)
    ensures
        ok ==> body.len() >= HEAD && body@ == row(uid, version, first, body@.skip(HEAD as int)),
        body@ == row(uid, version, first, payload) && body.len() == HEAD + payload.len() ==> ok && body@.skip(
            HEAD as int,
        ) == payload,
{
    let start = begin(uid, version, first);
    let ghost sure = body@ == row(uid, version, first, payload) && body.len() == HEAD + payload.len();
    if body.len() < HEAD {
        return false;
    }
    let rest = slice_subrange(body, HEAD, body.len());
    assert(rest@ =~= body@.skip(HEAD as int));
    proof {
        if sure {
            assert(body@.skip(HEAD as int) =~= payload);
            assert(body@.take(2) =~= start@.take(2));
            assert(body@.subrange(2, HEAD as int) =~= hash_of(start@ + payload));
        }
    }
    let hash = hash2(start.as_slice(), rest);
    let ok = slice_subrange(body, 0, 2) == slice_subrange(start.as_slice(), 0, 2) && slice_subrange(body, 2, HEAD)
        == hash.as_slice();
    proof {
        assert(body@.subrange(0, 2) =~= body@.take(2));
        assert(start@.subrange(0, 2) =~= start@.take(2));
        if ok {
            assert(body@ =~= row(uid, version, first, body@.skip(HEAD as int)));
        }
    }
    ok
}

impl Row {
    fn size(&self) -> u64 {
        (self.head.len() as u64).saturating_add(self.payload.len() as u64)
    }
}

/// these bytes are these records, which make this user from nothing
spec fn makes(out: Seq<u8>, log: Seq<model::Delta>, u: model::User) -> bool {
    out == encoded_all(log) && sound(log) && model::fold(None, log) == Some(u)
}

/// A user as records that make it from nothing.
fn snapshot(u: Option<&User>) -> (out: (Vec<u8>, Ghost<Seq<model::Delta>>))
    ensures
        out.0@ == encoded_all(out.1@),
        sound(out.1@),
        model::fold(None, out.1@) == match u {
            Some(u) => Some(u@),
            None => None,
        },
{
    let mut out = Vec::new();
    let mut log: Ghost<Seq<model::Delta>> = Ghost(Seq::empty());
    let u = match u {
        Some(u) => u,
        None => return (out, log),
    };
    let d = Delta::Open { epoch: u.epoch, rev: u.rev, profile: u.profile.clone(), keys: u.keys.clone() };
    note(&mut out, &mut log, &d);
    let ghost base = model::fold(None, log@)->0;
    put_passkeys(&mut out, &mut log, u, Ghost(base));
    let ghost base = model::User { passkeys: u@.passkeys, ..base };
    put_devices(&mut out, &mut log, u, Ghost(base));
    let ghost base = model::User { devices: u@.devices, ..base };
    put_items(&mut out, &mut log, u, Ghost(base));
    let ghost base = model::User { items: u@.items, ..base };
    put_asks(&mut out, &mut log, u, Ghost(base));
    assert(model::User { asks: u@.asks, ..base } == u@);
    (out, log)
}

/// Appends the user's passkeys, to records that make `base`.
fn put_passkeys(out: &mut Vec<u8>, log: &mut Ghost<Seq<model::Delta>>, u: &User, Ghost(base): Ghost<model::User>)
    requires
        makes(old(out)@, old(log)@, base),
        base.passkeys == Map::<u128, model::Passkey>::empty(),
    ensures
        makes(final(out)@, final(log)@, model::User { passkeys: u@.passkeys, ..base }),
{
    let list = u.passkeys.pairs();
    let ghost want = u@.passkeys;
    let ghost mut done: Map<u128, model::Passkey> = Map::empty();
    assert(model::User { passkeys: done, ..base } == base);
    let mut i = 0;
    while i < list.len()
        invariant
            i <= list.len(),
            want == views(u.passkeys@),
            forall|j: int| 0 <= j < list.len() ==> u.passkeys@.contains_key((#[trigger] list@[j]).0)
                && u.passkeys@[list@[j].0] == *list@[j].1,
            makes(out@, log@, model::User { passkeys: done, ..base }),
            forall|k: u128| #[trigger] done.contains_key(k) ==> want.contains_key(k) && done[k] == want[k],
            forall|j: int| 0 <= j < i ==> done.contains_key((#[trigger] list@[j]).0),
        decreases list.len() - i,
    {
        let (cred, p) = list[i];
        assert(u.passkeys@.contains_key(list@[i as int].0));
        let passkey = Passkey { used: p.used, public: p.public.clone(), info: p.info.clone(), wrapped: p.wrapped.clone() };
        let d = Delta::AddPasskey { cred, passkey };
        note(out, log, &d);
        proof {
            assert(passkey@ == want[cred]);
            done = done.insert(cred, want[cred]);
        }
        i += 1;
    }
    assert(done =~= want);
}

/// Appends the user's devices, to records that make `base`.
fn put_devices(out: &mut Vec<u8>, log: &mut Ghost<Seq<model::Delta>>, u: &User, Ghost(base): Ghost<model::User>)
    requires
        makes(old(out)@, old(log)@, base),
        base.devices == Map::<u128, model::Device>::empty(),
        base.asks == Map::<u128, model::Ask>::empty(),
    ensures
        makes(final(out)@, final(log)@, model::User { devices: u@.devices, ..base }),
{
    let list = u.devices.pairs();
    let ghost want = u@.devices;
    let ghost mut done: Map<u128, model::Device> = Map::empty();
    assert(model::User { devices: done, ..base } == base);
    let mut i = 0;
    while i < list.len()
        invariant
            i <= list.len(),
            want == views(u.devices@),
            base.asks == Map::<u128, model::Ask>::empty(),
            forall|j: int| 0 <= j < list.len() ==> u.devices@.contains_key((#[trigger] list@[j]).0)
                && u.devices@[list@[j].0] == *list@[j].1,
            makes(out@, log@, model::User { devices: done, ..base }),
            forall|k: u128| #[trigger] done.contains_key(k) ==> want.contains_key(k) && done[k] == want[k],
            forall|j: int| 0 <= j < i ==> done.contains_key((#[trigger] list@[j]).0),
        decreases list.len() - i,
    {
        let (dev, d) = list[i];
        assert(u.devices@.contains_key(list@[i as int].0));
        let device = Device { secret: d.secret.clone(), info: d.info.clone() };
        let d = Delta::Enter { dev, device, rq: 0 };
        note(out, log, &d);
        proof {
            assert(device@ == want[dev]);
            assert(base.asks.remove(0) =~= base.asks);
            done = done.insert(dev, want[dev]);
        }
        i += 1;
    }
    assert(done =~= want);
}

/// Appends the user's items, to records that make `base`.
fn put_items(out: &mut Vec<u8>, log: &mut Ghost<Seq<model::Delta>>, u: &User, Ghost(base): Ghost<model::User>)
    requires
        makes(old(out)@, old(log)@, base),
        base.items == Map::<u128, model::Item>::empty(),
        base.rev == u.rev,
    ensures
        makes(final(out)@, final(log)@, model::User { items: u@.items, ..base }),
{
    let list = u.items.pairs();
    let ghost want = u@.items;
    let ghost mut done: Map<u128, model::Item> = Map::empty();
    assert(model::User { items: done, ..base } == base);
    let mut i = 0;
    while i < list.len()
        invariant
            i <= list.len(),
            want == views(u.items@),
            base.rev == u.rev,
            forall|j: int| 0 <= j < list.len() ==> u.items@.contains_key((#[trigger] list@[j]).0)
                && u.items@[list@[j].0] == *list@[j].1,
            makes(out@, log@, model::User { items: done, ..base }),
            forall|k: u128| #[trigger] done.contains_key(k) ==> want.contains_key(k) && done[k] == want[k],
            forall|j: int| 0 <= j < i ==> done.contains_key((#[trigger] list@[j]).0),
        decreases list.len() - i,
    {
        let (id, it) = list[i];
        assert(u.items@.contains_key(list@[i as int].0));
        let item = Item { rev: it.rev, blob: it.blob.clone() };
        let d = Delta::Put { rev: u.rev, id, item };
        note(out, log, &d);
        proof {
            assert(item@ == want[id]);
            done = done.insert(id, want[id]);
        }
        i += 1;
    }
    assert(done =~= want);
}

/// Appends the user's asks, to records that make `base`.
fn put_asks(out: &mut Vec<u8>, log: &mut Ghost<Seq<model::Delta>>, u: &User, Ghost(base): Ghost<model::User>)
    requires
        makes(old(out)@, old(log)@, base),
        base.asks == Map::<u128, model::Ask>::empty(),
    ensures
        makes(final(out)@, final(log)@, model::User { asks: u@.asks, ..base }),
{
    let list = u.asks.pairs();
    let ghost want = u@.asks;
    let ghost mut done: Map<u128, model::Ask> = Map::empty();
    assert(model::User { asks: done, ..base } == base);
    let mut i = 0;
    while i < list.len()
        invariant
            i <= list.len(),
            want == views(u.asks@),
            forall|j: int| 0 <= j < list.len() ==> u.asks@.contains_key((#[trigger] list@[j]).0)
                && u.asks@[list@[j].0] == *list@[j].1,
            makes(out@, log@, model::User { asks: done, ..base }),
            forall|k: u128| #[trigger] done.contains_key(k) ==> want.contains_key(k) && done[k] == want[k],
            forall|j: int| 0 <= j < i ==> done.contains_key((#[trigger] list@[j]).0),
        decreases list.len() - i,
    {
        let (rq, a) = list[i];
        assert(u.asks@.contains_key(list@[i as int].0));
        let ask = Ask { dev: a.dev, code: a.code.clone(), until: a.until, info: a.info.clone(), key: a.key.clone() };
        // at time zero none has expired
        let d = Delta::Ask { rq, ask, now: 0 };
        note(out, log, &d);
        proof {
            assert(ask@ == want[rq]);
            assert(model::swept(done, 0) =~= done);
            done = done.insert(rq, want[rq]);
        }
        i += 1;
    }
    assert(done =~= want);
}

/// Replays the records of one row onto a user. `run`: what was written there, if anything was.
#[verifier::loop_isolation(false)]
fn load(payload: &[u8], user: Option<User>, Ghost(run): Ghost<Seq<model::Delta>>) -> (out: Option<Option<User>>)
    ensures
        sound(run) && payload@ == encoded_all(run) ==> out is Some && opt(out->0) == model::fold(opt(user), run),
{
    let ghost sure = sound(run) && payload@ == encoded_all(run);
    let ghost before = opt(user);
    let mut user = user;
    let mut p = 0;
    let ghost mut j: int = 0;
    proof {
        assert(payload@.skip(0) =~= payload@);
        assert(run.skip(0) =~= run);
        assert(run.take(0) =~= Seq::empty());
    }
    while p < payload.len()
        invariant
            p <= payload.len(),
            sure ==> {
                &&& 0 <= j <= run.len()
                &&& payload@.skip(p as int) =~= encoded_all(run.skip(j))
                &&& opt(user) == model::fold(before, run.take(j))
            },
        decreases payload.len() - p,
    {
        let ghost rest = run.skip(j);
        let ghost want = rest[0];
        proof {
            if sure {
                assert(payload@.skip(p as int).len() > 0);
                assert(rest.len() > 0);
                assert(want == run[j]);
                assert(rest.skip(1) =~= run.skip(j + 1));
            }
        }
        let (d, next) = match wire::get(payload, p, Ghost(want), Ghost(encoded_all(rest.skip(1)))) {
            Some(read) => read,
            None => return None,
        };
        proof {
            if sure {
                assert(run.take(j + 1) =~= run.take(j).push(run[j]));
                fold_push(before, run.take(j), run[j]);
            }
            j = j + 1;
        }
        p = next;
        user = User::alter(user, d);
    }
    proof {
        if sure {
            assert(payload@.skip(p as int) =~= Seq::empty());
            if run.skip(j).len() > 0 {
                assert(encoded(run.skip(j)[0]).len() > 0);
            }
            assert(run.take(j) =~= run);
        }
    }
    Some(user)
}

} // verus!
