//! Users in memory, and the rows that rebuild each.
//!
//! A user's rows have versions one apart. The first holds the whole user, each later one what changed since.
//!
//! row     = format, kind, BLAKE3 of (format, kind, user, version, payload), payload
//! payload = records, as in `wire.rs`
//!
//! What is in memory is a copy: a user may leave and be opened again at any time between two saves.
//!
//! Newest row is in database, or `out`: on its way there. Who had to leave with changes that database may lack is in
//! doubt until rows are read again. `protocol.rs` proves what comes of that.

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

/// New number for every change of row layout.
pub const FORMAT: u8 = 1;

pub const HEAD: usize = 2 + TAG;

pub open spec fn start(uid: u128, version: u64, first: bool) -> Seq<u8> {
    seq![FORMAT, if first { 0u8 } else { 1u8 }] + spec_u128_to_le_bytes(uid) + spec_u64_to_le_bytes(version)
}

pub open spec fn row(uid: u128, version: u64, first: bool, payload: Seq<u8>) -> Seq<u8> {
    let start = start(uid, version, first);
    start.take(2) + hash_of(start + payload) + payload
}

/// Nothing missing between first row and last, each as written, in its place. Assumes no two texts share a hash.
pub open spec fn intact(uid: u128, rows: Seq<(u64, Seq<u8>)>) -> bool {
    forall|i: int| 0 <= i < rows.len() ==> (#[trigger] rows[i]).0 == rows[0].0 + i && rows[i].1.len() >= HEAD
        && rows[i].1 == row(uid, rows[i].0, i == 0, rows[i].1.skip(HEAD as int))
}

/// each row holds one of these runs of changes
pub open spec fn written(uid: u128, rows: Seq<(u64, Seq<u8>)>, runs: Seq<Seq<model::Delta>>) -> bool {
    &&& rows.len() == runs.len()
    &&& forall|i: int| 0 <= i < rows.len() ==> (#[trigger] rows[i]).0 == rows[0].0 + i && 0 < rows[i].0
        <= model::LIMIT && holds(uid, rows[i], i == 0, runs[i])
}

pub open spec fn holds(uid: u128, r: (u64, Seq<u8>), first: bool, run: Seq<model::Delta>) -> bool {
    &&& r.1 == row(uid, r.0, first, encoded_all(run))
    &&& r.1.len() == HEAD + encoded_all(run).len()
    &&& sound(run)
}

pub open spec fn sound(ds: Seq<model::Delta>) -> bool {
    forall|i: int| 0 <= i < ds.len() ==> wire::fits(#[trigger] ds[i])
}

/// from nothing
pub open spec fn replay(runs: Seq<Seq<model::Delta>>) -> Option<model::User>
    decreases runs.len(),
{
    if runs.len() == 0 {
        None
    } else {
        model::fold(replay(runs.drop_last()), runs.last())
    }
}

/// A user's rows in database, and changes that went into each.
pub ghost struct Disk {
    pub rows: Seq<(u64, Seq<u8>)>,
    pub runs: Seq<Seq<model::Delta>>,
}

impl Disk {
    /// This program wrote them.
    pub open spec fn is_of(self, uid: u128) -> bool {
        written(uid, self.rows, self.runs)
    }

    /// version of newest row, zero without rows
    pub open spec fn newest(self) -> int {
        if self.rows.len() == 0 { 0 } else { self.rows.last().0 as int }
    }

    pub open spec fn user(self) -> Option<model::User> {
        replay(self.runs)
    }

    pub open spec fn push(self, row: (u64, Seq<u8>), run: Seq<model::Delta>) -> Disk {
        Disk { rows: self.rows.push(row), runs: self.runs.push(run) }
    }
}

/// how row begins
pub open spec fn head(row: Seq<u8>) -> Seq<u8> {
    row.take(HEAD as int)
}

/// `v` is `u`, or what later changes made of `u`.
pub open spec fn reaches(u: Option<model::User>, v: Option<model::User>) -> bool {
    exists|ds: Seq<model::Delta>| #[trigger] model::fold(u, ds) == v
}

/// Newest row of a user, as this server left it.
pub ghost struct Last {
    pub version: u64,
    pub row: Seq<u8>,
    pub run: Seq<model::Delta>,
    /// user before it, and after
    pub was: Option<model::User>,
    pub then: Option<model::User>,
    /// on its way: database may not have it
    pub out: bool,
}

impl Last {
    pub open spec fn is_of(self, uid: u128) -> bool {
        self.out ==> self.version > 0 && holds(uid, (self.version, self.row), self.version == 1, self.run) && self.then
            == model::fold(self.was, self.run)
    }

    /// Nobody else wrote.
    pub open spec fn fits(self, disk: Disk) -> bool {
        ||| disk.newest() == self.version && disk.user() == self.then
        ||| self.out && disk.newest() + 1 == self.version && disk.user() == self.was
    }

    /// Others may have written since, behind what they found. No row of theirs begins like this one.
    pub open spec fn may_fit(self, disk: Disk) -> bool {
        ||| disk.newest() >= self.version && reaches(self.then, disk.user())
        ||| self.out && disk.newest() + 1 == self.version && disk.user() == self.was
        ||| self.out && disk.newest() >= self.version && reaches(self.was, disk.user()) && (disk.newest()
            == self.version ==> head(disk.rows.last().1) != head(self.row))
    }
}

/// An answer shows this user, with changes that row `version` holds or will hold.
#[cfg_attr(not(verus_keep_ghost), expect(dead_code, reason = "the proofs read the rest"))]
#[derive(Clone, Copy)]
pub struct Shown {
    uid: u128,
    version: u64,
    what: Ghost<Option<model::User>>,
}

impl Shown {
    pub closed spec fn uid(self) -> u128 {
        self.uid
    }

    pub closed spec fn version(self) -> u64 {
        self.version
    }

    /// user it shows
    pub closed spec fn what(self) -> Option<model::User> {
        self.what@
    }

    /// Database has what it shows, or what later changes made of that.
    pub open spec fn is_true(self, disk: Disk) -> bool {
        self.version() <= disk.newest() && reaches(self.what(), disk.user())
    }

    /// Will be, once its row is there.
    pub open spec fn will_be(self, last: Last) -> bool {
        &&& self.version() <= last.version + 1
        &&& self.version() <= last.version ==> reaches(self.what(), last.then)
        &&& self.version() < last.version ==> reaches(self.what(), last.was)
    }
}

/// On answers about a user who had to leave.
#[must_use]
pub struct Verdict {
    uid: u128,
    /// row that is there
    saved: u64,
    /// row that is not, and never will be
    lost: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fate {
    Saved,
    Lost,
    Unknown,
}

impl Verdict {
    pub closed spec fn uid(self) -> u128 {
        self.uid
    }

    pub closed spec fn says(self, a: Shown) -> Fate {
        if a.version <= self.saved {
            Fate::Saved
        } else if a.version >= self.lost {
            Fate::Lost
        } else {
            Fate::Unknown
        }
    }

    pub open spec fn is_right(self, last: Last, disk: Disk) -> bool {
        forall|a: Shown| #![trigger self.says(a)]
            a.uid() == self.uid() && a.will_be(last) ==> match self.says(a) {
                Fate::Saved => a.is_true(disk),
                // its row was never sent, or is not there
                Fate::Lost => a.version() > last.version || a.version() > disk.newest(),
                Fate::Unknown => true,
            }
    }

    /// None: shows somebody else.
    pub fn on(&self, a: &Shown) -> (f: Option<Fate>)
        ensures
            f is Some == (a.uid() == self.uid()),
            f is Some ==> f->0 == self.says(*a),
    {
        if a.uid != self.uid {
            None
        } else if a.version <= self.saved {
            Some(Fate::Saved)
        } else if a.version >= self.lost {
            Some(Fate::Lost)
        } else {
            Some(Fate::Unknown)
        }
    }
}

/// User had to leave with changes that database may lack.
#[cfg_attr(not(verus_keep_ghost), expect(dead_code, reason = "the proofs read the rest"))]
struct Doubt {
    /// as in `Log`
    version: u64,
    tip: Vec<u8>,
    out: bool,
    last: Ghost<Last>,
}

impl Doubt {
    spec fn fits(&self, uid: u128) -> bool {
        let l = self.last@;
        &&& l.is_of(uid) && l.version == self.version <= model::LIMIT && l.out == self.out
        &&& self.out ==> self.tip@ == head(l.row)
    }

    /// `newest`: row there is now, and how it begins. None: nobody can tell.
    fn settle(self, uid: u128, newest: Option<(u64, &[u8])>, Ghost(disk): Ghost<Disk>) -> (v: Verdict)
        requires
            self.fits(uid),
        ensures
            v.uid() == uid,
            self.last@.may_fit(disk) && (newest is Some ==> (newest->0).0 == disk.newest() && (disk.newest() > 0
                ==> (newest->0).1@ == head(disk.rows.last().1))) ==> v.is_right(self.last@, disk),
    {
        proof {
            reaches_further(self.last@.was, disk.user());
            reaches_further(self.last@.then, disk.user());
        }
        let next = self.version + 1;
        if !self.out {
            return Verdict { uid, saved: self.version, lost: next };
        }
        match newest {
            Some((version, _)) if version < self.version => Verdict { uid, saved: version, lost: self.version },
            Some((version, tip)) if version == self.version && tip == self.tip.as_slice() => {
                Verdict { uid, saved: version, lost: next }
            },
            _ => Verdict { uid, saved: self.version - 1, lost: next },
        }
    }
}

struct Log {
    /// of newest row, zero without rows
    version: u64,
    /// how newest row begins
    tip: Vec<u8>,
    /// bytes of first row, of those behind
    base: u64,
    grown: u64,
    /// user exists after newest row
    there: bool,
    /// newest row is on its way
    out: bool,
    /// changes for next row
    payload: Vec<u8>,
    fresh: Ghost<Seq<model::Delta>>,
    last: Ghost<Last>,
}

impl Log {
    spec fn fits(&self, uid: u128, u: Option<model::User>) -> bool {
        let l = self.last@;
        &&& l.is_of(uid) && l.version == self.version <= model::LIMIT && l.out == self.out
        &&& self.there == (l.then is Some)
        &&& self.version > 0 ==> self.tip@ == head(l.row)
        &&& u == model::fold(l.then, self.fresh@)
        &&& self.payload@ == encoded_all(self.fresh@)
        &&& sound(self.fresh@)
    }

    spec fn is_saved(&self) -> bool {
        !self.out && self.fresh@.len() == 0
    }
}

pub struct Engine {
    state: State,
    /// users in memory, and those known not to exist
    logs: Table<Log>,
    /// those among them who have what database may lack
    unsaved: Table<()>,
    /// of users who are not in memory
    doubts: Table<Doubt>,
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

pub struct Sealed {
    pub row: Row,
    /// new user: address is saved with it
    pub joins: bool,
}

pub struct Fault {
    pub version: u64,
    /// later release wrote it
    pub newer: bool,
}

proof fn fold_push(u: Option<model::User>, ds: Seq<model::Delta>, d: model::Delta)
    ensures
        model::fold(u, ds.push(d)) == model::alter(model::fold(u, ds), d),
{
    assert(ds.push(d).drop_last() =~= ds);
}

proof fn fold_concat(u: Option<model::User>, a: Seq<model::Delta>, b: Seq<model::Delta>)
    ensures
        model::fold(model::fold(u, a), b) == model::fold(u, a + b),
    decreases b.len(),
{
    if b.len() == 0 {
        assert(a + b =~= a);
    } else {
        fold_concat(u, a, b.drop_last());
        assert((a + b).drop_last() =~= a + b.drop_last());
    }
}

/// What is reached goes on.
proof fn reaches_on(v: Option<model::User>, ds: Seq<model::Delta>)
    ensures
        forall|u: Option<model::User>| #[trigger] reaches(u, v) ==> reaches(u, model::fold(v, ds)),
{
    assert forall|u: Option<model::User>| #[trigger] reaches(u, v) implies reaches(u, model::fold(v, ds)) by {
        let first = choose|first: Seq<model::Delta>| #[trigger] model::fold(u, first) == v;
        fold_concat(u, first, ds);
        assert(model::fold(u, first + ds) == model::fold(v, ds));
    }
}

proof fn reaches_itself(u: Option<model::User>)
    ensures
        reaches(u, u),
{
    assert(model::fold(u, Seq::empty()) == u);
}

proof fn reaches_further(u: Option<model::User>, v: Option<model::User>)
    ensures
        reaches(u, v) ==> forall|t: Option<model::User>| #[trigger] reaches(t, u) ==> reaches(t, v),
{
    if reaches(u, v) {
        reaches_on(u, choose|ds: Seq<model::Delta>| #[trigger] model::fold(u, ds) == v);
    }
}

proof fn no_bytes_no_changes(ds: Seq<model::Delta>)
    ensures
        encoded_all(ds).len() == 0 <==> ds.len() == 0,
{
    if ds.len() > 0 {
        assert(encoded(ds[0]).len() > 0);
    }
}

fn keys<V>(t: &Table<V>) -> (all: Vec<u128>)
    ensures
        forall|x: u128| #[trigger] all@.contains(x) <==> t@.contains_key(x),
{
    let pairs = t.pairs();
    let mut all = Vec::with_capacity(pairs.len());
    for p in it: pairs
        invariant
            it.seq() == pairs@,
            all.len() == it.index@,
            forall|i: int| 0 <= i < it.index@ ==> all@[i] == (#[trigger] pairs@[i]).0,
    {
        all.push(p.0);
    }
    assert forall|x: u128| #[trigger] t@.contains_key(x) implies all@.contains(x) by {
        let i = choose|i: int| 0 <= i < pairs.len() && (#[trigger] pairs@[i]).0 == x;
        assert(all@[i] == x);
    }
    assert forall|x: u128| #[trigger] all@.contains(x) implies t@.contains_key(x) by {
        let i = choose|i: int| 0 <= i < all.len() && all@[i] == x;
        assert(pairs@[i].0 == x);
    }
    all
}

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
        &&& forall|x: u128| #[trigger]
            self.logs@.contains_key(x) ==> self.logs@[x].fits(x, self.state@.get(x)) && !self.doubts@.contains_key(x)
        &&& forall|x: u128| #[trigger] self.state@.contains_key(x) ==> self.logs@.contains_key(x)
        &&& forall|x: u128| #[trigger]
            self.unsaved@.contains_key(x) == (self.logs@.contains_key(x) && !self.logs@[x].is_saved())
        &&& forall|x: u128| #[trigger] self.doubts@.contains_key(x) ==> self.doubts@[x].fits(x)
    }

    /// users in memory
    pub closed spec fn view(&self) -> model::State {
        self.state@
    }

    /// in memory, or known not to exist
    pub closed spec fn has(&self, x: u128) -> bool {
        self.logs@.contains_key(x)
    }

    /// had to leave, and rows were not read since
    pub closed spec fn doubts(&self, x: u128) -> bool {
        self.doubts@.contains_key(x)
    }

    /// of user in memory or in doubt
    pub closed spec fn last(&self, x: u128) -> Last {
        if self.doubts@.contains_key(x) { self.doubts@[x].last@ } else { self.logs@[x].last@ }
    }

    /// Row that holds newest change, or will.
    pub closed spec fn due(&self, x: u128) -> int {
        self.logs@[x].version + if self.logs@[x].fresh@.len() > 0 { 1int } else { 0 }
    }

    /// what is in memory is as in `all`
    pub open spec fn copies(&self, all: model::State) -> bool {
        forall|x: u128| #[trigger] self.has(x) ==> self@.get(x) == all.get(x)
    }

    /// This may be what database has of `x`.
    pub open spec fn allows(&self, x: u128, disk: Disk) -> bool {
        &&& disk.is_of(x)
        &&& self.has(x) ==> self.last(x).fits(disk)
        &&& self.doubts(x) ==> self.last(x).may_fit(disk)
    }

    /// Answer is true, or will be if its row gets there.
    pub open spec fn stands(&self, a: Shown, disk: Disk) -> bool {
        if self.has(a.uid()) {
            a.will_be(self.last(a.uid())) && a.version() <= self.due(a.uid()) && reaches(a.what(), self@.get(a.uid()))
        } else if self.doubts(a.uid()) {
            a.will_be(self.last(a.uid()))
        } else {
            a.is_true(disk)
        }
    }

    /// Step from `old` to this forgot nothing, and answers of `x` stand as they did.
    pub open spec fn keeps(&self, old: Engine, x: u128) -> bool {
        forall|disk: Disk| #[trigger] old.allows(x, disk) ==> self.allows(x, disk) && forall|a: Shown|
            a.uid() == x && #[trigger] old.stands(a, disk) ==> self.stands(a, disk)
    }

    /// Whoever is still in memory is as before.
    pub open spec fn shows(&self, old: Engine) -> bool {
        forall|x: u128| #[trigger] self.has(x) ==> old.has(x) && self@.get(x) == old@.get(x)
    }

    pub fn new() -> (e: Engine)
        ensures
            forall|x: u128| !#[trigger] e.has(x),
            forall|x: u128| !#[trigger] e.doubts(x),
    {
        Engine { state: State::new(), logs: Table::new(), unsaved: Table::new(), doubts: Table::new() }
    }

    /// None: open user first.
    pub fn at(&self, uid: u128) -> (s: Option<&State>)
        ensures
            s is Some == self.has(uid),
            s is Some ==> s->0@ == self@,
    {
        if self.logs.has(uid) { Some(&self.state) } else { None }
    }

    /// Only if in memory.
    pub fn session(&self, c: &Claims, now: u64) -> (u: Option<&User>)
        ensures
            u is Some <==> self@.contains_key(c.uid) && model::live(self@[c.uid], *c, now),
            u is Some ==> u->0@ == self@[c.uid],
    {
        self.state.session(c, now)
    }

    /// Exactly `model::step`. None: user is not in memory. Bool: there is something to save.
    pub fn serve(self, r: Req, now: u64) -> (out: (Engine, Option<(Resp, bool)>))
        ensures
            out.1 is Some == self.has(model::subject(r@)),
            out.1 is Some ==> (out.0@, (out.1->0).0) == model::step(self@, r@, now),
            out.1 is None ==> out.0@ == self@,
            forall|x: u128| #[trigger] out.0.has(x) == self.has(x),
            forall|x: u128| #[trigger] out.0.keeps(self, x),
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
            // only then may user be unknown here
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
                let e = Engine { state: state.put(uid, user), logs, unsaved: self.unsaved, doubts: self.doubts };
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
                fresh@.len() == was.fresh@.len() + it.index@,
                model::fold(was.last@.then, fresh@) == opt(user),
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
        let (logs, unsaved) = (logs.insert(uid, log), self.unsaved.insert(uid, ()));
        let e = Engine { state: state.put(uid, user), logs, unsaved, doubts: self.doubts };
        proof {
            assert(e@ =~= model::set(self@, uid, opt(user)));
            reaches_on(u, deltas(all));
        }
        (e, Some((resp, true)))
    }

    /// Of newest row, zero without rows.
    pub fn version(&self, uid: u128) -> u64 {
        match self.logs.get(uid) {
            Some(log) => log.version,
            None => 0,
        }
    }

    /// No other row begins like it.
    pub fn tip(&self, uid: u128) -> &[u8] {
        match self.logs.get(uid) {
            Some(log) => log.tip.as_slice(),
            None => &[],
        }
    }

    /// Newest row is on its way.
    pub fn is_out(&self, uid: u128) -> bool {
        self.unsaved.has(uid) && match self.logs.get(uid) {
            Some(log) => log.out,
            None => false,
        }
    }

    /// Database has all that is known of this user.
    pub fn is_saved(&self, uid: u128) -> bool {
        !self.unsaved.has(uid) && !self.doubts.has(uid)
    }

    /// Users who have what database may lack.
    pub fn unsaved(&self) -> (all: Vec<u128>)
        ensures
            forall|x: u128| #[trigger] all@.contains(x) ==> self.has(x),
    {
        proof { use_type_invariant(self); }
        keys(&self.unsaved)
    }

    pub fn has_unsaved(&self) -> bool {
        self.unsaved.len() > 0
    }

    pub fn is_doubtful(&self, uid: u128) -> bool {
        self.doubts.has(uid)
    }

    /// Whom to read again.
    pub fn doubtful(&self) -> (all: Vec<u128>)
        ensures
            forall|x: u128| #[trigger] self.doubts(x) ==> all@.contains(x),
    {
        keys(&self.doubts)
    }

    /// For answer that shows this user as they are now. None: database has all of it.
    pub fn shown(&self, uid: u128) -> (a: Option<Shown>)
        ensures
            a is Some ==> a->0.uid() == uid && a->0.what() == self@.get(uid) && forall|disk: Disk| #[trigger]
                self.stands(a->0, disk),
            a is None && self.has(uid) ==> forall|disk: Disk| #[trigger]
                self.allows(uid, disk) ==> disk.user() == self@.get(uid),
    {
        proof { use_type_invariant(self); }
        if !self.unsaved.has(uid) {
            return None;
        }
        let log = match self.logs.get(uid) {
            Some(log) => log,
            None => return None,
        };
        let ghost now = self@.get(uid);
        proof {
            no_bytes_no_changes(log.fresh@);
            reaches_itself(now);
        }
        let version = if log.payload.is_empty() { log.version } else { log.version + 1 };
        Some(Shown { uid, version, what: Ghost(now) })
    }

    /// False: answer is true.
    pub fn waits(&self, a: &Shown) -> (b: bool)
        ensures
            !b ==> forall|disk: Disk| #[trigger]
                self.allows(a.uid(), disk) && self.stands(*a, disk) ==> a.is_true(disk),
    {
        proof { use_type_invariant(self); }
        match self.logs.get(a.uid) {
            Some(log) => a.version > log.version || a.version == log.version && log.out,
            None => self.doubts.has(a.uid),
        }
    }

    /// Takes what waits as next row. Caller asks database to add it behind the last. None: nothing waits, or last is still
    /// on its way.
    pub fn seal(self, uid: u128) -> (out: (Engine, Option<Sealed>))
        ensures
            out.0.shows(self),
            forall|x: u128| #[trigger] out.0.has(x) == self.has(x),
            forall|x: u128| #[trigger] out.0.keeps(self, x),
            out.1 is Some ==> {
                let (l, new) = (self.last(uid), out.0.last(uid));
                &&& self.has(uid) && !l.out && new.out
                &&& new.version == l.version + 1 && new.then == self@.get(uid)
                &&& (out.1->0).row@ == (new.version, new.row)
            },
    {
        proof { use_type_invariant(&self); }
        let (logs, log) = match self.logs.remove(uid) {
            (logs, Some(log)) => (logs, log),
            (logs, None) => {
                let e = Engine { state: self.state, logs, unsaved: self.unsaved, doubts: self.doubts };
                assert(self.logs@.remove(uid) =~= self.logs@);
                return (e, None);
            },
        };
        if log.out || log.payload.is_empty() || log.version >= model::LIMIT {
            let logs = logs.insert(uid, log);
            let e = Engine { state: self.state, logs, unsaved: self.unsaved, doubts: self.doubts };
            assert(self.logs@.remove(uid).insert(uid, log) =~= self.logs@);
            return (e, None);
        }
        let version = log.version + 1;
        let first = log.version == 0;
        let row = enclose(uid, version, first, log.payload);
        let there = self.state.user(uid).is_some();
        let joins = there && !log.there;
        let (base, grown) = if first { (row.size(), 0) } else { (log.base, log.grown.saturating_add(row.size())) };
        let ghost now = self@.get(uid);
        let ghost last = Last { version, row: row@.1, run: log.fresh@, was: log.last@.then, then: now, out: true };
        proof {
            no_bytes_no_changes(log.fresh@);
            assert(head(row@.1) =~= row.head@);
        }
        let log = Log {
            version,
            tip: row.head.clone(),
            base,
            grown,
            there,
            out: true,
            payload: Vec::new(),
            fresh: Ghost(Seq::empty()),
            last: Ghost(last),
        };
        assert(log.fits(uid, now));
        let e = Engine { state: self.state, logs: logs.insert(uid, log), unsaved: self.unsaved, doubts: self.doubts };
        (e, Some(Sealed { row, joins }))
    }

    /// Database says newest row is there.
    pub fn landed(self, uid: u128) -> (e: Engine)
        ensures
            e.shows(self),
            forall|x: u128| #[trigger] e.has(x) == self.has(x),
            forall|x: u128| x != uid ==> #[trigger] e.keeps(self, x),
            self.has(uid) ==> !e.last(uid).out,
            forall|disk: Disk| #[trigger]
                self.allows(uid, disk) && self.has(uid) && disk.newest() == self.last(uid).version ==> e.allows(uid, disk)
                    && forall|a: Shown| a.uid() == uid && #[trigger] self.stands(a, disk) ==> e.stands(a, disk),
    {
        proof { use_type_invariant(&self); }
        let (logs, log) = self.logs.remove(uid);
        let (logs, unsaved) = match log {
            Some(mut log) => {
                proof { no_bytes_no_changes(log.fresh@); }
                log.out = false;
                log.last = Ghost(Last { out: false, ..log.last@ });
                let unsaved = if log.payload.is_empty() { self.unsaved.remove(uid).0 } else { self.unsaved };
                (logs.insert(uid, log), unsaved)
            },
            None => {
                assert(self.logs@.remove(uid) =~= self.logs@);
                (logs, self.unsaved)
            },
        };
        Engine { state: self.state, logs, unsaved, doubts: self.doubts }
    }

    /// Leaves memory whatever database has. With unsaved changes: in doubt until read again.
    pub fn lose(self, uid: u128) -> (e: Engine)
        ensures
            e.shows(self),
            forall|x: u128| #[trigger] e.has(x) == (self.has(x) && x != uid),
            forall|x: u128| #[trigger] e.keeps(self, x),
    {
        proof {
            use_type_invariant(&self);
            reaches_itself(self.last(uid).then);
        }
        let (logs, log) = self.logs.remove(uid);
        let doubts = match log {
            Some(log) if self.unsaved.has(uid) => {
                self.doubts.insert(uid, Doubt { version: log.version, tip: log.tip, out: log.out, last: log.last })
            },
            _ => self.doubts,
        };
        Engine { state: self.state.take(uid).0, logs, unsaved: self.unsaved.remove(uid).0, doubts }
    }

    /// Makes room. False: has something that database may lack, so stays.
    pub fn leave(self, uid: u128) -> (out: (Engine, bool))
        ensures
            out.0.shows(self),
            forall|x: u128| #[trigger] out.0.has(x) == (self.has(x) && !(x == uid && out.1)),
            forall|x: u128| #[trigger] out.0.keeps(self, x),
    {
        if self.is_saved(uid) { (self.lose(uid), true) } else { (self, false) }
    }

    /// just opened from these rows
    pub open spec fn is_opened(&self, uid: u128, disk: Disk) -> bool {
        let l = self.last(uid);
        &&& self.has(uid) && !self.doubts(uid)
        &&& l.version == disk.newest() && l.then == disk.user() && l.was == disk.user() && !l.out
        &&& disk.newest() > 0 ==> l.row == disk.rows.last().1
        &&& self@.get(uid) == disk.user()
    }

    /// Only way into memory. Whoever is here already may have changes that no row has, and stays. Verdict: user was in
    /// doubt.
    pub fn adopt(self, uid: u128, other: Engine, Ghost(disk): Ghost<Disk>) -> (out: (Engine, Option<Verdict>))
        ensures
            forall|x: u128| x != uid ==> #[trigger] out.0.keeps(self, x),
            forall|x: u128| x != uid ==> #[trigger] out.0.has(x) == self.has(x) && out.0@.get(x) == self@.get(x),
            out.0.has(uid) == (self.has(uid) || other.has(uid)),
            self.has(uid) ==> out.1 is None && out.0@.get(uid) == self@.get(uid) && out.0.keeps(self, uid),
            !self.has(uid) && other.is_opened(uid, disk) && self.allows(uid, disk) ==> {
                &&& out.0.is_opened(uid, disk) && out.0.allows(uid, disk)
                &&& out.1 is Some == self.doubts(uid)
                &&& out.1 is Some ==> out.1->0.uid() == uid && out.1->0.is_right(self.last(uid), disk)
                &&& forall|a: Shown| a.uid() == uid && #[trigger] a.is_true(disk) ==> out.0.stands(a, disk)
            },
    {
        proof {
            use_type_invariant(&self);
            use_type_invariant(&other);
        }
        if self.logs.has(uid) {
            return (self, None);
        }
        let (_, log) = other.logs.remove(uid);
        let log = match log {
            Some(log) => log,
            None => return (self, None),
        };
        let (_, u) = other.state.take(uid);
        let (doubts, doubt) = self.doubts.remove(uid);
        let verdict = match doubt {
            Some(doubt) => Some(doubt.settle(uid, Some((log.version, log.tip.as_slice())), Ghost(disk))),
            None => None,
        };
        let logs = self.logs.insert(uid, log);
        // other may have changes of its own
        let unsaved = if other.unsaved.has(uid) { self.unsaved.insert(uid, ()) } else { self.unsaved };
        (Engine { state: self.state.put(uid, u), logs, unsaved, doubts }, verdict)
    }

    /// Nobody can read this user's rows. Verdict: user was in doubt.
    pub fn give_up(self, uid: u128, Ghost(disk): Ghost<Disk>) -> (out: (Engine, Option<Verdict>))
        ensures
            out.0.shows(self),
            forall|x: u128| #[trigger] out.0.has(x) == self.has(x),
            forall|x: u128| x != uid ==> #[trigger] out.0.keeps(self, x),
            !out.0.doubts(uid) && out.1 is Some == self.doubts(uid),
            if self.doubts(uid) { !self.has(uid) } else { out.0.keeps(self, uid) },
            out.1 is Some && self.allows(uid, disk) ==> out.1->0.uid() == uid && out.1->0.is_right(
                self.last(uid),
                disk,
            ),
    {
        proof { use_type_invariant(&self); }
        let (doubts, doubt) = self.doubts.remove(uid);
        let verdict = match doubt {
            Some(doubt) => Some(doubt.settle(uid, None, Ghost(disk))),
            None => None,
        };
        (Engine { state: self.state, logs: self.logs, unsaved: self.unsaved, doubts }, verdict)
    }

    /// (first row, those behind)
    pub fn stored(&self, uid: u128) -> (u64, u64) {
        match self.logs.get(uid) {
            Some(log) => (log.base, log.grown),
            None => (0, 0),
        }
    }

    /// Bytes for next row.
    pub fn waiting(&self, uid: u128) -> usize {
        match self.logs.get(uid) {
            Some(log) => log.payload.len(),
            None => 0,
        }
    }

    /// `grown` bytes of rows went into first one, which now has `base`.
    pub fn folded(self, uid: u128, base: u64, grown: u64) -> (e: Engine)
        ensures
            e.shows(self),
            forall|x: u128| #[trigger] e.has(x) == self.has(x),
            forall|x: u128| #[trigger] e.keeps(self, x),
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
        Engine { state: self.state, logs, unsaved: self.unsaved, doubts: self.doubts }
    }
}

proof fn one_more(uid: u128, disk: Disk, row: (u64, Seq<u8>), run: Seq<model::Delta>)
    requires
        disk.is_of(uid),
        row.0 == disk.newest() + 1 <= model::LIMIT,
        holds(uid, row, row.0 == 1, run),
    ensures
        disk.push(row, run).is_of(uid),
        disk.push(row, run).user() == model::fold(disk.user(), run),
{
    let (now, then) = (disk.rows.push(row), disk.runs.push(run));
    assert(then.drop_last() =~= disk.runs);
    assert forall|i: int| 0 <= i < now.len() implies (#[trigger] now[i]).0 == now[0].0 + i && 0 < now[i].0
        <= model::LIMIT && holds(uid, now[i], i == 0, then[i]) by {
        if disk.rows.len() > 0 {
            assert(now[0] == disk.rows[0]);
            assert(disk.rows[disk.rows.len() - 1].0 == disk.rows[0].0 + disk.rows.len() - 1);
        }
        if i < disk.rows.len() {
            assert(now[i] == disk.rows[i]);
        }
    }
}

/// Row on its way may get there at any time, even after its session was lost.
pub proof fn row_may_land(tracked e: &Engine, uid: u128, disk: Disk)
    requires
        e.has(uid) || e.doubts(uid),
        e.last(uid).out,
        e.last(uid).version == disk.newest() + 1,
        e.allows(uid, disk),
    ensures
        ({
            let l = e.last(uid);
            e.allows(uid, disk.push((l.version, l.row), l.run))
        }),
{
    use_type_invariant(e);
    let l = e.last(uid);
    one_more(uid, disk, (l.version, l.row), l.run);
    reaches_itself(l.then);
}

/// Behind rows of user who is not in memory, other server may add its own.
pub proof fn rows_may_be_added(tracked e: &Engine, uid: u128, disk: Disk, row: (u64, Seq<u8>), run: Seq<model::Delta>)
    requires
        !e.has(uid),
        e.doubts(uid) && row.0 == e.last(uid).version ==> head(row.1) != head(e.last(uid).row),
        e.allows(uid, disk),
        disk.push(row, run).is_of(uid),
    ensures
        e.allows(uid, disk.push(row, run)),
        forall|a: Shown| a.uid() == uid && #[trigger] e.stands(a, disk) ==> e.stands(a, disk.push(row, run)),
{
    let now = disk.push(row, run);
    assert(now.runs.drop_last() =~= disk.runs);
    assert(disk.rows.len() > 0 ==> now.rows[disk.rows.len() - 1] == disk.rows.last());
    assert(disk.rows.len() > 0 ==> now.rows[0] == disk.rows[0]);
    assert(now.rows.last() == row);
    reaches_itself(disk.user());
    reaches_on(disk.user(), run);
}

/// Missing copy changes no answer: same as with all users in memory.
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

/// Rows oldest first, none = no such user.
///
/// Fails if anything is missing, changed or out of place. Never fails on rows this program wrote, and gives the user that was saved.
#[verifier::loop_isolation(false)]
pub fn open_rows(uid: u128, rows: &Vec<(u64, &[u8])>, Ghost(runs): Ghost<Seq<Seq<model::Delta>>>) -> (out: Result<
    Engine,
    Fault,
>)
    ensures
        out is Ok ==> intact(uid, plain(rows@)),
        written(uid, plain(rows@), runs) ==> out is Ok && out->Ok_0.is_opened(uid, Disk { rows: plain(rows@), runs }),
{
    let ghost stored = plain(rows@);
    let ghost sure = written(uid, stored, runs);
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
            last <= model::LIMIT,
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
        if !follows || version > model::LIMIT || !authentic(uid, version, i == 0, body, Ghost(encoded_all(runs[i as int]))) {
            let newer = body.len() > 0 && body[0] > FORMAT;
            return Err(Fault { version, newer });
        }
        let payload = slice_subrange(body, HEAD, body.len());
        assert(payload@ =~= body@.skip(HEAD as int));
        user = match load(payload, user, Ghost(runs[i as int])) {
            Some(user) => user,
            None => return Err(Fault { version, newer: false }),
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
    let ghost u = opt(user);
    let ghost row = if rows.len() > 0 { stored.last().1 } else { Seq::empty() };
    assert(rows.len() > 0 ==> tip@ =~= head(row));
    let log = Log {
        version: last,
        tip,
        base,
        grown,
        there: user.is_some(),
        out: false,
        payload: Vec::new(),
        fresh: Ghost(Seq::empty()),
        last: Ghost(Last { version: last, row, run: Seq::empty(), was: u, then: u, out: false }),
    };
    let (state, logs) = (State::new().put(uid, user), Table::new().insert(uid, log));
    let e = Engine { state, logs, unsaved: Table::new(), doubts: Table::new() };
    assert(log.fits(uid, u));
    assert(e@.get(uid) == u);
    Ok(e)
}

/// this row alone makes user that these runs make
pub open spec fn folds(uid: u128, whole: (u64, Seq<u8>), runs: Seq<Seq<model::Delta>>) -> bool {
    exists|run: Seq<model::Delta>| holds(uid, whole, true, run) && #[trigger] model::fold(None, run) == replay(runs)
}

/// Replaces newest of these and all before it. Error: unreadable, or no rows.
fn fold_rows(uid: u128, rows: &Vec<(u64, &[u8])>, Ghost(runs): Ghost<Seq<Seq<model::Delta>>>) -> (out: Result<Row, Fault>)
    ensures
        out is Ok ==> rows.len() > 0 && out->Ok_0.version == rows@.last().0 && intact(uid, plain(rows@)),
        rows.len() > 0 && written(uid, plain(rows@), runs) ==> out is Ok && folds(uid, out->Ok_0@, runs),
{
    if rows.len() == 0 {
        return Err(Fault { version: 0, newer: false });
    }
    let e = match open_rows(uid, rows, Ghost(runs)) {
        Ok(e) => e,
        Err(fault) => return Err(fault),
    };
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

/// Fold of oldest rows can replace them at any time, whatever was added behind: `open` finds nothing missing, and same user.
pub proof fn folding_changes_nothing(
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
        exists|run: Seq<model::Delta>| {
            let now = Disk { rows: seq![whole] + rows.skip(n), runs: #[trigger] (seq![run] + runs.skip(n)) };
            now.is_of(uid) && now.user() == replay(runs) && now.newest() == (Disk { rows, runs }).newest()
        },
{
    let run = choose|run: Seq<model::Delta>|
        holds(uid, whole, true, run) && #[trigger] model::fold(None, run) == replay(runs.take(n));
    folded_rows_fit(uid, rows, runs, n, whole, run);
    folded_runs_do_the_same(runs, n, run);
    let now = Disk { rows: seq![whole] + rows.skip(n), runs: seq![run] + runs.skip(n) };
    assert(n < rows.len() ==> now.rows.last() == rows.last());
    assert(now.is_of(uid) && now.user() == replay(runs) && now.newest() == (Disk { rows, runs }).newest());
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

/// what follows does same to same user, wherever that came from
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

/// Outside proofs.
pub fn open(uid: u128, rows: &Vec<(u64, &[u8])>) -> Result<Engine, Fault> {
    open_rows(uid, rows, Ghost(arbitrary()))
}

/// Outside proofs.
pub fn adopt(e: Engine, uid: u128, other: Engine) -> (Engine, Option<Verdict>) {
    e.adopt(uid, other, Ghost(arbitrary()))
}

/// Outside proofs.
pub fn give_up(e: Engine, uid: u128) -> (Engine, Option<Verdict>) {
    e.give_up(uid, Ghost(arbitrary()))
}

/// Outside proofs.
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
        r.head.len() == HEAD,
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

/// Row of this user, at this place, unchanged? `payload`: what was written, if anything.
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

/// Records that make user from nothing.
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
    // more than enough: growing would copy large user again and again
    out.reserve(u.bytes as usize);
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

fn put_devices(out: &mut Vec<u8>, log: &mut Ghost<Seq<model::Delta>>, u: &User, Ghost(base): Ghost<model::User>)
    requires
        makes(old(out)@, old(log)@, base),
        base.devices == Map::<u128, model::Session>::empty(),
        base.asks == Map::<u128, model::Ask>::empty(),
    ensures
        makes(final(out)@, final(log)@, model::User { devices: u@.devices, ..base }),
{
    let list = u.devices.pairs();
    let ghost want = u@.devices;
    let ghost mut done: Map<u128, model::Session> = Map::empty();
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
        let (dev, session) = list[i];
        assert(u.devices@.contains_key(list@[i as int].0));
        let info = match session.device() {
            Some(device) => device.info.clone(),
            None => Vec::new(),
        };
        // ended one signs in and out: every release reads that
        let d = Delta::Enter { dev, device: Device { secret: session.secret().clone(), info }, rq: 0 };
        note(out, log, &d);
        proof {
            assert(base.asks.remove(0) =~= base.asks);
            done = done.insert(dev, model::Session::Live { device: d->Enter_device@ });
        }
        if session.device().is_none() {
            let d = Delta::DropDevice { dev };
            note(out, log, &d);
            proof { done = done.insert(dev, want[dev]); }
        }
        assert(done[dev] == want[dev]);
        i += 1;
    }
    assert(done =~= want);
}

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

/// Replays one row onto a user. `run`: what was written there, if anything.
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

}
