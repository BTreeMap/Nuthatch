//! Server and database together: no answer goes out before database has what it shows.
//!
//! Functions are what can happen, in any order. What they require is all that is trusted of database.
//! Only for proofs: `app.rs` in server calls `Engine` itself.

use crate::engine::{
    Disk, Engine, Fate, Shown, Verdict, folding_changes_nothing, folds, head, open_rows, plain, replay,
    row_may_land, rows_may_be_added,
};
use crate::model;
use crate::state::Req;
use vstd::prelude::*;

verus! {

struct World {
    engine: Engine,
    disks: Ghost<spec_fn(u128) -> Disk>,
    /// answers not sent yet
    held: Ghost<ISet<Shown>>,
}

spec fn with(disks: spec_fn(u128) -> Disk, uid: u128, disk: Disk) -> spec_fn(u128) -> Disk {
    |x: u128| if x == uid { disk } else { disks(x) }
}

impl World {
    #[verifier::type_invariant]
    spec fn is_right(self) -> bool {
        &&& forall|x: u128| self.engine.allows(x, #[trigger] self.disks@(x))
        &&& forall|a: Shown| #[trigger] self.held@.contains(a) ==> self.engine.stands(a, self.disks@(a.uid()))
    }

    /// Engine took a step.
    proof fn all_stand(self, next: Engine, but: Option<u128>)
        requires
            self.is_right(),
            forall|x: u128| but != Some(x) ==> #[trigger] next.keeps(self.engine, x),
        ensures
            forall|x: u128| but != Some(x) ==> next.allows(x, #[trigger] self.disks@(x)),
            forall|a: Shown| #[trigger]
                self.held@.contains(a) && but != Some(a.uid()) ==> next.stands(a, self.disks@(a.uid())),
    {
        assert forall|x: u128| but != Some(x) implies next.allows(x, #[trigger] self.disks@(x)) by {
            assert(next.keeps(self.engine, x));
        }
        assert forall|a: Shown| #[trigger] self.held@.contains(a) && but != Some(a.uid()) implies next.stands(
            a,
            self.disks@(a.uid()),
        ) by {
            assert(next.keeps(self.engine, a.uid()));
            assert(self.engine.allows(a.uid(), self.disks@(a.uid())));
        }
    }

    /// Any rows this program wrote.
    fn start(disks: Ghost<spec_fn(u128) -> Disk>) -> World
        requires
            forall|x: u128| (#[trigger] disks@(x)).is_of(x),
    {
        World { engine: Engine::new(), disks, held: Ghost(ISet::empty()) }
    }

    /// Request, and answer that shows user as of then.
    fn serve(self, r: Req, now: u64) -> World {
        proof { use_type_invariant(&self); }
        let uid = r.subject();
        let ghost before = self;
        let engine = self.engine.serve(r, now).0;
        proof { before.all_stand(engine, None); }
        let shown = engine.shown(uid);
        let ghost held = if shown is Some { self.held@.insert(shown->0) } else { self.held@ };
        World { engine, disks: self.disks, held: Ghost(held) }
    }

    /// The theorem.
    fn send(&self, a: &Shown) -> (sent: bool)
        requires
            self.held@.contains(*a),
        ensures
            sent ==> a.is_true(self.disks@(a.uid())),
    {
        proof { use_type_invariant(self); }
        !self.engine.waits(a)
    }

    fn seal(self, uid: u128) -> World {
        proof { use_type_invariant(&self); }
        let ghost before = self;
        let engine = self.engine.seal(uid).0;
        proof { before.all_stand(engine, None); }
        World { engine, disks: self.disks, held: self.held }
    }

    /// Whether server hears of it or not. Behind the one before it, or not at all.
    fn row_lands(self, Ghost(uid): Ghost<u128>) -> World
        requires
            self.engine.has(uid) || self.engine.doubts(uid),
            self.engine.last(uid).out,
            self.engine.last(uid).version == self.disks@(uid).newest() + 1,
    {
        proof {
            use_type_invariant(&self);
            row_may_land(&self.engine, uid, self.disks@(uid));
        }
        let ghost l = self.engine.last(uid);
        let ghost disk = self.disks@(uid).push((l.version, l.row), l.run);
        World { engine: self.engine, disks: Ghost(with(self.disks@, uid, disk)), held: self.held }
    }

    /// Database says that row is there.
    fn hears(self, uid: u128) -> World
        requires
            self.engine.has(uid),
            self.disks@(uid).newest() == self.engine.last(uid).version,
    {
        proof { use_type_invariant(&self); }
        let ghost before = self;
        let engine = self.engine.landed(uid);
        proof {
            before.all_stand(engine, Some(uid));
            assert(before.engine.allows(uid, before.disks@(uid)));
        }
        World { engine, disks: self.disks, held: self.held }
    }

    /// Session is lost, or database refused.
    fn loses(self, uid: u128) -> World {
        proof { use_type_invariant(&self); }
        let ghost before = self;
        let engine = self.engine.lose(uid);
        proof { before.all_stand(engine, None); }
        World { engine, disks: self.disks, held: self.held }
    }

    fn makes_room(self, uid: u128) -> World {
        proof { use_type_invariant(&self); }
        let ghost before = self;
        let engine = self.engine.leave(uid).0;
        proof { before.all_stand(engine, None); }
        World { engine, disks: self.disks, held: self.held }
    }

    /// Other server, which has lock now.
    fn other_adds(self, Ghost(uid): Ghost<u128>, row: Ghost<(u64, Seq<u8>)>, run: Ghost<Seq<model::Delta>>) -> World
        requires
            !self.engine.has(uid),
            self.disks@(uid).push(row@, run@).is_of(uid),
            // else two texts share a hash
            self.engine.doubts(uid) && row@.0 == self.engine.last(uid).version ==> head(row@.1) != head(
                self.engine.last(uid).row,
            ),
    {
        proof {
            use_type_invariant(&self);
            rows_may_be_added(&self.engine, uid, self.disks@(uid), row@, run@);
        }
        let ghost disk = self.disks@(uid).push(row@, run@);
        World { engine: self.engine, disks: Ghost(with(self.disks@, uid, disk)), held: self.held }
    }

    /// This server or other folds oldest `n` rows.
    fn rows_fold(self, Ghost(uid): Ghost<u128>, n: Ghost<int>, whole: Ghost<(u64, Seq<u8>)>) -> World
        requires
            ({
                let Disk { rows, runs } = self.disks@(uid);
                &&& 0 < n@ <= rows.len() && whole@.0 == rows[n@ - 1].0 && folds(uid, whole@, runs.take(n@))
            }),
            self.engine.doubts(uid) && whole@.0 == self.engine.last(uid).version ==> head(whole@.1) != head(
                self.engine.last(uid).row,
            ),
    {
        let ghost Disk { rows, runs } = self.disks@(uid);
        proof {
            use_type_invariant(&self);
            folding_changes_nothing(uid, rows, runs, n@, whole@);
        }
        let ghost run = choose|run: Seq<model::Delta>| {
            let now = Disk { rows: seq![whole@] + rows.skip(n@), runs: #[trigger] (seq![run] + runs.skip(n@)) };
            now.is_of(uid) && now.user() == replay(runs) && now.newest() == self.disks@(uid).newest()
        };
        let ghost disk = Disk { rows: seq![whole@] + rows.skip(n@), runs: seq![run] + runs.skip(n@) };
        World { engine: self.engine, disks: Ghost(with(self.disks@, uid, disk)), held: self.held }
    }

    /// Rows are read, and answers judged: those whose row is there stay, others become errors.
    fn reads(self, uid: u128, rows: &Vec<(u64, &[u8])>) -> World
        requires
            !self.engine.has(uid),
            plain(rows@) == self.disks@(uid).rows,
    {
        proof { use_type_invariant(&self); }
        let ghost disk = self.disks@(uid);
        let Ok(found) = open_rows(uid, rows, Ghost(disk.runs)) else {
            proof { assert(false); }
            return self;
        };
        let ghost before = self;
        let (engine, verdict) = self.engine.adopt(uid, found, Ghost(disk));
        let held = judged(self.held, &verdict);
        proof {
            before.all_stand(engine, Some(uid));
            assert(before.engine.allows(uid, before.disks@(uid)));
            assert forall|a: Shown| #[trigger] held@.contains(a) && a.uid() == uid implies engine.stands(a, disk) by {
                assert(before.held@.contains(a));
            }
        }
        World { engine, disks: self.disks, held }
    }

    fn cannot_read(self, uid: u128) -> World {
        proof { use_type_invariant(&self); }
        let ghost before = self;
        let ghost disk = self.disks@(uid);
        let (engine, verdict) = self.engine.give_up(uid, Ghost(disk));
        let held = judged(self.held, &verdict);
        proof {
            before.all_stand(engine, Some(uid));
            assert(before.engine.allows(uid, before.disks@(uid)));
            assert forall|a: Shown| #[trigger] held@.contains(a) && a.uid() == uid implies engine.stands(a, disk) by {
                assert(before.held@.contains(a));
            }
        }
        World { engine, disks: self.disks, held }
    }
}

fn judged(held: Ghost<ISet<Shown>>, verdict: &Option<Verdict>) -> (left: Ghost<ISet<Shown>>)
    ensures
        forall|a: Shown| #[trigger]
            left@.contains(a) ==> held@.contains(a) && (verdict is Some && a.uid() == verdict->0.uid()
                ==> verdict->0.says(a) is Saved),
{
    Ghost(match verdict {
        Some(v) => ISet::new(|a: Shown| held@.contains(a) && (a.uid() == v.uid() ==> v.says(a) is Saved)),
        None => held@,
    })
}

} // verus!
