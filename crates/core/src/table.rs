//! `HashMap` keyed by 128-bit ids, seen by proofs as a `Map`.

use std::collections::HashMap;
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::std_specs::{hash::*, iter::IteratorSpec};

verus! {

broadcast use {vstd::std_specs::hash::group_hash_axioms, vstd::map::group_map_lemmas};

pub struct Table<V> {
    map: HashMap<u128, V>,
}

/// later pairs win
pub open spec fn gather<V>(pairs: Seq<(u128, V)>) -> Map<u128, V>
    decreases pairs.len(),
{
    if pairs.len() == 0 {
        Map::empty()
    } else {
        gather(pairs.drop_last()).insert(pairs.last().0, pairs.last().1)
    }
}

pub open spec fn unref<V>(pairs: Seq<(u128, &V)>) -> Seq<(u128, V)> {
    pairs.map_values(|p: (u128, &V)| (p.0, *p.1))
}

proof fn gather_has<V>(pairs: Seq<(u128, V)>, m: Map<u128, V>)
    requires
        forall|i: int| 0 <= i < pairs.len() ==> m.contains_key((#[trigger] pairs[i]).0) && m[pairs[i].0] == pairs[i].1,
    ensures
        forall|k: u128| #[trigger]
            gather(pairs).contains_key(k) <==> exists|i: int| 0 <= i < pairs.len() && (#[trigger] pairs[i]).0 == k,
        forall|k: u128| #[trigger] gather(pairs).contains_key(k) ==> m.contains_key(k) && gather(pairs)[k] == m[k],
    decreases pairs.len(),
{
    if pairs.len() > 0 {
        let init = pairs.drop_last();
        assert forall|i: int| 0 <= i < init.len() implies m.contains_key((#[trigger] init[i]).0) && m[init[i].0]
            == init[i].1 by {
            assert(init[i] == pairs[i]);
        }
        gather_has(init, m);
        let last = pairs.last();
        assert(gather(pairs) == gather(init).insert(last.0, last.1));
        assert forall|k: u128| #[trigger] gather(pairs).contains_key(k) <==> exists|i: int|
            0 <= i < pairs.len() && (#[trigger] pairs[i]).0 == k by {
            if gather(pairs).contains_key(k) {
                if k == pairs.last().0 {
                    assert(pairs[pairs.len() - 1].0 == k);
                } else {
                    assert(gather(init).contains_key(k));
                    let i = choose|i: int| 0 <= i < init.len() && (#[trigger] init[i]).0 == k;
                    assert(pairs[i].0 == k);
                }
            }
            if exists|i: int| 0 <= i < pairs.len() && (#[trigger] pairs[i]).0 == k {
                let i = choose|i: int| 0 <= i < pairs.len() && (#[trigger] pairs[i]).0 == k;
                if i < init.len() {
                    assert(init[i].0 == k);
                    assert(gather(init).contains_key(k));
                }
            }
        }
        assert(pairs[pairs.len() - 1] == pairs.last());
    }
}

pub proof fn gather_from<V>(pairs: Seq<(u128, V)>, k: u128)
    requires
        gather(pairs).contains_key(k),
    ensures
        exists|i: int| 0 <= i < pairs.len() && pairs[i].0 == k && #[trigger] pairs[i].1 == gather(pairs)[k],
    decreases pairs.len(),
{
    if pairs.len() > 0 {
        let init = pairs.drop_last();
        let last = pairs.last();
        assert(gather(pairs) == gather(init).insert(last.0, last.1));
        if k == last.0 {
            assert(pairs[pairs.len() - 1].1 == gather(pairs)[k]);
        } else {
            gather_from(init, k);
            let i = choose|i: int| 0 <= i < init.len() && init[i].0 == k && #[trigger] init[i].1 == gather(init)[k];
            assert(pairs[i].1 == gather(pairs)[k]);
        }
    }
}

/// `Table::pairs` misses nothing
pub proof fn pairs_cover<V>(m: Map<u128, V>, pairs: Seq<(u128, &V)>)
    requires
        gather(unref(pairs)) == m,
    ensures
        forall|k: u128| #[trigger] m.contains_key(k) ==> exists|j: int| 0 <= j < pairs.len() && (#[trigger] pairs[j]).0 == k,
{
    assert forall|k: u128| #[trigger] m.contains_key(k) implies exists|j: int|
        0 <= j < pairs.len() && (#[trigger] pairs[j]).0 == k by {
        gather_from(unref(pairs), k);
        let j = choose|j: int| 0 <= j < unref(pairs).len() && unref(pairs)[j].0 == k && #[trigger] unref(pairs)[j].1 == m[k];
        assert(pairs[j].0 == k);
    }
}

pub fn same_keys<A, B>(a: &Table<A>, b: &Table<B>) -> (r: bool)
    ensures
        r == (a@.dom() == b@.dom()),
{
    if a.len() != b.len() {
        return false;
    }
    let pairs = a.pairs();
    let mut i = 0;
    while i < pairs.len()
        invariant
            i <= pairs.len(),
            forall|j: int| 0 <= j < pairs.len() ==> a@.contains_key((#[trigger] pairs@[j]).0),
            forall|j: int| 0 <= j < i ==> b@.contains_key((#[trigger] pairs@[j]).0),
        decreases pairs.len() - i,
    {
        if !b.has(pairs[i].0) {
            assert(a@.contains_key(pairs@[i as int].0));
            return false;
        }
        i += 1;
    }
    proof {
        assert forall|k: u128| a@.dom().contains(k) implies #[trigger] b@.dom().contains(k) by {
            gather_from(unref(pairs@), k);
            let j = choose|j: int| 0 <= j < pairs.len() && unref(pairs@)[j].0 == k && #[trigger] unref(pairs@)[j].1 == a@[k];
            assert(pairs@[j].0 == k);
        }
        vstd::set_lib::lemma_subset_equality(a@.dom(), b@.dom());
    }
    true
}

impl<V> Table<V> {
    #[verifier::type_invariant]
    spec fn well_formed(&self) -> bool {
        hash_map_inv(&self.map)
    }

    pub closed spec fn view(&self) -> Map<u128, V> {
        self.map@
    }

    pub fn new() -> (t: Self)
        ensures
            t@ == Map::<u128, V>::empty(),
    {
        Table { map: HashMap::new() }
    }

    pub fn get(&self, k: u128) -> (v: Option<&V>)
        ensures
            match v {
                Some(v) => self@.contains_key(k) && *v == self@[k],
                None => !self@.contains_key(k),
            },
    {
        proof { use_type_invariant(self); }
        self.map.get(&k)
    }

    pub fn has(&self, k: u128) -> (b: bool)
        ensures
            b == self@.contains_key(k),
    {
        self.get(k).is_some()
    }

    pub fn insert(self, k: u128, v: V) -> (t: Self)
        ensures
            t@ == self@.insert(k, v),
    {
        proof { use_type_invariant(&self); }
        let mut map = self.map;
        map.insert(k, v);
        Table { map }
    }

    pub fn remove(self, k: u128) -> (tv: (Self, Option<V>))
        ensures
            tv.0@ == self@.remove(k),
            match tv.1 {
                Some(v) => self@.contains_key(k) && v == self@[k],
                None => !self@.contains_key(k),
            },
    {
        proof { use_type_invariant(&self); }
        let mut map = self.map;
        let v = map.remove(&k);
        (Table { map }, v)
    }

    pub fn len(&self) -> (n: usize)
        ensures
            n == self@.dom().len(),
    {
        proof { use_type_invariant(self); }
        self.map.len()
    }

    /// Every entry once, in no order.
    pub fn pairs(&self) -> (out: Vec<(u128, &V)>)
        ensures
            gather(unref(out@)) == self@,
            forall|i: int| 0 <= i < out.len() ==> self@.contains_key((#[trigger] out@[i]).0) && self@[out@[i].0] == *out@[i].1,
            forall|i: int, j: int| 0 <= i < j < out.len() ==> out@[i].0 != out@[j].0,
    {
        proof { use_type_invariant(self); }
        let mut out: Vec<(u128, &V)> = Vec::with_capacity(self.map.len());
        let iter = self.map.iter();
        let ghost all = iter.remaining();
        for kv in it: iter
            invariant
                it.seq() == all,
                out.len() == it.index@,
                forall|i: int| 0 <= i < out.len() ==> (#[trigger] out@[i]).0 == *all[i].0 && out@[i].1 == all[i].1,
        {
            out.push((*kv.0, kv.1));
        }
        proof {
            let flat = unref(out@);
            assert forall|i: int| 0 <= i < flat.len() implies self@.contains_key((#[trigger] flat[i]).0) && self@[flat[i].0]
                == flat[i].1 by {
                assert(self@.contains_key(*all[i].0));
            }
            gather_has(flat, self@);
            assert forall|k: u128| self@.contains_key(k) implies #[trigger] gather(flat).contains_key(k) by {
                assert(all.contains((&k, &self@[k])));
                let i = choose|i: int| 0 <= i < all.len() && all[i] == (&k, &self@[k]);
                assert(flat[i].0 == k);
            }
            assert(gather(flat) =~= self@);
            assert forall|i: int, j: int| 0 <= i < j < out.len() implies out@[i].0 != out@[j].0 by {
                if out@[i].0 == out@[j].0 {
                    assert(self@.contains_key(*all[i].0) && self@.contains_key(*all[j].0));
                    assert(all[i] == all[j]);
                }
            }
        }
        out
    }
}

} // verus!
