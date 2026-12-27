//! `HashMap` by 128-bit id, `Map` to proofs.

use crate::stdlib;
use std::collections::HashMap;
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::std_specs::hash::*;

verus! {

broadcast use {vstd::std_specs::hash::group_hash_axioms, vstd::map::group_map_lemmas};

pub struct Table<V> {
    map: HashMap<u128, V>,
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
        self.replace(k, v).0
    }

    /// Gives what was there.
    pub fn replace(self, k: u128, v: V) -> (tv: (Self, Option<V>))
        ensures
            tv.0@ == self@.insert(k, v),
    {
        proof { use_type_invariant(&self); }
        let mut map = self.map;
        let old = map.insert(k, v);
        (Table { map }, old)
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

    /// Each once, in no order.
    pub fn pairs(&self) -> (out: Vec<(u128, &V)>)
        ensures
            forall|i: int| 0 <= i < out.len() ==> self@.contains_key((#[trigger] out@[i]).0) && self@[out@[i].0] == *out@[i].1,
            forall|i: int, j: int| 0 <= i < j < out.len() ==> out@[i].0 != out@[j].0,
            forall|k: u128| #[trigger] self@.contains_key(k) ==> exists|i: int|
                0 <= i < out.len() && (#[trigger] out@[i]).0 == k,
    {
        stdlib::entries(&self.map)
    }

    /// `p` says for proofs what `f` computes.
    pub fn all<F: Fn(u128, &V) -> bool>(&self, f: F, Ghost(p): Ghost<spec_fn(u128, V) -> bool>) -> (r: bool)
        requires
            forall|k: u128, v: &V| #[trigger] f.requires((k, v)),
            forall|k: u128, v: &V, b: bool| #[trigger] f.ensures((k, v), b) ==> b == p(k, *v),
        ensures
            r <==> forall|k: u128| #[trigger] self@.contains_key(k) ==> p(k, self@[k]),
    {
        let r = stdlib::all(&self.map, f, Ghost(p));
        assert(self@ == self.map@);
        assert(!r ==> exists|k: u128| #[trigger] self@.contains_key(k) && !p(k, self@[k]));
        r
    }

    pub fn map<F: Fn(V) -> V>(self, f: F) -> (t: Self)
        requires
            forall|v: V| #[trigger] f.requires((v,)),
        ensures
            t@.dom() == self@.dom(),
            forall|k: u128| #[trigger] t@.contains_key(k) ==> f.ensures((self@[k],), t@[k]),
    {
        proof { use_type_invariant(&self); }
        Table { map: stdlib::map(self.map, f) }
    }

    pub fn retain<F: Fn(&V) -> bool>(self, f: F, Ghost(p): Ghost<spec_fn(V) -> bool>) -> (t: Self)
        requires
            forall|v: &V| #[trigger] f.requires((v,)),
            forall|v: &V, b: bool| #[trigger] f.ensures((v,), b) ==> b == p(*v),
        ensures
            t@ == self@.restrict(self@.dom().filter(|k: u128| p(self@[k]))),
    {
        proof { use_type_invariant(&self); }
        Table { map: stdlib::retain(self.map, f, Ghost(p)) }
    }
}

}
