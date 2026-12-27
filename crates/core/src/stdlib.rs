//! Trusted: what std calls mean, where `vstd` does not say. Each is one line of std, with a test.

use std::collections::HashMap;
use vstd::bytes::*;
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::std_specs::{cmp::PartialEqSpec, hash::hash_map_inv};

verus! {

pub assume_specification[ u64::to_le_bytes ](x: u64) -> (b: [u8; 8])
    ensures
        b@ == spec_u64_to_le_bytes(x),
;

pub assume_specification[ u128::to_le_bytes ](x: u128) -> (b: [u8; 16])
    ensures
        b@ == spec_u128_to_le_bytes(x),
;

/// Each once, in no order.
#[verifier::external_body]
pub fn entries<V>(m: &HashMap<u128, V>) -> (out: Vec<(u128, &V)>)
    ensures
        forall|i: int| 0 <= i < out.len() ==> m@.contains_key((#[trigger] out@[i]).0) && m@[out@[i].0] == *out@[i].1,
        forall|i: int, j: int| 0 <= i < j < out.len() ==> out@[i].0 != out@[j].0,
        forall|k: u128| #[trigger] m@.contains_key(k) ==> exists|i: int| 0 <= i < out.len() && (#[trigger] out@[i]).0 == k,
{
    m.iter().map(|(k, v)| (*k, v)).collect()
}

/// `p` says for proofs what `f` computes.
#[verifier::external_body]
pub fn all<V, F: Fn(u128, &V) -> bool>(m: &HashMap<u128, V>, f: F, Ghost(p): Ghost<spec_fn(u128, V) -> bool>) -> (r: bool)
    requires
        forall|k: u128, v: &V| #[trigger] f.requires((k, v)),
        forall|k: u128, v: &V, b: bool| #[trigger] f.ensures((k, v), b) ==> b == p(k, *v),
    ensures
        r <==> forall|k: u128| #[trigger] m@.contains_key(k) ==> p(k, m@[k]),
{
    m.iter().all(|(k, v)| f(*k, v))
}

#[verifier::external_body]
pub fn map<V, F: Fn(V) -> V>(m: HashMap<u128, V>, f: F) -> (out: HashMap<u128, V>)
    requires
        hash_map_inv(&m),
        forall|v: V| #[trigger] f.requires((v,)),
    ensures
        hash_map_inv(&out),
        out@.dom() == m@.dom(),
        forall|k: u128| #[trigger] out@.contains_key(k) ==> f.ensures((m@[k],), out@[k]),
{
    m.into_iter().map(|(k, v)| (k, f(v))).collect()
}

#[verifier::external_body]
pub fn retain<V, F: Fn(&V) -> bool>(mut m: HashMap<u128, V>, f: F, Ghost(p): Ghost<spec_fn(V) -> bool>) -> (out: HashMap<
    u128,
    V,
>)
    requires
        hash_map_inv(&m),
        forall|v: &V| #[trigger] f.requires((v,)),
        forall|v: &V, b: bool| #[trigger] f.ensures((v,), b) ==> b == p(*v),
    ensures
        hash_map_inv(&out),
        out@ == m@.restrict(m@.dom().filter(|k: u128| p(m@[k]))),
{
    m.retain(|_, v| f(v));
    m
}

// Proved: `==` on bytes, which `vstd` specifies by element, is equality.

pub broadcast proof fn same_vec(a: &Vec<u8>, b: &Vec<u8>)
    ensures
        #[trigger] a.eq_spec(b) <==> a@ == b@,
{
    if a.eq_spec(b) {
        assert(a@ =~= b@);
    }
}

pub broadcast proof fn same_slice(a: &[u8], b: &[u8])
    ensures
        #[trigger] a.eq_spec(b) <==> a@ == b@,
{
    if a.eq_spec(b) {
        assert(a@ =~= b@);
    }
}

pub broadcast group group_bytes_eq {
    same_vec,
    same_slice,
}

}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn map(n: u128) -> HashMap<u128, u128> {
        (0..n).map(|k| (k * 7, k)).collect()
    }

    #[test]
    fn little_endian() {
        let x = 0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00_u128;
        assert!((0..16).all(|i| x.to_le_bytes()[i] == (x >> (8 * i)) as u8));
        assert!((0..8).all(|i| (x as u64).to_le_bytes()[i] == (x as u64 >> (8 * i)) as u8));
    }

    #[test]
    fn entries_has_each_once() {
        for n in [0, 1, 100] {
            let m = map(n);
            let got = entries(&m);
            assert_eq!(got.len(), m.len());
            let got: BTreeMap<u128, u128> = got.into_iter().map(|(k, v)| (k, *v)).collect();
            assert_eq!(got, m.into_iter().collect());
        }
    }

    #[test]
    fn all_is_every() {
        assert!(all(&map(0), |_, _| false, Ghost::assume_new()));
        assert!(all(&map(9), |k, v| k == v * 7, Ghost::assume_new()));
        assert!(!all(&map(9), |_, v| *v != 5, Ghost::assume_new()));
    }

    #[test]
    fn map_changes_each() {
        let new: BTreeMap<u128, u128> = super::map(map(3), |v| v + 1).into_iter().collect();
        assert_eq!(new, BTreeMap::from([(0, 1), (7, 2), (14, 3)]));
    }

    #[test]
    fn retain_keeps_what_passes() {
        let kept: BTreeMap<u128, u128> =
            retain(map(9), |v| v % 2 == 0, Ghost::assume_new()).into_iter().collect();
        assert_eq!(kept, BTreeMap::from([(0, 0), (14, 2), (28, 4), (42, 6), (56, 8)]));
    }
}
