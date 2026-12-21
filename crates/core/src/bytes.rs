//! Byte strings: compare, copy.

use vstd::prelude::*;

verus! {

/// Stops at the first difference. Secrets are compared by their hashes, so time tells nothing.
pub fn same(a: &[u8], b: &[u8]) -> (r: bool)
    ensures
        r == (a@ == b@),
{
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len()
        invariant
            a.len() == b.len(),
            i <= a.len(),
            forall|j: int| 0 <= j < i ==> a@[j] == b@[j],
        decreases a.len() - i,
    {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    assert(a@ =~= b@);
    true
}

pub fn copy(a: &Vec<u8>) -> (r: Vec<u8>)
    ensures
        r@ == a@,
{
    let mut r = Vec::with_capacity(a.len());
    r.extend_from_slice(a.as_slice());
    assert(r@ =~= a@);
    r
}

} // verus!
