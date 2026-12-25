//! What Nuthatch decides, checked by Verus.

// compiler sees no proofs: what only they use looks unused
#![cfg_attr(not(verus_keep_ghost), allow(unused_braces, unused_imports, unused_mut, unused_variables))]

pub mod crypto;
pub mod engine;
pub mod model;
#[cfg(verus_keep_ghost)]
mod protocol;
pub mod state;
pub mod stdlib;
pub mod table;
mod theorems;
pub mod token;
pub mod wire;

vstd::prelude::verus! {

global layout usize is size == 8;

}
