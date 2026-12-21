//! What Nuthatch decides, checked by Verus.

pub mod bytes;
pub mod crypto;
pub mod engine;
pub mod model;
pub mod state;
pub mod table;
mod theorems;
pub mod token;
pub mod wire;

vstd::prelude::verus! {

global layout usize is size == 8;

} // verus!
