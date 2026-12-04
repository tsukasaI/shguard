//! Negative controls: every item here MUST fail to prove. Compiled only
//! under `#[cfg(all(creusot, shguard_mutants))]` (see `spikes/README.md` for
//! the command). The third control, `witness::mutant_forge`, lives in
//! `witness.rs` because `Witness::_sealed` is private.

use crate::decision::{Decision, join_l};
use creusot_std::prelude::*;

#[logic]
#[ensures(join_l(a, b) == a)]
pub fn mutant_false_lemma(a: Decision, b: Decision) {}

/// Non-decreasing variant in a function WITHOUT `#[check(terminates)]`
/// -> `vc_mutant_spin ✘ (1/2)`: loop variants are proved regardless.
pub fn mutant_spin(mut x: u32) {
    #[variant(x@)]
    while x > 0 {
        let unchanged = x;
        x = unchanged;
    }
}
