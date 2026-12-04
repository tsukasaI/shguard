use crate::witness::Verdict;
#[cfg(creusot)]
use crate::words::is_lit;
#[cfg(creusot)]
use crate::words::words_lit;
use creusot_std::prelude::*;

#[check(terminates)]
#[ensures(match *v {
    Verdict::Allow(w) => result && words_lit(*w.words),
    Verdict::Ask => !result,
})]
#[must_use]
pub fn is_allow(v: &Verdict) -> bool {
    match v {
        Verdict::Allow(_) => true,
        Verdict::Ask => false,
    }
}

#[check(terminates)]
#[requires(match *v {
    Verdict::Allow(w) => i@ < w.words.len() && j@ < w.words[i@].parts@.len(),
    Verdict::Ask => true,
})]
#[ensures(match *v {
    Verdict::Allow(w) => result && is_lit(w.words[i@].parts@[j@]),
    Verdict::Ask => !result,
})]
#[cfg_attr(
    not(creusot),
    expect(unused_variables, reason = "i, j are spec-only; contracts are erased")
)]
#[must_use]
pub fn part_is_lit(v: &Verdict, i: usize, j: usize) -> bool {
    match v {
        Verdict::Allow(w) => {
            proof_assert!(is_lit(w.words[i@].parts@[j@]));
            true
        }
        Verdict::Ask => false,
    }
}
