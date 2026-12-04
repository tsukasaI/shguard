#[cfg(creusot)]
use crate::words::words_lit;
use crate::words::{Word, all_lit};
use creusot_std::prelude::*;

#[expect(
    clippy::manual_non_exhaustive,
    reason = "non_exhaustive seals only across crates; _sealed seals the module"
)]
pub struct Witness {
    _sealed: (),
    pub words: Snapshot<Seq<Word>>,
}

impl Invariant for Witness {
    #[logic(open)]
    fn invariant(self) -> bool {
        pearlite! { words_lit(*self.words) }
    }
}

pub enum Verdict {
    Allow(Witness),
    Ask,
}

#[check(terminates)]
#[ensures(match result {
    Some(w) => *w.words == ws@,
    None => !words_lit(ws@),
})]
pub fn certify(ws: &[Word]) -> Option<Witness> {
    if all_lit(ws) {
        Some(Witness {
            _sealed: (),
            words: snapshot!(ws@),
        })
    } else {
        None
    }
}

#[check(terminates)]
#[ensures(match result {
    Verdict::Allow(w) => *w.words == ws@ && words_lit(ws@),
    Verdict::Ask => !words_lit(ws@),
})]
#[must_use]
pub fn decide(ws: &[Word]) -> Verdict {
    match certify(ws) {
        Some(w) => Verdict::Allow(w),
        None => Verdict::Ask,
    }
}

#[cfg(all(creusot, shguard_mutants))]
pub fn mutant_forge(ws: &[Word]) -> Witness {
    Witness {
        _sealed: (),
        words: snapshot!(ws@),
    }
}
