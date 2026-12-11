//! How a rule hits one command that a catalog row covers, and how the path
//! check fails it.
//!
//! Everything here only raises a decision, so a notion that fires more often
//! than intended is safe.

#[cfg(creusot)]
use crate::argv::{
    ArgvL, SlotL, argv_spec, has_long, has_short, ints, lemma_ints_index, lemma_slots_index,
    slots_l,
};
use crate::argv::{Parse, Slot, long_is, short_is};
#[cfg(creusot)]
use crate::ast::Part;
use crate::ast::Word;
#[cfg(creusot)]
use crate::catalog::Row;
use crate::catalog::{Opt, OptName, Role};
use crate::classify::key_match;
#[cfg(creusot)]
use crate::classify::key_matches;
use crate::path::{any_pat_matches, inline_hit, inline_path_check, word_path_check};
#[cfg(creusot)]
use crate::path::{inline_path_fails, inline_path_hit, some_pat_matches, word_path_fails};
use crate::rule::{OptAlts, Pat, Rule, Scope};
use crate::verdict::UnknownKind;
#[cfg(creusot)]
use creusot_std::prelude::*;

#[cfg(creusot)]
#[logic(open)]
pub fn is_path_role(r: Role) -> bool {
    match r {
        Role::Path => true,
        Role::Inert | Role::Code => false,
    }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn slot_hits(targets: Seq<Pat>, parts: Seq<Part>, s: SlotL) -> bool {
    pearlite! {
        match s {
            SlotL::Opts(Some((r, off))) => is_path_role(r) && inline_path_hit(targets, parts, off),
            SlotL::Operand(r) => is_path_role(r) && some_pat_matches(targets, parts),
            SlotL::OptValue(r) => is_path_role(r) && some_pat_matches(targets, parts),
            SlotL::Opts(None) | SlotL::DashDash => false,
        }
    }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn targets_hit(targets: Seq<Pat>, ws: Seq<Word>, start: Int, slots: Seq<SlotL>) -> bool {
    pearlite! {
        targets.len() == 0
            || exists<k> 0 <= k && k < slots.len()
                && slot_hits(targets, ws[start + k].parts@, slots[k])
    }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn name_overlaps(n: OptName, o: Opt) -> bool {
    pearlite! {
        match n {
            OptName::Short(c) => has_short(o, c.byte),
            OptName::Long(l) => has_long(o, l.bytes@),
            OptName::Both(c, l) => has_short(o, c.byte) || has_long(o, l.bytes@),
        }
    }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn opt_seen_l(n: OptName, gopts: Seq<Opt>, seen: Seq<Int>) -> bool {
    pearlite! {
        exists<u> 0 <= u && u < seen.len() && 0 <= seen[u] && seen[u] < gopts.len()
            && name_overlaps(n, gopts[seen[u]])
    }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn alts_seen_l(names: Seq<OptName>, gopts: Seq<Opt>, seen: Seq<Int>) -> bool {
    pearlite! {
        exists<a> 0 <= a && a < names.len() && opt_seen_l(names[a], gopts, seen)
    }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn opts_hit(ropts: Seq<OptAlts>, gopts: Seq<Opt>, seen: Seq<Int>) -> bool {
    pearlite! { forall<t> 0 <= t && t < ropts.len() ==> alts_seen_l(ropts[t].names@, gopts, seen) }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn hit_parsed(
    rule: Rule,
    gopts: Seq<Opt>,
    ws: Seq<Word>,
    start: Int,
    slots: Seq<SlotL>,
    seen: Seq<Int>,
    piped: bool,
) -> bool {
    pearlite! {
        key_matches(rule.key@, ws)
            && opts_hit(rule.opts@, gopts, seen)
            && match rule.scope {
                Scope::Simple => targets_hit(rule.targets@, ws, start, slots),
                Scope::PipeInto => piped,
            }
    }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn hit_row(rule: Rule, row: Row, ws: Seq<Word>, piped: bool) -> bool {
    pearlite! {
        match argv_spec(row.grammar, ws, row.key@.len()) {
            ArgvL::Parsed(slots, seen) =>
                hit_parsed(rule, row.grammar.opts@, ws, row.key@.len(), slots, seen, piped),
            ArgvL::Unknown(_, _) => false,
        }
    }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn slot_fails(parts: Seq<Part>, s: SlotL, cwd: bool) -> bool {
    pearlite! {
        match s {
            SlotL::Opts(Some((r, off))) => is_path_role(r) && inline_path_fails(parts, off, cwd),
            SlotL::Operand(r) => is_path_role(r) && word_path_fails(parts, cwd),
            SlotL::OptValue(r) => is_path_role(r) && word_path_fails(parts, cwd),
            SlotL::Opts(None) | SlotL::DashDash => false,
        }
    }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn path_fail_parsed(ws: Seq<Word>, start: Int, slots: Seq<SlotL>, cwd: bool) -> bool {
    pearlite! {
        exists<k> 0 <= k && k < slots.len() && slot_fails(ws[start + k].parts@, slots[k], cwd)
    }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn path_fail_row(row: Row, ws: Seq<Word>, cwd: bool) -> bool {
    pearlite! {
        match argv_spec(row.grammar, ws, row.key@.len()) {
            ArgvL::Parsed(slots, _) => (cwd && row.cwd_sensitive)
                || path_fail_parsed(ws, row.key@.len(), slots, cwd),
            ArgvL::Unknown(_, _) => false,
        }
    }
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, requires(start@ + slots@.len() == ws@.len()))]
#[cfg_attr(creusot, ensures(result == targets_hit(targets@, ws@, start@, slots_l(slots@))))]
fn targets_hit_p(targets: &[Pat], ws: &[Word], start: usize, slots: &[Slot]) -> bool {
    if <[Pat]>::is_empty(targets) {
        return true;
    }
    #[cfg(creusot)]
    proof_assert! { lemma_slots_index(slots@); true };
    let mut k: usize = 0;
    #[cfg_attr(creusot, variant(slots@.len() - k@))]
    #[cfg_attr(creusot, invariant(k@ <= slots@.len()))]
    #[cfg_attr(creusot, invariant(forall<x> 0 <= x && x < k@
        ==> !slot_hits(targets@, ws@[start@ + x].parts@, slots_l(slots@)[x])))]
    while k < slots.len() {
        match slots[k] {
            Slot::Opts(Some((Role::Path, off))) => {
                if inline_hit(targets, &ws[start + k], off) {
                    return true;
                }
            }
            Slot::Operand(Role::Path) | Slot::OptValue(Role::Path) => {
                if any_pat_matches(targets, &ws[start + k]) {
                    return true;
                }
            }
            Slot::Opts(None | Some((Role::Inert | Role::Code, _)))
            | Slot::Operand(Role::Inert | Role::Code)
            | Slot::OptValue(Role::Inert | Role::Code)
            | Slot::DashDash => {}
        }
        k += 1;
    }
    false
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(result == name_overlaps(*n, *o)))]
fn overlaps(n: &OptName, o: &Opt) -> bool {
    match n {
        OptName::Short(c) => short_is(o, c.byte),
        OptName::Long(l) => long_is(o, &l.bytes),
        OptName::Both(c, l) => short_is(o, c.byte) || long_is(o, &l.bytes),
    }
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(result == exists<u> 0 <= u && u < seen@.len()
    && seen@[u]@ < gopts@.len() && name_overlaps(*n, gopts@[seen@[u]@])))]
fn opt_seen(n: &OptName, gopts: &[Opt], seen: &[usize]) -> bool {
    let mut u: usize = 0;
    #[cfg_attr(creusot, variant(seen@.len() - u@))]
    #[cfg_attr(creusot, invariant(u@ <= seen@.len()))]
    #[cfg_attr(creusot, invariant(forall<v> 0 <= v && v < u@
        ==> !(seen@[v]@ < gopts@.len() && name_overlaps(*n, gopts@[seen@[v]@]))))]
    while u < seen.len() {
        let o = seen[u];
        if o < gopts.len() && overlaps(n, &gopts[o]) {
            return true;
        }
        u += 1;
    }
    false
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(result == alts_seen_l(alts.names@, gopts@, ints(seen@))))]
fn alts_seen(alts: &OptAlts, gopts: &[Opt], seen: &[usize]) -> bool {
    let mut a: usize = 0;
    #[cfg_attr(creusot, variant(alts.names@.len() - a@))]
    #[cfg_attr(creusot, invariant(a@ <= alts.names@.len()))]
    #[cfg_attr(creusot, invariant(forall<x> 0 <= x && x < a@
        ==> !opt_seen_l(alts.names@[x], gopts@, ints(seen@))))]
    while a < alts.names.len() {
        #[cfg(creusot)]
        proof_assert! { lemma_ints_index(seen@); true };
        if opt_seen(&alts.names[a], gopts, seen) {
            return true;
        }
        a += 1;
    }
    false
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(result == opts_hit(ropts@, gopts@, ints(seen@))))]
fn opts_present(ropts: &[OptAlts], gopts: &[Opt], seen: &[usize]) -> bool {
    let mut t: usize = 0;
    #[cfg_attr(creusot, variant(ropts@.len() - t@))]
    #[cfg_attr(creusot, invariant(t@ <= ropts@.len()))]
    #[cfg_attr(creusot, invariant(forall<x> 0 <= x && x < t@
        ==> alts_seen_l(ropts@[x].names@, gopts@, ints(seen@))))]
    while t < ropts.len() {
        if !alts_seen(&ropts[t], gopts, seen) {
            return false;
        }
        t += 1;
    }
    true
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, requires(start@ + p.slots@.len() == ws@.len()))]
#[cfg_attr(creusot, ensures(result
    == hit_parsed(*rule, gopts@, ws@, start@, slots_l(p.slots@), ints(p.seen@), piped)))]
pub(crate) fn rule_hits(
    rule: &Rule,
    gopts: &[Opt],
    ws: &[Word],
    start: usize,
    p: &Parse,
    piped: bool,
) -> bool {
    if !key_match(&rule.key, ws) {
        return false;
    }
    if !opts_present(&rule.opts, gopts, &p.seen) {
        return false;
    }
    match rule.scope {
        Scope::Simple => targets_hit_p(&rule.targets, ws, start, &p.slots),
        Scope::PipeInto => piped,
    }
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, requires(start@ + slots@.len() == ws@.len()))]
#[cfg_attr(creusot, ensures(match result {
    None => !path_fail_parsed(ws@, start@, slots_l(slots@), cwd),
    Some((_, w)) => path_fail_parsed(ws@, start@, slots_l(slots@), cwd) && w@ < ws@.len(),
}))]
pub(crate) fn path_check(
    ws: &[Word],
    start: usize,
    slots: &[Slot],
    cwd: bool,
) -> Option<(UnknownKind, usize)> {
    #[cfg(creusot)]
    proof_assert! { lemma_slots_index(slots@); true };
    let mut k: usize = 0;
    #[cfg_attr(creusot, variant(slots@.len() - k@))]
    #[cfg_attr(creusot, invariant(k@ <= slots@.len()))]
    #[cfg_attr(creusot, invariant(forall<x> 0 <= x && x < k@
        ==> !slot_fails(ws@[start@ + x].parts@, slots_l(slots@)[x], cwd)))]
    while k < slots.len() {
        match slots[k] {
            Slot::Opts(Some((Role::Path, off))) => {
                if let Some(u) = inline_path_check(&ws[start + k], off, cwd) {
                    return Some((u, start + k));
                }
            }
            Slot::Operand(Role::Path) | Slot::OptValue(Role::Path) => {
                if let Some(u) = word_path_check(&ws[start + k], cwd) {
                    return Some((u, start + k));
                }
            }
            Slot::Opts(None | Some((Role::Inert | Role::Code, _)))
            | Slot::Operand(Role::Inert | Role::Code)
            | Slot::OptValue(Role::Inert | Role::Code)
            | Slot::DashDash => {}
        }
        k += 1;
    }
    None
}
