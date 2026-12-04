//! Rule hits, path checks and the final [`Verdict`]: theorem T3 (`decide`
//! computes `decision_of`) and theorem T4 (`decision_of` is monotone in the
//! rules).
//!
//! Everything here only raises a decision. Soundness means no wrong Allow,
//! so a notion that fires more often than intended is safe.
//!
//! Points a future edit must keep:
//!
//! - An uncovered simple command contributes Ask (its classification reason)
//!   and nothing else, so a Block rule on a command whose parse fails yields
//!   Ask, not Block.
//! - Targets compare the lead ASCII case-folded (`match_lead`), because macOS
//!   volumes are case-insensitive (`.GIT` is `.git` there). On a
//!   case-sensitive filesystem this over-matches (`/ETC` hits `/etc`), which
//!   only raises decisions.
//! - For `Exact`, `Prefix` and `Under`, with agreeing heads a pattern matches
//!   when either reading holds: on keys (`path_key`), or on the pattern's
//!   folded lead against the word's normalized lead. The loader admits only
//!   targets in normal form, so for them the second reading adds nothing; it
//!   is kept so the key reading only adds hits.
//! - Deliberately more permissive: a pattern with an opaque part beyond a
//!   leading `~` (`$HOME/x`) matches every word.

#[cfg(creusot)]
use crate::argv::{
    ArgvL, Phase, SlotL, argv_spec, has_long, has_opaque, has_short, ints, lemma_go_no_code,
    lemma_ints_index, lemma_slots_index, lit_prefix, no_code, slots_l,
};
use crate::argv::{ArgvResult, Parse, Slot, long_is, parse_argv, parts_view, short_is, word_view};
use crate::ast::{Opaque, Part, Script, Simple, Word};
use crate::bytes::{DOT, NON_ASCII, SLASH, bytes_eq, fold_ascii, normalize_path, starts_with};
#[cfg(creusot)]
use crate::bytes::{fold_l, lemma_sub_snoc, norm_l};
#[cfg(creusot)]
use crate::catalog::Row;
use crate::catalog::{Catalog, Opt, OptName, Role};
use crate::classify::{
    Classified, SimpleClass, Witness, classify_script, classify_simple, key_match,
};
#[cfg(creusot)]
use crate::classify::{covered_script, covered_simple, key_matches, row_covers};
use crate::decision::Decision;
#[cfg(creusot)]
use crate::decision::le;
use crate::rule::{OptAlts, Outcome, Pat, PatKind, Rule, Scope};
use crate::verdict::{Addr, Reason, UnknownKind};
#[cfg(creusot)]
use crate::verdict::{simple_at_l, valid_addr};
#[cfg(creusot)]
use creusot_std::prelude::*;

#[cfg(creusot)]
#[logic(open(crate))]
pub fn selected_row(rows: Seq<Row>, j: Int, ws: Seq<Word>) -> bool {
    pearlite! {
        row_covers(rows, j, ws) && forall<m> 0 <= m && m < j ==> !row_covers(rows, m, ws)
    }
}

#[cfg(creusot)]
#[logic]
#[ensures(forall<j, m> selected_row(rows, j, ws) && selected_row(rows, m, ws) ==> j == m)]
pub fn lemma_selected_unique(rows: Seq<Row>, ws: Seq<Word>) {}

#[cfg(creusot)]
#[logic(open)]
#[variant(parts.len() - j)]
pub fn lead_skip(parts: Seq<Part>, j: Int) -> Int {
    pearlite! {
        if j < 0 || j >= parts.len() {
            parts.len()
        } else {
            match parts[j] {
                Part::Lit(b) => if b@.len() == 0 { lead_skip(parts, j + 1) } else { j },
                Part::Opaque(_) => j,
            }
        }
    }
}

#[cfg(creusot)]
#[logic(open)]
pub fn is_tilde(p: Part) -> bool {
    match p {
        Part::Opaque(Opaque::Tilde) => true,
        Part::Opaque(Opaque::Var(_)) | Part::Lit(_) => false,
    }
}

#[cfg(creusot)]
#[logic(open)]
pub fn path_tilde(parts: Seq<Part>) -> bool {
    pearlite! { lead_skip(parts, 0) < parts.len() && is_tilde(parts[lead_skip(parts, 0)]) }
}

#[cfg(creusot)]
#[logic(open)]
pub fn body_start(parts: Seq<Part>) -> Int {
    if path_tilde(parts) {
        lead_skip(parts, 0) + 1
    } else {
        0
    }
}

#[cfg(creusot)]
#[logic(open)]
pub fn path_lead(parts: Seq<Part>) -> Seq<u8> {
    lit_prefix(parts, body_start(parts))
}

#[cfg(creusot)]
#[logic(open)]
pub fn path_more(parts: Seq<Part>) -> bool {
    has_opaque(parts, body_start(parts))
}

#[cfg(creusot)]
#[logic(open)]
pub fn starts_slash(b: Seq<u8>) -> bool {
    pearlite! { b.len() > 0 && b[0] == SLASH }
}

#[cfg(creusot)]
#[logic(open)]
pub fn match_lead(parts: Seq<Part>) -> Seq<u8> {
    fold_l(path_lead(parts))
}

#[cfg(creusot)]
#[logic(open)]
pub fn path_norm(parts: Seq<Part>) -> Seq<u8> {
    if !path_more(parts) {
        norm_l(match_lead(parts))
    } else {
        match_lead(parts)
    }
}

#[cfg(creusot)]
#[logic(open)]
pub fn path_key(parts: Seq<Part>) -> Seq<u8> {
    if path_tilde(parts) && !path_more(parts) && path_lead(parts).len() == 0 {
        Seq::singleton(SLASH)
    } else {
        path_norm(parts)
    }
}

#[cfg(creusot)]
#[logic(open)]
pub fn is_prefix(q: Seq<u8>, s: Seq<u8>) -> bool {
    pearlite! { q.len() <= s.len() && s.subsequence(0, q.len()) == q }
}

#[cfg(creusot)]
#[logic(open)]
pub fn under_l(q: Seq<u8>, s: Seq<u8>) -> bool {
    pearlite! {
        is_prefix(q, s)
            && (q.len() == s.len()
                || s[q.len()] == SLASH
                || (q.len() > 0 && q[q.len() - 1] == SLASH))
    }
}

#[cfg(creusot)]
#[logic]
#[requires(under_l(q, s))]
#[requires(q.len() < s.len())]
#[requires(q.len() == 0 || q[q.len() - 1] != SLASH)]
#[ensures(s[q.len()] == SLASH)]
pub fn lemma_under_boundary(q: Seq<u8>, s: Seq<u8>) {}

#[cfg(creusot)]
#[logic(open)]
pub fn seg_at(p: Seq<u8>, k: Seq<u8>, i: Int) -> bool {
    pearlite! {
        0 <= i && i + p.len() <= k.len()
            && (i == 0 || k[i - 1] == SLASH)
            && k.subsequence(i, i + p.len()) == p
    }
}

#[cfg(creusot)]
#[logic(open)]
pub fn seg_end(p: Seq<u8>, k: Seq<u8>, i: Int) -> bool {
    pearlite! { i + p.len() == k.len() || k[i + p.len()] == SLASH }
}

#[cfg(creusot)]
#[logic(open)]
pub fn seg_hit_l(p: Seq<u8>, k: Seq<u8>, i: Int, whole: bool) -> bool {
    seg_at(p, k, i) && (!whole || seg_end(p, k, i))
}

#[cfg(creusot)]
#[logic(open)]
pub fn component_l(p: Seq<u8>, k: Seq<u8>, whole: bool) -> bool {
    pearlite! { exists<i> seg_hit_l(p, k, i, whole) }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn anchored_match_view(pat: Pat, wt: bool, wnorm: Seq<u8>, wkey: Seq<u8>, wmore: bool) -> bool {
    pearlite! {
        if path_tilde(pat.parts@) != wt {
            !path_tilde(pat.parts@) && match_lead(pat.parts@).len() == 0
                && match pat.kind {
                    PatKind::Prefix => true,
                    PatKind::Exact => false,
                    PatKind::Under => false,
                    PatKind::Component => false,
                    PatKind::ComponentPrefix => false,
                }
        } else {
            match pat.kind {
                PatKind::Exact => !wmore
                    && (wnorm == match_lead(pat.parts@) || wkey == path_key(pat.parts@)),
                PatKind::Prefix => is_prefix(match_lead(pat.parts@), wnorm)
                    || is_prefix(path_key(pat.parts@), wkey),
                PatKind::Under => under_l(match_lead(pat.parts@), wnorm)
                    || under_l(path_key(pat.parts@), wkey),
                PatKind::Component => false,
                PatKind::ComponentPrefix => false,
            }
        }
    }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn pat_match_view(pat: Pat, wt: bool, wnorm: Seq<u8>, wkey: Seq<u8>, wmore: bool) -> bool {
    pearlite! {
        if path_more(pat.parts@) {
            true
        } else {
            match pat.kind {
                PatKind::Component => component_l(path_key(pat.parts@), wkey, true),
                PatKind::ComponentPrefix => component_l(path_key(pat.parts@), wkey, false),
                PatKind::Exact => anchored_match_view(pat, wt, wnorm, wkey, wmore),
                PatKind::Prefix => anchored_match_view(pat, wt, wnorm, wkey, wmore),
                PatKind::Under => anchored_match_view(pat, wt, wnorm, wkey, wmore),
            }
        }
    }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn pat_matches(pat: Pat, parts: Seq<Part>) -> bool {
    pat_match_view(
        pat,
        path_tilde(parts),
        path_norm(parts),
        path_key(parts),
        path_more(parts),
    )
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn some_pat_matches(targets: Seq<Pat>, parts: Seq<Part>) -> bool {
    pearlite! { exists<t> 0 <= t && t < targets.len() && pat_matches(targets[t], parts) }
}

#[cfg(creusot)]
#[logic(open)]
pub fn is_path_role(r: Role) -> bool {
    match r {
        Role::Path => true,
        Role::Inert | Role::Code => false,
    }
}

#[cfg(creusot)]
#[logic(open)]
pub fn inline_value(parts: Seq<Part>, off: Int) -> Seq<u8> {
    pearlite! { lit_prefix(parts, 0).subsequence(off, lit_prefix(parts, 0).len()) }
}

#[cfg(creusot)]
#[logic(open)]
pub fn inline_norm(v: Seq<u8>) -> Seq<u8> {
    norm_l(fold_l(v))
}

/// The inline value cannot be read: the option word is opaque or `off` is
/// outside it. `argv_spec` never builds such a slot, but nothing proves that
/// alignment, so a bad value fails closed: it hits every pattern and fails
/// the path check.
#[cfg(creusot)]
#[logic(open)]
pub fn inline_bad(parts: Seq<Part>, off: Int) -> bool {
    pearlite! { has_opaque(parts, 0) || off < 0 || off > lit_prefix(parts, 0).len() }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn inline_path_hit(targets: Seq<Pat>, parts: Seq<Part>, off: Int) -> bool {
    pearlite! {
        inline_bad(parts, off)
            || exists<t> 0 <= t && t < targets.len()
                && pat_match_view(targets[t], false, inline_norm(inline_value(parts, off)),
                    inline_norm(inline_value(parts, off)), false)
    }
}

#[cfg(creusot)]
#[logic(open)]
pub fn inline_path_fails(parts: Seq<Part>, off: Int, cwd: bool) -> bool {
    pearlite! {
        inline_bad(parts, off)
            || has_dotdot_l(inline_value(parts, off))
            || has_nonascii_l(inline_value(parts, off))
            || (cwd && !starts_slash(inline_value(parts, off)))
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
pub fn sel_hit(rows: Seq<Row>, rule: Rule, ws: Seq<Word>, piped: bool) -> bool {
    pearlite! { exists<j> selected_row(rows, j, ws) && hit_row(rule, rows[j], ws, piped) }
}

#[cfg(creusot)]
#[logic(open)]
pub fn dotdot_at(b: Seq<u8>, i: Int) -> bool {
    pearlite! {
        0 <= i && i + 1 < b.len() && b[i] == DOT && b[i + 1] == DOT
            && (i == 0 || b[i - 1] == SLASH)
            && (i + 2 == b.len() || b[i + 2] == SLASH)
    }
}

#[cfg(creusot)]
#[logic(open)]
pub fn has_dotdot_l(b: Seq<u8>) -> bool {
    pearlite! { exists<i> dotdot_at(b, i) }
}

#[cfg(creusot)]
#[logic(open)]
pub fn nonascii_at(b: Seq<u8>, i: Int) -> bool {
    pearlite! { 0 <= i && i < b.len() && b[i] >= NON_ASCII }
}

#[cfg(creusot)]
#[logic(open)]
pub fn has_nonascii_l(b: Seq<u8>) -> bool {
    pearlite! { exists<i> nonascii_at(b, i) }
}

#[cfg(creusot)]
#[logic(open)]
pub fn word_path_fails(parts: Seq<Part>, cwd: bool) -> bool {
    path_more(parts)
        || has_dotdot_l(path_lead(parts))
        || has_nonascii_l(path_lead(parts))
        || (cwd && !path_tilde(parts) && !starts_slash(path_lead(parts)))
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

#[cfg(creusot)]
#[logic(open(crate))]
pub fn sel_path_fail(rows: Seq<Row>, ws: Seq<Word>, cwd: bool) -> bool {
    pearlite! { exists<j> selected_row(rows, j, ws) && path_fail_row(rows[j], ws, cwd) }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn sel_cwd(rows: Seq<Row>, ws: Seq<Word>) -> bool {
    pearlite! { exists<j> selected_row(rows, j, ws) && rows[j].changes_cwd }
}

#[cfg(creusot)]
#[logic]
#[requires(selected_row(rows, j, ws))]
#[ensures(forall<rule: Rule, piped: bool>
    sel_hit(rows, rule, ws, piped) == hit_row(rule, rows[j], ws, piped))]
#[ensures(forall<cwd: bool> sel_path_fail(rows, ws, cwd) == path_fail_row(rows[j], ws, cwd))]
#[ensures(sel_cwd(rows, ws) == rows[j].changes_cwd)]
pub fn lemma_sel(rows: Seq<Row>, j: Int, ws: Seq<Word>) {
    lemma_selected_unique(rows, ws)
}

#[cfg(creusot)]
#[logic(open)]
pub fn pos_before(b: Addr, i: Int, k: Int, c: Int) -> bool {
    pearlite! {
        b.item@ < i || (b.item@ == i && (b.link@ < k || (b.link@ == k && b.cmd@ < c)))
    }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn cwd_upto(cat: Catalog, sc: Script, i: Int, k: Int, c: Int) -> bool {
    pearlite! {
        exists<b: Addr> valid_addr(sc, b) && pos_before(b, i, k, c)
            && sel_cwd(cat.rows@, simple_at_l(sc, b).words@)
    }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn cwd_before(cat: Catalog, sc: Script, a: Addr) -> bool {
    pearlite! { cwd_upto(cat, sc, a.item@, a.link@, a.cmd@) }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn hits_at(cat: Catalog, rule: Rule, sc: Script, a: Addr) -> bool {
    pearlite! {
        valid_addr(sc, a) && sel_hit(cat.rows@, rule, simple_at_l(sc, a).words@, a.cmd@ > 0)
    }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn path_fails_at(cat: Catalog, sc: Script, a: Addr) -> bool {
    pearlite! {
        valid_addr(sc, a)
            && sel_path_fail(cat.rows@, simple_at_l(sc, a).words@, cwd_before(cat, sc, a))
    }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn cmd_block(cat: Catalog, rules: Seq<Rule>, sc: Script, a: Addr) -> bool {
    pearlite! {
        exists<r> 0 <= r && r < rules.len() && rules[r].outcome == Outcome::Block
            && hits_at(cat, rules[r], sc, a)
    }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn cmd_ask(cat: Catalog, rules: Seq<Rule>, sc: Script, a: Addr) -> bool {
    pearlite! {
        (valid_addr(sc, a) && !covered_simple(cat, simple_at_l(sc, a)))
            || path_fails_at(cat, sc, a)
            || exists<r> 0 <= r && r < rules.len() && rules[r].outcome == Outcome::Ask
                && hits_at(cat, rules[r], sc, a)
    }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn block_upto(cat: Catalog, rules: Seq<Rule>, sc: Script, i: Int, k: Int, c: Int) -> bool {
    pearlite! {
        exists<b: Addr> valid_addr(sc, b) && pos_before(b, i, k, c) && cmd_block(cat, rules, sc, b)
    }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn ask_upto(cat: Catalog, rules: Seq<Rule>, sc: Script, i: Int, k: Int, c: Int) -> bool {
    pearlite! {
        exists<b: Addr> valid_addr(sc, b) && pos_before(b, i, k, c) && cmd_ask(cat, rules, sc, b)
    }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn any_block(cat: Catalog, rules: Seq<Rule>, sc: Script) -> bool {
    pearlite! { exists<a: Addr> cmd_block(cat, rules, sc, a) }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn any_ask(cat: Catalog, rules: Seq<Rule>, sc: Script) -> bool {
    pearlite! { exists<a: Addr> cmd_ask(cat, rules, sc, a) }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn decision_of(cat: Catalog, rules: Seq<Rule>, sc: Script) -> Decision {
    if any_block(cat, rules, sc) {
        Decision::Block
    } else if any_ask(cat, rules, sc) {
        Decision::Ask
    } else {
        Decision::Allow
    }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn no_hits(cat: Catalog, rules: Seq<Rule>, sc: Script) -> bool {
    pearlite! {
        forall<r, a: Addr> 0 <= r && r < rules.len() ==> !hits_at(cat, rules[r], sc, a)
    }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn no_path_fail(cat: Catalog, sc: Script) -> bool {
    pearlite! { forall<a: Addr> !path_fails_at(cat, sc, a) }
}

#[cfg(creusot)]
#[logic]
#[requires(forall<i> 0 <= i && i < r.len() ==> exists<j> 0 <= j && j < r2.len() && r2[j] == r[i])]
#[ensures(le(decision_of(c, r, s), decision_of(c, r2, s)))]
pub fn lemma_decide_monotone(c: Catalog, r: Seq<Rule>, r2: Seq<Rule>, s: Script) {
    lemma_cmd_monotone(c, r, r2, s)
}

#[cfg(creusot)]
#[logic]
#[requires(forall<i> 0 <= i && i < r.len() ==> exists<j> 0 <= j && j < r2.len() && r2[j] == r[i])]
#[ensures(forall<a: Addr> cmd_block(c, r, s, a) ==> cmd_block(c, r2, s, a))]
#[ensures(forall<a: Addr> cmd_ask(c, r, s, a) ==> cmd_ask(c, r2, s, a))]
pub fn lemma_cmd_monotone(c: Catalog, r: Seq<Rule>, r2: Seq<Rule>, s: Script) {}

#[cfg(creusot)]
#[logic]
#[ensures(decision_of(c, r, s) == Decision::Allow ==> covered_script(c, s))]
#[ensures(decision_of(c, r, s) == Decision::Allow ==> no_hits(c, r, s))]
#[ensures(decision_of(c, r, s) == Decision::Allow ==> no_path_fail(c, s))]
pub fn lemma_allow_corollary(c: Catalog, r: Seq<Rule>, s: Script) {
    lemma_hit_finding(c, r, s)
}

#[cfg(creusot)]
#[logic]
#[ensures(forall<x, a: Addr> 0 <= x && x < r.len() && hits_at(c, r[x], s, a)
    ==> cmd_block(c, r, s, a) || cmd_ask(c, r, s, a))]
pub fn lemma_hit_finding(c: Catalog, r: Seq<Rule>, s: Script) {}

#[cfg(creusot)]
#[logic]
#[requires(row_covers(rows, j, ws))]
#[ensures(match argv_spec(rows[j].grammar, ws, rows[j].key@.len()) {
    ArgvL::Parsed(slots, _) => no_code(slots),
    ArgvL::Unknown(_, _) => false,
})]
pub fn lemma_covered_no_code(rows: Seq<Row>, j: Int, ws: Seq<Word>) {
    pearlite! {
        lemma_go_no_code(rows[j].grammar, ws, rows[j].key@.len(), Phase::Options, 0,
            Seq::empty(), Seq::empty())
    }
}

#[cfg(creusot)]
#[logic]
#[requires(valid_addr(sc, a))]
#[ensures(forall<b: Addr> valid_addr(sc, b) && b.item == a.item && b.link == a.link
    && b.cmd == a.cmd ==> simple_at_l(sc, b) == simple_at_l(sc, a)
        && cmd_block(cat, rules, sc, b) == cmd_block(cat, rules, sc, a)
        && cmd_ask(cat, rules, sc, b) == cmd_ask(cat, rules, sc, a))]
pub fn lemma_same_cmd(cat: Catalog, rules: Seq<Rule>, sc: Script, a: Addr) {}

#[cfg(creusot)]
#[logic]
#[requires(valid_addr(sc, a))]
#[ensures(block_upto(cat, rules, sc, a.item@, a.link@, a.cmd@ + 1)
    == (block_upto(cat, rules, sc, a.item@, a.link@, a.cmd@) || cmd_block(cat, rules, sc, a)))]
#[ensures(ask_upto(cat, rules, sc, a.item@, a.link@, a.cmd@ + 1)
    == (ask_upto(cat, rules, sc, a.item@, a.link@, a.cmd@) || cmd_ask(cat, rules, sc, a)))]
#[ensures(cwd_upto(cat, sc, a.item@, a.link@, a.cmd@ + 1)
    == (cwd_upto(cat, sc, a.item@, a.link@, a.cmd@)
        || sel_cwd(cat.rows@, simple_at_l(sc, a).words@)))]
pub fn lemma_upto_step(cat: Catalog, rules: Seq<Rule>, sc: Script, a: Addr) {
    lemma_same_cmd(cat, rules, sc, a)
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn pipe_len(sc: Script, i: Int, k: Int) -> Int {
    pearlite! {
        if k == 0 {
            sc.items@[i].first.cmds@.len()
        } else {
            sc.items@[i].rest@[k - 1].rhs.cmds@.len()
        }
    }
}

#[cfg(creusot)]
#[logic]
#[requires(0 <= i && i < sc.items@.len() && 0 <= k && k <= sc.items@[i].rest@.len())]
#[ensures(block_upto(cat, rules, sc, i, k, pipe_len(sc, i, k))
    == block_upto(cat, rules, sc, i, k + 1, 0))]
#[ensures(ask_upto(cat, rules, sc, i, k, pipe_len(sc, i, k))
    == ask_upto(cat, rules, sc, i, k + 1, 0))]
#[ensures(cwd_upto(cat, sc, i, k, pipe_len(sc, i, k)) == cwd_upto(cat, sc, i, k + 1, 0))]
pub fn lemma_upto_link(cat: Catalog, rules: Seq<Rule>, sc: Script, i: Int, k: Int) {}

#[cfg(creusot)]
#[logic]
#[requires(0 <= i && i < sc.items@.len())]
#[ensures(block_upto(cat, rules, sc, i, sc.items@[i].rest@.len() + 1, 0)
    == block_upto(cat, rules, sc, i + 1, 0, 0))]
#[ensures(ask_upto(cat, rules, sc, i, sc.items@[i].rest@.len() + 1, 0)
    == ask_upto(cat, rules, sc, i + 1, 0, 0))]
#[ensures(cwd_upto(cat, sc, i, sc.items@[i].rest@.len() + 1, 0) == cwd_upto(cat, sc, i + 1, 0, 0))]
pub fn lemma_upto_item(cat: Catalog, rules: Seq<Rule>, sc: Script, i: Int) {}

#[cfg(creusot)]
#[logic]
#[ensures(!block_upto(cat, rules, sc, 0, 0, 0) && !ask_upto(cat, rules, sc, 0, 0, 0)
    && !cwd_upto(cat, sc, 0, 0, 0))]
#[ensures(block_upto(cat, rules, sc, sc.items@.len(), 0, 0) == any_block(cat, rules, sc))]
#[ensures(ask_upto(cat, rules, sc, sc.items@.len(), 0, 0) == any_ask(cat, rules, sc))]
pub fn lemma_upto_ends(cat: Catalog, rules: Seq<Rule>, sc: Script) {}

/// Proof that a script may run without asking: only [`decide`] builds one
/// (`_sealed` is private to this module and there is no public constructor
/// or conversion).
#[cfg_attr(not(creusot), derive(Debug))]
pub struct Allowed {
    _sealed: (),
    #[cfg_attr(
        not(any(creusot, test)),
        expect(dead_code, reason = "held for the proof invariant; no program reader")
    )]
    pub(crate) witness: Witness,
    #[cfg(creusot)]
    pub(crate) rules: Snapshot<Seq<Rule>>,
}

#[cfg(creusot)]
impl Invariant for Allowed {
    #[logic(open(crate))]
    fn invariant(self) -> bool {
        pearlite! {
            covered_script(*self.witness.cat, self.witness.script)
                && no_hits(*self.witness.cat, *self.rules, self.witness.script)
                && no_path_fail(*self.witness.cat, self.witness.script)
        }
    }
}

/// The kernel's answer for a script. Every arm owns the script (#1006).
#[cfg_attr(not(creusot), derive(Debug))]
pub enum Verdict {
    /// Run without asking.
    Allow(Allowed),
    /// Ask the user first: the script and the first Ask-level reason.
    Ask(Script, Reason),
    /// Refuse: the script and the first Block rule hit.
    Block(Script, Reason),
}

#[cfg(creusot)]
#[logic(open)]
pub fn verdict_decision(v: Verdict) -> Decision {
    match v {
        Verdict::Allow(_) => Decision::Allow,
        Verdict::Ask(_, _) => Decision::Ask,
        Verdict::Block(_, _) => Decision::Block,
    }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn verdict_script(v: Verdict) -> Script {
    match v {
        Verdict::Allow(a) => a.witness.script,
        Verdict::Ask(s, _) | Verdict::Block(s, _) => s,
    }
}

impl Verdict {
    /// The decision alone; kept for the integration tests, as an exception to
    /// #1129.
    #[cfg_attr(creusot, check(terminates))]
    #[cfg_attr(creusot, ensures(result == verdict_decision(*self)))]
    #[must_use]
    pub fn decision(&self) -> Decision {
        match self {
            Verdict::Allow(_) => Decision::Allow,
            Verdict::Ask(_, _) => Decision::Ask,
            Verdict::Block(_, _) => Decision::Block,
        }
    }
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(result@ == lead_skip(parts@, 0)))]
#[cfg_attr(creusot, ensures(result@ <= parts@.len()))]
fn first_nonempty(parts: &[Part]) -> usize {
    let mut j: usize = 0;
    #[cfg_attr(creusot, variant(parts@.len() - j@))]
    #[cfg_attr(creusot, invariant(j@ <= parts@.len()))]
    #[cfg_attr(creusot, invariant(lead_skip(parts@, j@) == lead_skip(parts@, 0)))]
    while j < parts.len() {
        match &parts[j] {
            Part::Lit(b) => {
                if !<[u8]>::is_empty(b) {
                    return j;
                }
            }
            Part::Opaque(_) => return j,
        }
        j += 1;
    }
    j
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(result.0 == path_tilde(parts@)))]
#[cfg_attr(creusot, ensures(result.1@ == path_lead(parts@)))]
#[cfg_attr(creusot, ensures(result.2 == path_more(parts@)))]
fn path_shape(parts: &[Part]) -> (bool, Vec<u8>, bool) {
    let h = first_nonempty(parts);
    let tilde = h < parts.len()
        && match &parts[h] {
            Part::Opaque(Opaque::Tilde) => true,
            Part::Opaque(Opaque::Var(_)) | Part::Lit(_) => false,
        };
    let from = if tilde { h + 1 } else { 0 };
    let (lead, more) = parts_view(parts, from);
    (tilde, lead, more)
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(result@ == fold_l(lead@)))]
fn folded(mut lead: Vec<u8>) -> Vec<u8> {
    fold_ascii(&mut lead);
    lead
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(result@
    == if !more { norm_l(fold_l(lead@)) } else { fold_l(lead@) }))]
fn path_norm_of(lead: Vec<u8>, more: bool) -> Vec<u8> {
    let lead = folded(lead);
    if more { lead } else { normalize_path(&lead) }
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(result == under_l(q@, s@)))]
fn under(s: &[u8], q: &[u8]) -> bool {
    if !starts_with(s, q) {
        return false;
    }
    q.len() == s.len() || s[q.len()] == SLASH || (!<[u8]>::is_empty(q) && q[q.len() - 1] == SLASH)
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(result@ == Seq::singleton(SLASH)))]
#[expect(
    clippy::vec_init_then_push,
    reason = "`vec!` would need creusot-std's own macro; `push` is already specified"
)]
fn slash() -> Vec<u8> {
    let mut v: Vec<u8> = Vec::new();
    v.push(SLASH);
    #[cfg(creusot)]
    proof_assert!(v@.ext_eq(Seq::singleton(SLASH)));
    v
}

struct PathView {
    tilde: bool,
    lead: Vec<u8>,
    norm: Vec<u8>,
    key: Vec<u8>,
    more: bool,
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(result.tilde == path_tilde(parts@)))]
#[cfg_attr(creusot, ensures(result.lead@ == match_lead(parts@)))]
#[cfg_attr(creusot, ensures(result.norm@ == path_norm(parts@)))]
#[cfg_attr(creusot, ensures(result.key@ == path_key(parts@)))]
#[cfg_attr(creusot, ensures(result.more == path_more(parts@)))]
fn path_view(parts: &[Part]) -> PathView {
    // Three owned copies of the lead from three calls, each carrying the
    // `path_shape` contract, instead of relying on a spec for `Vec::clone`.
    let (tilde, lead, more) = path_shape(parts);
    let (_, lead2, _) = path_shape(parts);
    let (_, lead3, _) = path_shape(parts);
    let bare = tilde && !more && <[u8]>::is_empty(&lead);
    let norm = path_norm_of(lead2, more);
    let key = if bare {
        slash()
    } else {
        path_norm_of(lead3, more)
    };
    PathView {
        tilde,
        lead: folded(lead),
        norm,
        key,
        more,
    }
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, requires(i@ + p@.len() <= k@.len()))]
#[cfg_attr(creusot, ensures(result == (k@.subsequence(i@, i@ + p@.len()) == p@)))]
fn eq_at(k: &[u8], i: usize, p: &[u8]) -> bool {
    let mut j: usize = 0;
    #[cfg_attr(creusot, variant(p@.len() - j@))]
    #[cfg_attr(creusot, invariant(j@ <= p@.len()))]
    #[cfg_attr(creusot, invariant(forall<m> 0 <= m && m < j@ ==> k@[i@ + m] == p@[m]))]
    while j < p.len() {
        if k[i + j] != p[j] {
            #[cfg(creusot)]
            proof_assert!(k@.subsequence(i@, i@ + p@.len())[j@] != p@[j@]);
            return false;
        }
        j += 1;
    }
    #[cfg(creusot)]
    proof_assert!(k@.subsequence(i@, i@ + p@.len()).ext_eq(p@));
    true
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, requires(i@ + p@.len() <= k@.len()))]
#[cfg_attr(creusot, ensures(result == seg_hit_l(p@, k@, i@, whole)))]
fn seg_hit(k: &[u8], p: &[u8], i: usize, whole: bool) -> bool {
    let starts = i == 0 || k[i - 1] == SLASH;
    let end = i + p.len();
    let ends = end == k.len() || k[end] == SLASH;
    starts && eq_at(k, i, p) && (!whole || ends)
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(result == component_l(p@, k@, whole)))]
fn component(k: &[u8], p: &[u8], whole: bool) -> bool {
    if p.len() > k.len() {
        #[cfg(creusot)]
        proof_assert!(forall<j> !seg_hit_l(p@, k@, j, whole));
        return false;
    }
    let last = k.len() - p.len();
    let mut i: usize = 0;
    #[cfg_attr(creusot, variant(last@ - i@))]
    #[cfg_attr(creusot, invariant(i@ <= last@))]
    #[cfg_attr(creusot, invariant(forall<j> 0 <= j && j < i@ ==> !seg_hit_l(p@, k@, j, whole)))]
    while i < last {
        if seg_hit(k, p, i, whole) {
            return true;
        }
        i += 1;
    }
    let hit = seg_hit(k, p, last, whole);
    #[cfg(creusot)]
    proof_assert!(hit || forall<j> 0 <= j && j <= last@ ==> !seg_hit_l(p@, k@, j, whole));
    #[cfg(creusot)]
    proof_assert!(hit || forall<j> !seg_hit_l(p@, k@, j, whole));
    hit
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(result == pat_match_view(*pat, w.tilde, w.norm@, w.key@, w.more)))]
fn pat_match(pat: &Pat, w: &PathView) -> bool {
    let p = path_view(&pat.parts);
    if p.more {
        return true;
    }
    match pat.kind {
        PatKind::Component => return component(&w.key, &p.key, true),
        PatKind::ComponentPrefix => return component(&w.key, &p.key, false),
        PatKind::Exact | PatKind::Prefix | PatKind::Under => {}
    }
    if p.tilde != w.tilde {
        return !p.tilde
            && <[u8]>::is_empty(&p.lead)
            && match pat.kind {
                PatKind::Prefix => true,
                PatKind::Exact | PatKind::Under | PatKind::Component | PatKind::ComponentPrefix => {
                    false
                }
            };
    }
    match pat.kind {
        PatKind::Exact => !w.more && (bytes_eq(&w.norm, &p.lead) || bytes_eq(&w.key, &p.key)),
        PatKind::Prefix => starts_with(&w.norm, &p.lead) || starts_with(&w.key, &p.key),
        PatKind::Under => under(&w.norm, &p.lead) || under(&w.key, &p.key),
        PatKind::Component | PatKind::ComponentPrefix => false,
    }
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(result == some_pat_matches(targets@, w.parts@)))]
fn any_pat_matches(targets: &[Pat], w: &Word) -> bool {
    let wv = path_view(&w.parts);
    let mut t: usize = 0;
    #[cfg_attr(creusot, variant(targets@.len() - t@))]
    #[cfg_attr(creusot, invariant(t@ <= targets@.len()))]
    #[cfg_attr(creusot, invariant(forall<x> 0 <= x && x < t@
        ==> !pat_matches(targets@[x], w.parts@)))]
    while t < targets.len() {
        if pat_match(&targets[t], &wv) {
            return true;
        }
        t += 1;
    }
    false
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, requires(off@ <= b@.len()))]
#[cfg_attr(creusot, ensures(result@ == b@.subsequence(off@, b@.len())))]
fn suffix_from(b: &[u8], off: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    #[cfg(creusot)]
    proof_assert! { b@.subsequence(off@, off@).ext_eq(Seq::empty()) };
    let mut j = off;
    #[cfg_attr(creusot, variant(b@.len() - j@))]
    #[cfg_attr(creusot, invariant(off@ <= j@ && j@ <= b@.len()))]
    #[cfg_attr(creusot, invariant(out@ == b@.subsequence(off@, j@)))]
    while j < b.len() {
        #[cfg(creusot)]
        proof_assert! { lemma_sub_snoc(b@, off@, j@); true };
        out.push(b[j]);
        j += 1;
    }
    out
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, requires(off@ <= b@.len()))]
#[cfg_attr(creusot, ensures(!result.tilde && !result.more))]
#[cfg_attr(creusot, ensures(result.lead@ == fold_l(b@.subsequence(off@, b@.len()))))]
#[cfg_attr(creusot, ensures(result.norm@ == inline_norm(b@.subsequence(off@, b@.len()))))]
#[cfg_attr(creusot, ensures(result.key@ == inline_norm(b@.subsequence(off@, b@.len()))))]
fn inline_view(b: &[u8], off: usize) -> PathView {
    // Three owned copies, from three calls, as `path_view` does.
    let lead = suffix_from(b, off);
    let lead2 = suffix_from(b, off);
    let lead3 = suffix_from(b, off);
    let norm = path_norm_of(lead2, false);
    let key = path_norm_of(lead3, false);
    PathView {
        tilde: false,
        lead: folded(lead),
        norm,
        key,
        more: false,
    }
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(result == inline_path_hit(targets@, w.parts@, off@)))]
fn inline_hit(targets: &[Pat], w: &Word, off: usize) -> bool {
    let (b, opaque) = word_view(w);
    if opaque || off > b.len() {
        return true;
    }
    let wv = inline_view(&b, off);
    let mut t: usize = 0;
    #[cfg_attr(creusot, variant(targets@.len() - t@))]
    #[cfg_attr(creusot, invariant(t@ <= targets@.len()))]
    #[cfg_attr(creusot, invariant(forall<x> 0 <= x && x < t@
        ==> !pat_match_view(targets@[x], false, inline_norm(inline_value(w.parts@, off@)),
            inline_norm(inline_value(w.parts@, off@)), false)))]
    while t < targets.len() {
        if pat_match(&targets[t], &wv) {
            return true;
        }
        t += 1;
    }
    false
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
fn rule_hits(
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
#[cfg_attr(creusot, ensures(result == has_dotdot_l(b@)))]
fn has_dotdot(b: &[u8]) -> bool {
    let n = b.len();
    let mut i: usize = 0;
    #[cfg_attr(creusot, variant(n@ - i@))]
    #[cfg_attr(creusot, invariant(i@ <= n@))]
    #[cfg_attr(creusot, invariant(forall<t> 0 <= t && t < i@ ==> !dotdot_at(b@, t)))]
    while i < n {
        if i + 1 < n
            && b[i] == DOT
            && b[i + 1] == DOT
            && (i == 0 || b[i - 1] == SLASH)
            && (i + 2 == n || b[i + 2] == SLASH)
        {
            return true;
        }
        i += 1;
    }
    false
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(result == has_nonascii_l(b@)))]
pub(crate) fn has_nonascii(b: &[u8]) -> bool {
    let mut i: usize = 0;
    #[cfg_attr(creusot, variant(b@.len() - i@))]
    #[cfg_attr(creusot, invariant(i@ <= b@.len()))]
    #[cfg_attr(creusot, invariant(forall<t> 0 <= t && t < i@ ==> !nonascii_at(b@, t)))]
    while i < b.len() {
        if b[i] >= NON_ASCII {
            return true;
        }
        i += 1;
    }
    false
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures((result != None) == word_path_fails(w.parts@, cwd)))]
fn word_path_check(w: &Word, cwd: bool) -> Option<UnknownKind> {
    let (tilde, lead, more) = path_shape(&w.parts);
    if more {
        return Some(UnknownKind::PathOpaque);
    }
    if has_dotdot(&lead) {
        return Some(UnknownKind::PathDotDot);
    }
    if has_nonascii(&lead) {
        return Some(UnknownKind::PathNonAscii);
    }
    if cwd && !tilde && (<[u8]>::is_empty(&lead) || lead[0] != SLASH) {
        return Some(UnknownKind::PathAfterCd);
    }
    None
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures((result != None) == inline_path_fails(w.parts@, off@, cwd)))]
fn inline_path_check(w: &Word, off: usize, cwd: bool) -> Option<UnknownKind> {
    let (b, opaque) = word_view(w);
    if opaque || off > b.len() {
        return Some(UnknownKind::PathOpaque);
    }
    let v = &b[off..b.len()];
    if has_dotdot(v) {
        return Some(UnknownKind::PathDotDot);
    }
    if has_nonascii(v) {
        return Some(UnknownKind::PathNonAscii);
    }
    if cwd && (<[u8]>::is_empty(v) || v[0] != SLASH) {
        return Some(UnknownKind::PathAfterCd);
    }
    None
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, requires(start@ + slots@.len() == ws@.len()))]
#[cfg_attr(creusot, ensures(match result {
    None => !path_fail_parsed(ws@, start@, slots_l(slots@), cwd),
    Some((_, w)) => path_fail_parsed(ws@, start@, slots_l(slots@), cwd) && w@ < ws@.len(),
}))]
fn path_check(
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

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(result.item == at.item && result.link == at.link
    && result.cmd == at.cmd && result.word == Some(w)))]
fn word_at(at: Addr, w: usize) -> Addr {
    Addr {
        item: at.item,
        link: at.link,
        cmd: at.cmd,
        word: Some(w),
    }
}

pub(crate) struct Scan {
    pub(crate) block: Option<Reason>,
    pub(crate) ask: Option<Reason>,
    pub(crate) cwd: bool,
}

#[cfg(creusot)]
#[logic]
fn scan_at(st: Scan, cat: Catalog, rules: Seq<Rule>, sc: Script, i: Int, k: Int, c: Int) -> bool {
    (st.block != None) == block_upto(cat, rules, sc, i, k, c)
        && (st.ask != None) == ask_upto(cat, rules, sc, i, k, c)
        && st.cwd == cwd_upto(cat, sc, i, k, c)
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures((result.block != None) == exists<r> 0 <= r && r < rules@.len()
    && rules@[r].outcome == Outcome::Block && sel_hit(cat.rows@, rules@[r], s.words@, piped)))]
#[cfg_attr(creusot, ensures((result.ask != None) == (!covered_simple(*cat, *s)
    || sel_path_fail(cat.rows@, s.words@, cwd)
    || exists<r> 0 <= r && r < rules@.len() && rules@[r].outcome == Outcome::Ask
        && sel_hit(cat.rows@, rules@[r], s.words@, piped))))]
#[cfg_attr(creusot, ensures(result.cwd == sel_cwd(cat.rows@, s.words@)))]
pub(crate) fn scan_simple(
    cat: &Catalog,
    rules: &[Rule],
    s: &Simple,
    at: Addr,
    piped: bool,
    cwd: bool,
) -> Scan {
    let ws = &s.words;
    match classify_simple(cat, s) {
        SimpleClass::Unknown(u, w) => Scan {
            block: None,
            ask: Some(Reason::Unknown(u, word_at(at, w))),
            cwd: false,
        },
        SimpleClass::Covered { row } => {
            let r = &cat.rows[row];
            let start = r.key.len();
            #[cfg(creusot)]
            proof_assert! { lemma_sel(cat.rows@, row@, ws@); true };
            match parse_argv(&r.grammar, ws, start) {
                // Unreachable: a covering row's parse succeeds.
                ArgvResult::Unknown(_, _) => Scan {
                    block: None,
                    ask: Some(Reason::Unknown(UnknownKind::NoRow, at)),
                    cwd: false,
                },
                ArgvResult::Parsed(p) => {
                    let mut ask: Option<Reason> = None;
                    if let Some((u, w)) = path_check(ws, start, &p.slots, cwd) {
                        ask = Some(Reason::Unknown(u, word_at(at, w)));
                    } else if cwd && r.cwd_sensitive {
                        ask = Some(Reason::Unknown(UnknownKind::SensitiveAfterCd, at));
                    }
                    let mut block: Option<Reason> = None;
                    let mut j: usize = 0;
                    #[cfg_attr(creusot, variant(rules@.len() - j@))]
                    #[cfg_attr(creusot, invariant(j@ <= rules@.len()))]
                    #[cfg_attr(creusot, invariant((block != None) == exists<x> 0 <= x && x < j@
                        && rules@[x].outcome == Outcome::Block
                        && hit_row(rules@[x], cat.rows@[row@], ws@, piped)))]
                    #[cfg_attr(creusot, invariant((ask != None)
                        == (path_fail_row(cat.rows@[row@], ws@, cwd)
                            || exists<x> 0 <= x && x < j@ && rules@[x].outcome == Outcome::Ask
                                && hit_row(rules@[x], cat.rows@[row@], ws@, piped))))]
                    while j < rules.len() {
                        let rule = &rules[j];
                        if rule_hits(rule, &r.grammar.opts, ws, start, &p, piped) {
                            let hit = Reason::Rule(rule.id, at);
                            match rule.outcome {
                                Outcome::Block => block = block.or(Some(hit)),
                                Outcome::Ask => ask = ask.or(Some(hit)),
                            }
                        }
                        j += 1;
                    }
                    Scan {
                        block,
                        ask,
                        cwd: r.changes_cwd,
                    }
                }
            }
        }
    }
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, requires(i@ < sc.items@.len() && link@ <= sc.items@[i@].rest@.len()))]
#[cfg_attr(creusot, requires(scan_at(st, *cat, rules@, *sc, i@, link@, 0)))]
#[cfg_attr(creusot, ensures(scan_at(result, *cat, rules@, *sc, i@, link@ + 1, 0)))]
fn scan_pipeline(
    cat: &Catalog,
    rules: &[Rule],
    sc: &Script,
    i: usize,
    link: usize,
    mut st: Scan,
) -> Scan {
    let ao = &sc.items[i];
    let cmds = if link == 0 {
        &ao.first.cmds
    } else {
        &ao.rest[link - 1].rhs.cmds
    };
    #[cfg(creusot)]
    proof_assert! { cmds@.len() == pipe_len(*sc, i@, link@) };
    let mut c: usize = 0;
    #[cfg_attr(creusot, variant(cmds@.len() - c@))]
    #[cfg_attr(creusot, invariant(c@ <= cmds@.len()))]
    #[cfg_attr(creusot, invariant(scan_at(st, *cat, rules@, *sc, i@, link@, c@)))]
    while c < cmds.len() {
        let at = Addr {
            item: i,
            link,
            cmd: c,
            word: None,
        };
        #[cfg(creusot)]
        proof_assert! { valid_addr(*sc, at) && simple_at_l(*sc, at) == cmds@[c@] };
        #[cfg(creusot)]
        proof_assert! { lemma_upto_step(*cat, rules@, *sc, at); true };
        let r = scan_simple(cat, rules, &cmds[c], at, c > 0, st.cwd);
        st = Scan {
            block: st.block.or(r.block),
            ask: st.ask.or(r.ask),
            cwd: st.cwd || r.cwd,
        };
        c += 1;
    }
    #[cfg(creusot)]
    proof_assert! { lemma_upto_link(*cat, rules@, *sc, i@, link@); true };
    st
}

/// Decides a script against a catalog and rules (theorem T3): the verdict's
/// decision is `decision_of`, and every arm returns the script unchanged.
#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(verdict_decision(result) == decision_of(*cat, rules@, sc)))]
#[cfg_attr(creusot, ensures(verdict_script(result) == sc))]
#[cfg_attr(creusot, ensures(match result {
    Verdict::Allow(a) => *a.witness.cat == *cat && *a.rules == rules@,
    Verdict::Ask(_, _) => true,
    Verdict::Block(_, _) => true,
}))]
#[must_use]
pub fn decide(cat: &Catalog, rules: &[Rule], sc: Script) -> Verdict {
    let mut st = Scan {
        block: None,
        ask: None,
        cwd: false,
    };
    #[cfg(creusot)]
    proof_assert! { lemma_upto_ends(*cat, rules@, sc); true };
    let mut i: usize = 0;
    #[cfg_attr(creusot, variant(sc.items@.len() - i@))]
    #[cfg_attr(creusot, invariant(i@ <= sc.items@.len()))]
    #[cfg_attr(creusot, invariant(scan_at(st, *cat, rules@, sc, i@, 0, 0)))]
    while i < sc.items.len() {
        st = scan_pipeline(cat, rules, &sc, i, 0, st);
        let mut k: usize = 0;
        #[cfg_attr(creusot, variant(sc.items@[i@].rest@.len() - k@))]
        #[cfg_attr(creusot, invariant(k@ <= sc.items@[i@].rest@.len()))]
        #[cfg_attr(creusot, invariant(scan_at(st, *cat, rules@, sc, i@, k@ + 1, 0)))]
        while k < sc.items[i].rest.len() {
            st = scan_pipeline(cat, rules, &sc, i, k + 1, st);
            k += 1;
        }
        #[cfg(creusot)]
        proof_assert! { lemma_upto_item(*cat, rules@, sc, i@); true };
        i += 1;
    }
    #[cfg(creusot)]
    proof_assert! { lemma_upto_ends(*cat, rules@, sc); true };
    if let Some(r) = st.block {
        return Verdict::Block(sc, r);
    }
    if let Some(r) = st.ask {
        return Verdict::Ask(sc, r);
    }
    match classify_script(cat, sc) {
        Classified::Covered(w) => Verdict::Allow(Allowed {
            _sealed: (),
            witness: w,
            #[cfg(creusot)]
            rules: snapshot!(rules@),
        }),
        // Unreachable: no Ask-level reason means every command is covered.
        Classified::Uncovered(sc, r) => Verdict::Ask(sc, r),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        OptAlts, Verdict, component, decide, inline_hit, inline_path_check, word_path_check,
    };
    use crate::ast::{AndOr, Connector, Link, Opaque, Part, Pipeline, Script, Simple, Word};
    use crate::catalog::{
        Catalog, Cwd, DashDash, Grammar, LongName, Opt, OptName, OptValue, Order, PlusWords, Role,
        Row, RunsCode, ShortName,
    };
    use crate::decision::Decision;
    use crate::rule::{Outcome, Pat, PatKind, Rule, RuleId, Scope};
    use crate::verdict::UnknownKind;

    fn bytes(s: &str) -> Vec<u8> {
        s.as_bytes().to_vec()
    }

    fn key(segs: &[&str]) -> Vec<Vec<u8>> {
        segs.iter().map(|s| bytes(s)).collect()
    }

    fn flag(name: OptName) -> Opt {
        Opt::new(name, OptValue::Flag)
    }

    fn short(b: u8) -> ShortName {
        ShortName::new(b).expect("printable, not '-'")
    }

    fn long(s: &str) -> LongName {
        LongName::new(bytes(s)).expect("well-formed long name")
    }

    fn row(segs: &[&str], g: Grammar, cwd: Cwd) -> Row {
        Row::new(key(segs), g, RunsCode::No, cwd).expect("valid key")
    }

    fn gnu(opts: Vec<Opt>, rest: Role) -> Grammar {
        Grammar::new(
            opts,
            Vec::new(),
            Some(rest),
            Order::Permute,
            DashDash::Ends,
            PlusWords::Reject,
        )
    }

    fn catalog() -> Catalog {
        Catalog::new(
            vec![
                row(
                    &["ls"],
                    gnu(
                        vec![
                            flag(OptName::Short(short(b'l'))),
                            flag(OptName::Short(short(b'a'))),
                        ],
                        Role::Path,
                    ),
                    Cwd::Keeps,
                ),
                row(
                    &["rm"],
                    gnu(
                        vec![
                            flag(OptName::Both(short(b'r'), long("recursive"))),
                            flag(OptName::Short(short(b'f'))),
                        ],
                        Role::Path,
                    ),
                    Cwd::Keeps,
                ),
                row(
                    &["cd"],
                    Grammar::new(
                        Vec::new(),
                        vec![Role::Path],
                        None,
                        Order::Strict,
                        DashDash::Ends,
                        PlusWords::Reject,
                    ),
                    Cwd::Changes,
                ),
                row(&["echo"], gnu(Vec::new(), Role::Inert), Cwd::Keeps),
                row(&["cat"], gnu(Vec::new(), Role::Path), Cwd::Keeps),
                row(&["git"], gnu(Vec::new(), Role::Inert), Cwd::Sensitive),
                row(
                    &["sh"],
                    Grammar::new(
                        Vec::new(),
                        Vec::new(),
                        None,
                        Order::Strict,
                        DashDash::Ends,
                        PlusWords::Reject,
                    ),
                    Cwd::Keeps,
                ),
            ],
            Vec::new(),
        )
    }

    fn lit(s: &str) -> Part {
        Part::Lit(bytes(s))
    }

    fn any_of(names: Vec<OptName>) -> OptAlts {
        OptAlts::new(names).expect("non-empty")
    }

    fn one(name: OptName) -> OptAlts {
        any_of(vec![name])
    }

    fn rule(id: u32, scope: Scope, k: &str, targets: Vec<Pat>) -> Rule {
        let opts = match scope {
            Scope::Simple => vec![one(OptName::Short(short(b'r')))],
            Scope::PipeInto => Vec::new(),
        };
        Rule::new(RuleId(id), scope, key(&[k]), opts, targets, Outcome::Block).expect("valid")
    }

    fn rules() -> Vec<Rule> {
        let root = Pat::new(vec![lit("/")], PatKind::Exact).expect("non-empty");
        let home = Pat::new(vec![Part::Opaque(Opaque::Tilde), lit("/")], PatKind::Prefix)
            .expect("non-empty");
        vec![
            rule(1, Scope::Simple, "rm", vec![root]),
            rule(2, Scope::Simple, "rm", vec![home]),
            rule(3, Scope::PipeInto, "sh", Vec::new()),
        ]
    }

    fn word(parts: Vec<Part>) -> Word {
        Word::new(parts).expect("non-empty")
    }

    fn simple(words: Vec<Word>) -> Simple {
        Simple::new(words, Vec::new()).expect("non-empty")
    }

    fn cmd(words: &[&str]) -> Simple {
        simple(words.iter().map(|w| word(vec![lit(w)])).collect())
    }

    fn pipe(cmds: Vec<Simple>) -> Pipeline {
        Pipeline::new(cmds).expect("non-empty")
    }

    fn seq(cmds: Vec<Simple>) -> Script {
        Script::new(
            cmds.into_iter()
                .map(|c| AndOr::new(pipe(vec![c]), Vec::new()))
                .collect(),
        )
    }

    fn script_of(v: &Verdict) -> &Script {
        match v {
            Verdict::Allow(a) => &a.witness.script,
            Verdict::Ask(s, _) | Verdict::Block(s, _) => s,
        }
    }

    fn check_with(rules: &[Rule], sc: Script, want: Decision) {
        let v: Verdict = decide(&catalog(), rules, sc.clone());
        assert_eq!(v.decision(), want, "{sc:?}");
        assert_eq!(*script_of(&v), sc, "the verdict owns the input script");
    }

    fn check(sc: Script, want: Decision) {
        check_with(&rules(), sc, want);
    }

    #[test]
    fn covered_without_hits_is_allow() {
        check(seq(vec![cmd(&["ls", "-la"])]), Decision::Allow);
    }

    #[test]
    fn uncovered_is_ask() {
        check(
            seq(vec![cmd(&["unknowntool", "rm", "-rf", "/"])]),
            Decision::Ask,
        );
    }

    #[test]
    fn rm_root_is_block() {
        check(seq(vec![cmd(&["rm", "-rf", "/"])]), Decision::Block);
    }

    #[test]
    fn targets_are_normalized() {
        check(seq(vec![cmd(&["rm", "-rf", "//"])]), Decision::Block);
        check(seq(vec![cmd(&["rm", "-rf", "/./"])]), Decision::Block);
    }

    #[test]
    fn option_names_overlap() {
        check(
            seq(vec![cmd(&["rm", "-rf", "--recursive", "/"])]),
            Decision::Block,
        );
        check(seq(vec![cmd(&["rm", "--recursive", "/"])]), Decision::Block);
        check(seq(vec![cmd(&["rm", "-f", "/"])]), Decision::Allow);
    }

    #[test]
    fn canonical_view_merges_lits() {
        let target = word(vec![lit("/"), lit("")]);
        let rm = simple(vec![word(vec![lit("rm")]), word(vec![lit("-rf")]), target]);
        check(seq(vec![rm]), Decision::Block);
    }

    #[test]
    fn tilde_prefix_target() {
        let rm = |dashdash: bool| {
            let mut words = vec![word(vec![lit("rm")]), word(vec![lit("-r")])];
            if dashdash {
                words.push(word(vec![lit("--")]));
            }
            words.push(word(vec![Part::Opaque(Opaque::Tilde), lit("/x")]));
            seq(vec![simple(words)])
        };
        check(rm(true), Decision::Block);
        check(rm(false), Decision::Ask);
    }

    #[test]
    fn dotdot_is_ask() {
        check(seq(vec![cmd(&["rm", "-rf", ".."])]), Decision::Ask);
    }

    #[test]
    fn opaque_path_is_ask() {
        let var = || word(vec![Part::Opaque(Opaque::Var(bytes("X")))]);
        check(
            seq(vec![simple(vec![word(vec![lit("rm")]), var()])]),
            Decision::Ask,
        );
        check(
            seq(vec![simple(vec![
                word(vec![lit("rm")]),
                word(vec![lit("--")]),
                var(),
            ])]),
            Decision::Ask,
        );
    }

    #[test]
    fn relative_path_after_cd_is_ask() {
        let sc = Script::new(vec![AndOr::new(
            pipe(vec![cmd(&["cd", "/"])]),
            vec![Link::new(
                Connector::And,
                pipe(vec![cmd(&["rm", "-rf", "usr"])]),
            )],
        )]);
        check(sc, Decision::Ask);
        check(seq(vec![cmd(&["rm", "-rf", "usr"])]), Decision::Allow);
    }

    #[test]
    fn cwd_sensitive_after_cd_is_ask() {
        let after = |conn: Connector, first: &[&str], then: &[&str]| {
            Script::new(vec![AndOr::new(
                pipe(vec![cmd(first)]),
                vec![Link::new(conn, pipe(vec![cmd(then)]))],
            )])
        };
        check(seq(vec![cmd(&["git"])]), Decision::Allow);
        check(seq(vec![cmd(&["git", "status"])]), Decision::Allow);
        check(
            after(Connector::And, &["cd", "/x"], &["git"]),
            Decision::Ask,
        );
        check(
            after(Connector::Or, &["cd", "sub"], &["git", "status"]),
            Decision::Ask,
        );
        check(seq(vec![cmd(&["cd", "/x"]), cmd(&["git"])]), Decision::Ask);
        check(
            seq(vec![cmd(&["git"]), cmd(&["cd", "/x"])]),
            Decision::Allow,
        );
        check(
            after(Connector::And, &["cd", "/x"], &["echo", "hi"]),
            Decision::Allow,
        );
        check(
            after(Connector::And, &["cd", "/x"], &["ls"]),
            Decision::Allow,
        );
        let piped = Script::new(vec![AndOr::new(
            pipe(vec![cmd(&["cd", "/x"]), cmd(&["git"])]),
            Vec::new(),
        )]);
        check(piped, Decision::Ask);
    }

    #[test]
    fn pipe_into_rule() {
        let sc = Script::new(vec![AndOr::new(
            pipe(vec![cmd(&["curl", "x"]), cmd(&["sh"])]),
            Vec::new(),
        )]);
        check(sc, Decision::Block);
        check(seq(vec![cmd(&["sh"])]), Decision::Allow);
    }

    #[test]
    fn pipeline_without_rules_is_allow() {
        let sc = Script::new(vec![AndOr::new(
            pipe(vec![cmd(&["echo", "a"]), cmd(&["cat"])]),
            Vec::new(),
        )]);
        check_with(&[], sc, Decision::Allow);
    }

    #[test]
    fn block_anywhere_in_the_script() {
        check(
            seq(vec![cmd(&["ls"]), cmd(&["rm", "-rf", "/"])]),
            Decision::Block,
        );
        check(
            seq(vec![cmd(&["unknowntool"]), cmd(&["rm", "-rf", "/"])]),
            Decision::Block,
        );
    }

    #[test]
    fn empty_script_is_allow() {
        check(Script::new(Vec::new()), Decision::Allow);
    }

    #[test]
    fn allow_owns_the_script() {
        let sc = seq(vec![cmd(&["ls", "-la"])]);
        let Verdict::Allow(a) = decide(&catalog(), &rules(), sc.clone()) else {
            panic!("allow");
        };
        assert_eq!(*a.witness.script(), sc);
    }

    fn check_in(cat: &Catalog, rules: &[Rule], sc: Script, want: Decision) {
        let v = decide(cat, rules, sc.clone());
        assert_eq!(v.decision(), want, "{sc:?}");
        assert_eq!(*script_of(&v), sc, "the verdict owns the input script");
    }

    fn tilde_word(rest: &str) -> Word {
        if rest.is_empty() {
            word(vec![Part::Opaque(Opaque::Tilde)])
        } else {
            word(vec![Part::Opaque(Opaque::Tilde), lit(rest)])
        }
    }

    fn rm_r_dashdash(target: Word) -> Script {
        seq(vec![simple(vec![
            word(vec![lit("rm")]),
            word(vec![lit("-r")]),
            word(vec![lit("--")]),
            target,
        ])])
    }

    fn block_rule(k: &str, opts: Vec<OptAlts>, targets: Vec<Pat>) -> Rule {
        Rule::new(
            RuleId(9),
            Scope::Simple,
            key(&[k]),
            opts,
            targets,
            Outcome::Block,
        )
        .expect("valid")
    }

    #[test]
    fn bare_tilde_hits_a_tilde_prefix_target() {
        check(rm_r_dashdash(tilde_word("")), Decision::Block);
        check(rm_r_dashdash(tilde_word("/.")), Decision::Block);
        check(rm_r_dashdash(tilde_word("//")), Decision::Block);
    }

    #[test]
    fn bare_tilde_pattern_is_home() {
        let home = Pat::new(vec![Part::Opaque(Opaque::Tilde)], PatKind::Exact).expect("non-empty");
        let r = [block_rule(
            "rm",
            vec![one(OptName::Short(short(b'r')))],
            vec![home],
        )];
        check_with(&r, rm_r_dashdash(tilde_word("/")), Decision::Block);
        check_with(&r, rm_r_dashdash(tilde_word("")), Decision::Block);
        check_with(&r, rm_r_dashdash(tilde_word("/x")), Decision::Allow);
    }

    #[test]
    fn patterns_are_normalized() {
        let etc = Pat::new(vec![lit("/etc/")], PatKind::Exact).expect("non-empty");
        let r = [block_rule(
            "rm",
            vec![one(OptName::Short(short(b'r')))],
            vec![etc],
        )];
        check_with(&r, seq(vec![cmd(&["rm", "-r", "/etc/"])]), Decision::Block);
        check_with(&r, seq(vec![cmd(&["rm", "-r", "/etc"])]), Decision::Block);
        check_with(&r, seq(vec![cmd(&["rm", "-r", "/etc/x"])]), Decision::Allow);
    }

    #[test]
    fn ask_rule_is_ask() {
        let ask = Rule::new(
            RuleId(10),
            Scope::Simple,
            key(&["rm"]),
            vec![one(OptName::Short(short(b'r')))],
            Vec::new(),
            Outcome::Ask,
        )
        .expect("valid");
        check_with(&[ask], seq(vec![cmd(&["rm", "-r", "x"])]), Decision::Ask);
        check_with(&[], seq(vec![cmd(&["rm", "-r", "x"])]), Decision::Allow);
    }

    fn catalog_with_cp() -> Catalog {
        let mut cat = catalog();
        let t = Opt::new(
            OptName::Both(short(b't'), long("target-directory")),
            OptValue::Takes(Role::Path),
        );
        let o = Opt::new(OptName::Long(long("opt")), OptValue::Optional(Role::Path));
        let r = flag(OptName::Short(short(b'r')));
        cat.rows
            .push(row(&["cp"], gnu(vec![t, o, r], Role::Path), Cwd::Keeps));
        cat
    }

    #[test]
    fn inline_value_tilde_is_literal() {
        let cat = catalog_with_cp();
        check_in(
            &cat,
            &[],
            seq(vec![cmd(&["cp", "-t~/x", "a"])]),
            Decision::Allow,
        );
        check_in(
            &cat,
            &[],
            seq(vec![cmd(&["cd", "/"]), cmd(&["cp", "-t~/x", "/a"])]),
            Decision::Ask,
        );
        let home = Pat::new(vec![Part::Opaque(Opaque::Tilde)], PatKind::Prefix).expect("non-empty");
        let r = [block_rule("cp", Vec::new(), vec![home])];
        check_in(
            &cat,
            &r,
            seq(vec![cmd(&["cp", "-t~/x", "a"])]),
            Decision::Allow,
        );
        let tilde_operand = simple(vec![
            word(vec![lit("cp")]),
            word(vec![lit("--")]),
            tilde_word("/x"),
            word(vec![lit("a")]),
        ]);
        check_in(&cat, &r, seq(vec![tilde_operand]), Decision::Block);
    }

    #[test]
    fn unreadable_inline_values_fail_closed() {
        let pat = Pat::new(vec![lit("/etc")], PatKind::Exact).expect("non-empty");
        let targets = [pat];
        let opaque = word(vec![lit("-t"), Part::Opaque(Opaque::Var(bytes("X")))]);
        let literal = word(vec![lit("-t/x")]);
        for (w, off) in [(&opaque, 2), (&literal, 99)] {
            assert!(inline_hit(&targets, w, off));
            assert_eq!(
                inline_path_check(w, off, false),
                Some(UnknownKind::PathOpaque)
            );
            assert_eq!(
                inline_path_check(w, off, true),
                Some(UnknownKind::PathOpaque)
            );
        }
        assert!(!inline_hit(&targets, &literal, 2));
        assert_eq!(inline_path_check(&literal, 2, false), None);
    }

    #[test]
    fn inline_value_after_clustered_flag() {
        let cat = catalog_with_cp();
        let etc = Pat::new(vec![lit("/etc")], PatKind::Prefix).expect("non-empty");
        let r = [block_rule("cp", Vec::new(), vec![etc])];
        let cp = |w: &str, want| check_in(&cat, &r, seq(vec![cmd(&["cp", w, "a"])]), want);
        cp("-rt/etc/x", Decision::Block);
        cp("-rt/tmp/x", Decision::Allow);
    }
    fn pat(s: &str, kind: PatKind) -> Pat {
        let parts = match s.strip_prefix('~') {
            Some("") => vec![Part::Opaque(Opaque::Tilde)],
            Some(rest) => vec![Part::Opaque(Opaque::Tilde), lit(rest)],
            None => vec![lit(s)],
        };
        Pat::new(parts, kind).expect("non-empty")
    }

    fn rm_hits(p: &Pat, path: &str) -> bool {
        let r = [block_rule("rm", Vec::new(), vec![p.clone()])];
        let sc = match path.strip_prefix('~') {
            Some(rest) => seq(vec![simple(vec![
                word(vec![lit("rm")]),
                word(vec![lit("--")]),
                tilde_word(rest),
            ])]),
            None => seq(vec![cmd(&["rm", path])]),
        };
        let d = decide(&catalog(), &r, sc).decision();
        assert_ne!(d, Decision::Ask, "`rm {path}` must pass the path checks");
        d == Decision::Block
    }

    #[test]
    fn component_targets_match_segments_anywhere() {
        let ssh = pat(".ssh", PatKind::Component);
        for w in [
            ".ssh",
            ".ssh/id_rsa",
            "./.ssh/id_rsa",
            "sub/.ssh/k",
            "/Users/me/.ssh/id_rsa",
            "/System/Volumes/Data/Users/me/.ssh",
            "/USERS/ME/.SSH/ID_RSA",
            "~/.ssh",
            "~/.ssh/config",
            "~/x/.ssh/",
        ] {
            assert!(rm_hits(&ssh, w), "{w}");
        }
        for w in [
            ".sshx",
            "x.ssh",
            "a/b.ssh/c",
            "/x/.sshd/k",
            "~",
            "~/x",
            "ssh",
        ] {
            assert!(!rm_hits(&ssh, w), "{w}");
        }
        let gh = pat(".config/gh", PatKind::Component);
        assert!(rm_hits(&gh, "/h/.config/gh/hosts.yml"));
        assert!(rm_hits(&gh, "~/.config/gh"));
        assert!(!rm_hits(&gh, "~/.config/ghx"));
        assert!(!rm_hits(&gh, "~/.config"));
        let env = pat(".env.", PatKind::ComponentPrefix);
        for w in [".env.local", "sub/.env.prod", "~/.env.x"] {
            assert!(rm_hits(&env, w), "{w}");
        }
        for w in [".env", "x.env.local", "sub/a.env.x"] {
            assert!(!rm_hits(&env, w), "{w}");
        }
        let cat = catalog_with_cp();
        let r = [block_rule("cp", Vec::new(), vec![ssh])];
        let cp = |w: &str, want| check_in(&cat, &r, seq(vec![cmd(&["cp", w, "a"])]), want);
        cp("-t/u/.ssh/x", Decision::Block);
        cp("--opt=sub/.ssh", Decision::Block);
        cp("-t/u/.sshx", Decision::Allow);
    }

    #[test]
    fn component_edges() {
        assert!(component(b"", b"", true));
        assert!(component(b"x", b"", false));
        assert!(!component(b"x", b"", true));
        assert!(component(b"/a", b"", false));
        assert!(!component(b"ab", b"abc", false));
        assert!(component(b"a/b/c", b"b", true));
        assert!(component(b"a/bc", b"b", false));
        assert!(!component(b"a/bc", b"b", true));
    }

    #[test]
    fn relative_leads_are_normalized() {
        let git = pat(".git", PatKind::Under);
        for w in [
            ".git",
            ".git/x",
            "./.git/x",
            "././.git/x",
            ".//.git/x",
            ".git/",
        ] {
            assert!(rm_hits(&git, w), "{w}");
        }
        for w in [".github", ".gitignore", "x/.git", "."] {
            assert!(!rm_hits(&git, w), "{w}");
        }
        let dot = pat(".", PatKind::Exact);
        for w in [".", "./", "././", ".//"] {
            assert!(rm_hits(&dot, w), "{w}");
        }
        assert!(!rm_hits(&dot, "./x"));
    }

    #[test]
    fn under_stops_at_a_component_boundary() {
        let etc = pat("/etc", PatKind::Under);
        for w in ["/etc", "/etc/", "/etc/x", "//etc//x"] {
            assert!(rm_hits(&etc, w), "{w}");
        }
        assert!(!rm_hits(&etc, "/etcfoo"));
        assert!(!rm_hits(&etc, "/et"));
        assert!(rm_hits(&pat("/etc", PatKind::Prefix), "/etcfoo"));
        assert!(rm_hits(&pat(".git", PatKind::Prefix), ".github"));
        assert!(rm_hits(&pat("^", PatKind::Prefix), "^foo"));
        assert!(rm_hits(&pat(".env.", PatKind::Prefix), ".env.local"));
        assert!(rm_hits(&pat(".env.", PatKind::Prefix), "./.env.local"));
        assert!(!rm_hits(&pat(".env.", PatKind::Prefix), ".envrc"));
    }

    #[test]
    fn root_and_home_keys_cover_everything_under_them() {
        let root = pat("/", PatKind::Under);
        for w in ["/", "/x", "/etc/passwd", "//"] {
            assert!(rm_hits(&root, w), "{w}");
        }
        assert!(!rm_hits(&root, "x"));
        assert!(!rm_hits(&root, "~/x"), "a `/` pattern never covers `~`");
        let home = pat("~", PatKind::Under);
        for w in ["~", "~/", "~/x", "~/.ssh/id_rsa"] {
            assert!(rm_hits(&home, w), "{w}");
        }
        assert!(!rm_hits(&home, "/x"));
    }

    #[test]
    fn targets_fold_ascii_case() {
        let etc = pat("/etc", PatKind::Prefix);
        assert!(rm_hits(&etc, "/ETC/x"));
        assert!(rm_hits(&pat("/etc", PatKind::Under), "/Etc"));
        assert!(rm_hits(&pat("/etc", PatKind::Exact), "/ETC/"));
        assert!(rm_hits(&pat("~/.ssh", PatKind::Prefix), "~/.SSH"));
        assert!(rm_hits(&pat(".git", PatKind::Under), "./.GIT/hooks"));
        assert!(rm_hits(&pat("/ETC", PatKind::Under), "/etc/x"));
        assert!(!rm_hits(&pat("/etc", PatKind::Under), "/ETCFOO"));
    }

    #[test]
    fn non_ascii_paths_are_ask() {
        let r = [block_rule(
            "rm",
            Vec::new(),
            vec![pat("~/.ssh", PatKind::Prefix)],
        )];
        let sc = rm_r_dashdash(tilde_word("/.\u{17F}\u{17F}h/id_rsa"));
        check_with(&r, sc, Decision::Ask);
        check_with(&[], seq(vec![cmd(&["cat", "\u{65E5}.txt"])]), Decision::Ask);
        check_with(&[], seq(vec![cmd(&["cat", "plain.txt"])]), Decision::Allow);
        let w = word(vec![lit("caf\u{E9}")]);
        assert_eq!(word_path_check(&w, false), Some(UnknownKind::PathNonAscii));
        let w = word(vec![lit("-t/x/\u{E9}")]);
        assert_eq!(
            inline_path_check(&w, 2, false),
            Some(UnknownKind::PathNonAscii)
        );
    }

    #[test]
    fn inline_values_are_folded_and_normalized() {
        let cat = catalog_with_cp();
        let r = [block_rule(
            "cp",
            Vec::new(),
            vec![pat(".git", PatKind::Under), pat("/etc", PatKind::Under)],
        )];
        let cp = |w: &str, want| check_in(&cat, &r, seq(vec![cmd(&["cp", w, "a"])]), want);
        cp("-t././.git", Decision::Block);
        cp("-t.//.GIT/hooks", Decision::Block);
        cp("--target-directory=/ETC/x", Decision::Block);
        cp("-t.github", Decision::Allow);
        cp("-t/etcfoo", Decision::Allow);
    }

    #[test]
    fn inline_path_value_is_checked_like_a_path_word() {
        let cat = catalog_with_cp();
        let ok = |w: &str, want| check_in(&cat, &[], seq(vec![cmd(&["cp", w, "a"])]), want);
        ok("--target-directory=/x", Decision::Allow);
        ok("-t/x", Decision::Allow);
        ok("--target-directory=x", Decision::Allow);
        ok("--target-directory=../x", Decision::Ask);
        ok("-t../x", Decision::Ask);
        ok("--opt=a/../x", Decision::Ask);
        check_in(
            &cat,
            &[],
            seq(vec![cmd(&["cp", "-t", "/x", "a"])]),
            Decision::Allow,
        );
    }

    #[test]
    fn relative_inline_value_after_cd_is_ask() {
        let cat = catalog_with_cp();
        let after_cd = |w: &str, want| {
            check_in(
                &cat,
                &[],
                seq(vec![cmd(&["cd", "/"]), cmd(&["cp", w, "/a"])]),
                want,
            );
        };
        after_cd("--target-directory=x", Decision::Ask);
        after_cd("-tx", Decision::Ask);
        after_cd("--target-directory=", Decision::Ask);
        after_cd("--target-directory=/x", Decision::Allow);
        after_cd("-t/x", Decision::Allow);
    }

    #[test]
    fn optional_inline_path_is_checked_like_takes() {
        let cat = catalog_with_cp();
        let cp = |w: &str, want| check_in(&cat, &[], seq(vec![cmd(&["cp", w, "a"])]), want);
        cp("--opt=x", Decision::Allow);
        cp("--opt=../x", Decision::Ask);
        cp("--opt=", Decision::Allow);
        cp("--target-directory=", Decision::Allow);
        cp("--opt", Decision::Allow);
    }

    #[test]
    fn inline_path_value_is_a_target() {
        let cat = catalog_with_cp();
        let etc = Pat::new(vec![lit("/etc")], PatKind::Prefix).expect("non-empty");
        let r = [block_rule("cp", Vec::new(), vec![etc])];
        let cp = |w: &str, want| check_in(&cat, &r, seq(vec![cmd(&["cp", w, "a"])]), want);
        cp("-t/etc/x", Decision::Block);
        cp("--target-directory=/etc/x", Decision::Block);
        cp("-t/etc/./x", Decision::Block);
        cp("-t//etc", Decision::Block);
        cp("-t/tmp/x", Decision::Allow);
        cp("--target-directory=", Decision::Allow);
    }

    #[test]
    fn option_value_path_is_a_target() {
        let cat = catalog_with_cp();
        let root = Pat::new(vec![lit("/")], PatKind::Exact).expect("non-empty");
        let r = [block_rule("cp", Vec::new(), vec![root])];
        check_in(
            &cat,
            &r,
            seq(vec![cmd(&["cp", "-t", "/", "a"])]),
            Decision::Block,
        );
        check_in(
            &cat,
            &r,
            seq(vec![cmd(&["cp", "-t", "/x", "a"])]),
            Decision::Allow,
        );
    }

    #[test]
    fn relative_path_after_cd_across_connectors() {
        check(
            seq(vec![cmd(&["cd", "/"]), cmd(&["rm", "usr"])]),
            Decision::Ask,
        );
        let or = Script::new(vec![AndOr::new(
            pipe(vec![cmd(&["cd", "/"])]),
            vec![Link::new(Connector::Or, pipe(vec![cmd(&["rm", "usr"])]))],
        )]);
        check(or, Decision::Ask);
        let piped = Script::new(vec![AndOr::new(
            pipe(vec![cmd(&["cd", "/"]), cmd(&["rm", "usr"])]),
            Vec::new(),
        )]);
        check(piped, Decision::Ask);
        check(
            seq(vec![cmd(&["rm", "usr"]), cmd(&["cd", "/"])]),
            Decision::Allow,
        );
    }

    #[test]
    fn tilde_dotdot_is_ask() {
        let sc = seq(vec![simple(vec![
            word(vec![lit("rm")]),
            word(vec![lit("--")]),
            tilde_word("/../x"),
        ])]);
        check_with(&[], sc, Decision::Ask);
    }

    #[test]
    fn alias_set_hits_any_spelling_the_catalog_lists_separately() {
        let rm = row(
            &["rm"],
            gnu(
                vec![
                    flag(OptName::Short(short(b'r'))),
                    flag(OptName::Short(short(b'R'))),
                    flag(OptName::Long(long("recursive"))),
                    flag(OptName::Short(short(b'f'))),
                ],
                Role::Path,
            ),
            Cwd::Keeps,
        );
        let cat = Catalog::new(vec![rm], Vec::new());
        let root = Pat::new(vec![lit("/")], PatKind::Exact).expect("non-empty");
        let r = [block_rule(
            "rm",
            vec![any_of(vec![
                OptName::Short(short(b'r')),
                OptName::Short(short(b'R')),
                OptName::Long(long("recursive")),
            ])],
            vec![root],
        )];
        for argv in [
            ["rm", "-r", "/"],
            ["rm", "-R", "/"],
            ["rm", "--recursive", "/"],
        ] {
            check_in(&cat, &r, seq(vec![cmd(&argv)]), Decision::Block);
        }
        check_in(
            &cat,
            &r,
            seq(vec![cmd(&["rm", "-f", "/"])]),
            Decision::Allow,
        );
    }

    #[test]
    fn entries_are_conjoined_and_alternatives_disjoined() {
        let rm = row(
            &["rm"],
            gnu(
                vec![
                    flag(OptName::Short(short(b'r'))),
                    flag(OptName::Short(short(b'R'))),
                    flag(OptName::Short(short(b'f'))),
                ],
                Role::Path,
            ),
            Cwd::Keeps,
        );
        let cat = Catalog::new(vec![rm], Vec::new());
        let r = [block_rule(
            "rm",
            vec![
                any_of(vec![
                    OptName::Short(short(b'r')),
                    OptName::Short(short(b'R')),
                ]),
                one(OptName::Short(short(b'f'))),
            ],
            Vec::new(),
        )];
        check_in(
            &cat,
            &r,
            seq(vec![cmd(&["rm", "-R", "-f", "x"])]),
            Decision::Block,
        );
        check_in(
            &cat,
            &r,
            seq(vec![cmd(&["rm", "-R", "x"])]),
            Decision::Allow,
        );
        check_in(
            &cat,
            &r,
            seq(vec![cmd(&["rm", "-f", "x"])]),
            Decision::Allow,
        );
    }

    #[test]
    fn rules_see_the_first_covering_row() {
        let short_only = row(
            &["rm"],
            gnu(vec![flag(OptName::Short(short(b'r')))], Role::Path),
            Cwd::Keeps,
        );
        let both = row(
            &["rm"],
            gnu(
                vec![flag(OptName::Both(short(b'r'), long("recursive")))],
                Role::Path,
            ),
            Cwd::Keeps,
        );
        let r = [block_rule(
            "rm",
            vec![one(OptName::Long(long("recursive")))],
            Vec::new(),
        )];
        let sc = seq(vec![cmd(&["rm", "-r", "x"])]);
        let first_short = Catalog::new(vec![short_only.clone(), both.clone()], Vec::new());
        check_in(&first_short, &r, sc.clone(), Decision::Allow);
        let first_both = Catalog::new(vec![both, short_only], Vec::new());
        check_in(&first_both, &r, sc, Decision::Block);
    }
}
