//! The relaxed decision for the `[sandbox]` mode: a command no catalog row
//! knows is forgiven when it is assumed to run sandboxed (P4).
//!
//! [`decide`] is untouched. [`decide_relaxed`] runs the same per-command scan
//! and then drops the Ask of every forgiven command (`forgiven`), unless some
//! command of the script is strict: then nothing is forgiven and the answer
//! is [`decide`]'s. Block, and the Ask of every command a row covers (path
//! checks, Ask rules), stay as they are.
//!
//! # Forgiven commands
//!
//! A command at an address is forgiven when:
//! - no row covers it;
//! - no row key's first word has the same canonical head as it
//!   (`head_known`): the catalog knows the command, and a failed parse there
//!   stays Ask;
//! - it is not strict (`strict_cmd`).
//!
//! The canonical head of a word (`canon_l`) is its bytes after the last `/`,
//! ASCII case-folded, so `/usr/bin/GIT` is `git`. A command is strict when:
//! - some word has an opaque part (`"$X"` or `~`), starts with `=` (zsh
//!   expands `=cmd` to a path), has a non-ASCII byte in its canonical head,
//!   or its canonical head equals a strict head (`timeout 5 git push`,
//!   `pnpm exec rm`);
//! - its command name's canonical head byte-starts with a strict head
//!   (`ghq` for `gh`, `gofmt` for `go`).
//!
//! The strict heads are given by the adapter: the configured ones, the heads
//! that never run sandboxed code, and the first word of every Block rule key.

use crate::argv::word_view;
#[cfg(creusot)]
use crate::argv::{has_opaque, lit_prefix};
use crate::ast::{Script, Simple, Word};
use crate::bytes::{SLASH, UPPER_A, UPPER_Z, bytes_eq, fold_ascii, starts_with};
#[cfg(creusot)]
use crate::bytes::{fold_l, lemma_sub_snoc};
use crate::catalog::{Catalog, Row};
#[cfg(creusot)]
use crate::classify::covered_simple;
use crate::classify::{SimpleClass, classify_simple};
use crate::decide::{Allowed, Scan, Verdict, decide, has_nonascii, scan_simple};
#[cfg(creusot)]
use crate::decide::{
    any_ask, any_block, block_upto, cmd_ask, cwd_upto, decision_of, has_nonascii_l, hits_at,
    is_prefix, lemma_hit_finding, lemma_same_cmd, lemma_upto_ends, lemma_upto_item,
    lemma_upto_link, lemma_upto_step, no_hits, no_path_fail, path_fails_at, pipe_len, pos_before,
    sel_cwd, sel_hit, sel_path_fail, verdict_decision, verdict_script,
};
use crate::decision::Decision;
#[cfg(creusot)]
use crate::decision::le;
#[cfg(creusot)]
use crate::rule::Outcome;
use crate::rule::Rule;
use crate::verdict::{Addr, Reason};
#[cfg(creusot)]
use crate::verdict::{simple_at_l, valid_addr};
#[cfg(creusot)]
use creusot_std::prelude::{Clone, PartialEq, *};

/// The byte `=`: a command name that starts with it is strict.
pub const EQUALS: u8 = b'=';

// ---------------------------------------------------------------------------
// Strict heads
// ---------------------------------------------------------------------------

/// A strict head is non-empty, has no `/` and no ASCII uppercase letter: it
/// is already a canonical head.
#[cfg(creusot)]
#[logic(open)]
pub fn head_wf(h: Seq<u8>) -> bool {
    pearlite! {
        h.len() > 0
            && forall<i> 0 <= i && i < h.len() ==> h[i] != SLASH && !(UPPER_A <= h[i] && h[i] <= UPPER_Z)
    }
}

/// Every head of `hs` is well-formed.
#[cfg(creusot)]
#[logic(open)]
pub fn heads_wf(hs: Seq<Vec<u8>>) -> bool {
    pearlite! { forall<i> 0 <= i && i < hs.len() ==> head_wf(hs[i]@) }
}

/// The heads of commands that are never relaxed: the adapter's strict heads,
/// the heads that run unsandboxed or hide what they run, and the first word
/// of every Block rule key.
///
/// Built only through [`StrictHeads::new`], which checks that every head is
/// a canonical head.
#[derive(Clone, Debug)]
#[cfg_attr(not(creusot), derive(PartialEq, Eq))]
pub struct StrictHeads {
    pub(crate) heads: Vec<Vec<u8>>,
}

#[cfg(creusot)]
impl Invariant for StrictHeads {
    #[logic(open(crate))]
    fn invariant(self) -> bool {
        pearlite! { heads_wf(self.heads@) }
    }
}

/// `h` is a canonical head (see `head_wf`).
#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(result == head_wf(h@)))]
#[expect(
    clippy::manual_range_contains,
    reason = "the comparisons mirror `head_wf`; `RangeInclusive::contains` would need its own spec"
)]
fn head_ok(h: &[u8]) -> bool {
    if <[u8]>::is_empty(h) {
        return false;
    }
    let mut i: usize = 0;
    #[cfg_attr(creusot, variant(h@.len() - i@))]
    #[cfg_attr(creusot, invariant(i@ <= h@.len()))]
    #[cfg_attr(creusot, invariant(forall<k> 0 <= k && k < i@
        ==> h@[k] != SLASH && !(UPPER_A <= h@[k] && h@[k] <= UPPER_Z)))]
    while i < h.len() {
        let c = h[i];
        if c == SLASH || (UPPER_A <= c && c <= UPPER_Z) {
            return false;
        }
        i += 1;
    }
    true
}

/// Every head of `hs` is a canonical head.
#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(result == heads_wf(hs@)))]
fn heads_ok(hs: &[Vec<u8>]) -> bool {
    let mut i: usize = 0;
    #[cfg_attr(creusot, variant(hs@.len() - i@))]
    #[cfg_attr(creusot, invariant(i@ <= hs@.len()))]
    #[cfg_attr(creusot, invariant(forall<k> 0 <= k && k < i@ ==> head_wf(hs@[k]@)))]
    while i < hs.len() {
        if !head_ok(&hs[i]) {
            return false;
        }
        i += 1;
    }
    true
}

impl StrictHeads {
    /// Builds the strict heads, or `None` when a head is empty, has a `/` or
    /// has an ASCII uppercase letter.
    #[cfg_attr(creusot, check(terminates))]
    #[cfg_attr(creusot, ensures(match result {
        Some(s) => s.heads@ == heads@,
        None => !heads_wf(heads@),
    }))]
    #[must_use]
    pub fn new(heads: Vec<Vec<u8>>) -> Option<StrictHeads> {
        if heads_ok(&heads) {
            Some(StrictHeads { heads })
        } else {
            None
        }
    }

    /// The heads.
    #[cfg_attr(creusot, check(terminates))]
    #[cfg_attr(creusot, ensures(result@ == self.heads@))]
    #[must_use]
    pub fn heads(&self) -> &[Vec<u8>] {
        &self.heads
    }
}

// ---------------------------------------------------------------------------
// Canonical heads
// ---------------------------------------------------------------------------

/// The bytes of `b` after its last `/`.
#[cfg(creusot)]
#[logic(open)]
#[variant(b.len())]
pub fn base_l(b: Seq<u8>) -> Seq<u8> {
    pearlite! {
        if b.len() == 0 {
            Seq::empty()
        } else if b[b.len() - 1] == SLASH {
            Seq::empty()
        } else {
            base_l(b.pop_back()).push_back(b[b.len() - 1])
        }
    }
}

/// The canonical head of the word whose literal bytes are `b`.
#[cfg(creusot)]
#[logic(open)]
pub fn canon_l(b: Seq<u8>) -> Seq<u8> {
    fold_l(base_l(b))
}

/// The canonical head of `b`: the bytes after the last `/`, ASCII-lowercased.
#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(result@ == canon_l(b@)))]
fn canon(b: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    #[cfg_attr(creusot, variant(b@.len() - i@))]
    #[cfg_attr(creusot, invariant(i@ <= b@.len()))]
    #[cfg_attr(creusot, invariant(out@ == base_l(b@.subsequence(0, i@))))]
    while i < b.len() {
        #[cfg(creusot)]
        proof_assert! { lemma_sub_snoc(b@, 0, i@); true };
        if b[i] == SLASH {
            out = Vec::new();
        } else {
            out.push(b[i]);
        }
        i += 1;
    }
    #[cfg(creusot)]
    proof_assert! { b@.subsequence(0, b@.len()).ext_eq(b@) };
    fold_ascii(&mut out);
    out
}

// ---------------------------------------------------------------------------
// Strict commands, known heads, forgiven commands
// ---------------------------------------------------------------------------

/// A strict head equals the canonical head of the word whose literal bytes
/// are `b`.
#[cfg(creusot)]
#[logic(open(crate))]
pub fn head_eq_l(st: StrictHeads, b: Seq<u8>) -> bool {
    pearlite! {
        exists<i> 0 <= i && i < st.heads@.len() && st.heads@[i]@ == canon_l(b)
    }
}

/// A strict head is a byte prefix of the canonical head of the word whose
/// literal bytes are `b`.
#[cfg(creusot)]
#[logic(open(crate))]
pub fn head_pre_l(st: StrictHeads, b: Seq<u8>) -> bool {
    pearlite! {
        exists<i> 0 <= i && i < st.heads@.len() && is_prefix(st.heads@[i]@, canon_l(b))
    }
}

/// `b` starts with `=`.
#[cfg(creusot)]
#[logic(open)]
pub fn equals_lead_l(b: Seq<u8>) -> bool {
    pearlite! { b.len() > 0 && b[0] == EQUALS }
}

/// The word has an opaque part, starts with `=`, has a non-ASCII byte in its
/// canonical head, or its canonical head is a strict head.
#[cfg(creusot)]
#[logic(open(crate))]
pub fn word_strict(st: StrictHeads, w: Word) -> bool {
    pearlite! {
        has_opaque(w.parts@, 0)
            || equals_lead_l(lit_prefix(w.parts@, 0))
            || has_nonascii_l(canon_l(lit_prefix(w.parts@, 0)))
            || head_eq_l(st, lit_prefix(w.parts@, 0))
    }
}

/// Some word of `ws` is strict.
#[cfg(creusot)]
#[logic(open(crate))]
pub fn any_word_strict(st: StrictHeads, ws: Seq<Word>) -> bool {
    pearlite! { exists<t> 0 <= t && t < ws.len() && word_strict(st, ws[t]) }
}

/// The command name's canonical head byte-starts with a strict head.
#[cfg(creusot)]
#[logic(open(crate))]
pub fn name_strict(st: StrictHeads, ws: Seq<Word>) -> bool {
    pearlite! { ws.len() > 0 && head_pre_l(st, lit_prefix(ws[0].parts@, 0)) }
}

/// The command with words `ws` is strict.
#[cfg(creusot)]
#[logic(open(crate))]
pub fn strict_cmd(st: StrictHeads, ws: Seq<Word>) -> bool {
    any_word_strict(st, ws) || name_strict(st, ws)
}

/// Some row key's first word has the same canonical head as the command
/// name.
#[cfg(creusot)]
#[logic(open(crate))]
pub fn head_known(rows: Seq<Row>, ws: Seq<Word>) -> bool {
    pearlite! {
        ws.len() > 0
            && exists<j> 0 <= j && j < rows.len() && rows[j].key@.len() > 0
                && canon_l(rows[j].key@[0]@) == canon_l(lit_prefix(ws[0].parts@, 0))
    }
}

/// The command at `a` is strict.
#[cfg(creusot)]
#[logic(open(crate))]
pub fn strict_at(st: StrictHeads, sc: Script, a: Addr) -> bool {
    pearlite! { valid_addr(sc, a) && strict_cmd(st, simple_at_l(sc, a).words@) }
}

/// `strict_at` holds before position `(i, k, c)`.
#[cfg(creusot)]
#[logic(open(crate))]
pub fn strict_upto(st: StrictHeads, sc: Script, i: Int, k: Int, c: Int) -> bool {
    pearlite! {
        exists<b: Addr> valid_addr(sc, b) && pos_before(b, i, k, c) && strict_at(st, sc, b)
    }
}

/// Some command of `sc` is strict.
#[cfg(creusot)]
#[logic(open(crate))]
pub fn any_strict(st: StrictHeads, sc: Script) -> bool {
    pearlite! { exists<a: Addr> strict_at(st, sc, a) }
}

/// The simple command `s` is forgiven.
#[cfg(creusot)]
#[logic(open(crate))]
pub fn forgiven_simple(cat: Catalog, st: StrictHeads, s: Simple) -> bool {
    pearlite! {
        !covered_simple(cat, s) && !head_known(cat.rows@, s.words@) && !strict_cmd(st, s.words@)
    }
}

/// The command at `a` is forgiven.
#[cfg(creusot)]
#[logic(open(crate))]
pub fn forgiven(cat: Catalog, st: StrictHeads, sc: Script, a: Addr) -> bool {
    pearlite! { valid_addr(sc, a) && forgiven_simple(cat, st, simple_at_l(sc, a)) }
}

/// Some strict head equals the canonical head of `b`.
#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(result == head_eq_l(*st, b@)))]
fn head_eq_p(st: &StrictHeads, b: &[u8]) -> bool {
    let c = canon(b);
    let mut i: usize = 0;
    #[cfg_attr(creusot, variant(st.heads@.len() - i@))]
    #[cfg_attr(creusot, invariant(i@ <= st.heads@.len()))]
    #[cfg_attr(creusot, invariant(forall<k> 0 <= k && k < i@ ==> st.heads@[k]@ != canon_l(b@)))]
    while i < st.heads.len() {
        if bytes_eq(&st.heads[i], &c) {
            return true;
        }
        i += 1;
    }
    false
}

/// Some strict head is a byte prefix of the canonical head of `b`.
#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(result == head_pre_l(*st, b@)))]
fn head_pre_p(st: &StrictHeads, b: &[u8]) -> bool {
    let c = canon(b);
    let mut i: usize = 0;
    #[cfg_attr(creusot, variant(st.heads@.len() - i@))]
    #[cfg_attr(creusot, invariant(i@ <= st.heads@.len()))]
    #[cfg_attr(creusot, invariant(forall<k> 0 <= k && k < i@
        ==> !is_prefix(st.heads@[k]@, canon_l(b@))))]
    while i < st.heads.len() {
        if starts_with(&c, &st.heads[i]) {
            return true;
        }
        i += 1;
    }
    false
}

/// The word is strict (see `word_strict`).
#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(result == word_strict(*st, *w)))]
fn word_strict_p(st: &StrictHeads, w: &Word) -> bool {
    let (b, opaque) = word_view(w);
    if opaque || (!<[u8]>::is_empty(&b) && b[0] == EQUALS) {
        return true;
    }
    has_nonascii(&canon(&b)) || head_eq_p(st, &b)
}

/// The command with words `ws` is strict (see `strict_cmd`).
#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(result == strict_cmd(*st, ws@)))]
fn strict_cmd_p(st: &StrictHeads, ws: &[Word]) -> bool {
    let mut t: usize = 0;
    #[cfg_attr(creusot, variant(ws@.len() - t@))]
    #[cfg_attr(creusot, invariant(t@ <= ws@.len()))]
    #[cfg_attr(creusot, invariant(forall<x> 0 <= x && x < t@ ==> !word_strict(*st, ws@[x])))]
    while t < ws.len() {
        if word_strict_p(st, &ws[t]) {
            return true;
        }
        t += 1;
    }
    if <[Word]>::is_empty(ws) {
        return false;
    }
    let (b, _) = word_view(&ws[0]);
    head_pre_p(st, &b)
}

/// Some row key's first word has the same canonical head as the command
/// name.
#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(result == head_known(rows@, ws@)))]
fn head_known_p(rows: &[Row], ws: &[Word]) -> bool {
    if <[Word]>::is_empty(ws) {
        return false;
    }
    let (b, _) = word_view(&ws[0]);
    let c = canon(&b);
    let mut j: usize = 0;
    #[cfg_attr(creusot, variant(rows@.len() - j@))]
    #[cfg_attr(creusot, invariant(j@ <= rows@.len()))]
    #[cfg_attr(creusot, invariant(forall<x> 0 <= x && x < j@
        ==> !(rows@[x].key@.len() > 0
            && canon_l(rows@[x].key@[0]@) == canon_l(lit_prefix(ws@[0].parts@, 0)))))]
    while j < rows.len() {
        let key = &rows[j].key;
        if !<[Vec<u8>]>::is_empty(key) && bytes_eq(&canon(&key[0]), &c) {
            return true;
        }
        j += 1;
    }
    false
}

/// The simple command `s` is forgiven (see `forgiven_simple`).
#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(result == forgiven_simple(*cat, *st, *s)))]
fn forgiven_p(cat: &Catalog, st: &StrictHeads, s: &Simple) -> bool {
    match classify_simple(cat, s) {
        SimpleClass::Covered { .. } => false,
        SimpleClass::Unknown(_, _) => {
            !head_known_p(&cat.rows, &s.words) && !strict_cmd_p(st, &s.words)
        }
    }
}

// ---------------------------------------------------------------------------
// The relaxed decision
// ---------------------------------------------------------------------------

/// The command at `a` is not Allow-able as is, and is not forgiven.
#[cfg(creusot)]
#[logic(open(crate))]
pub fn cmd_ask_r(cat: Catalog, rules: Seq<Rule>, st: StrictHeads, sc: Script, a: Addr) -> bool {
    pearlite! { cmd_ask(cat, rules, sc, a) && !forgiven(cat, st, sc, a) }
}

/// `cmd_ask_r` holds before position `(i, k, c)`.
#[cfg(creusot)]
#[logic(open(crate))]
pub fn ask_r_upto(
    cat: Catalog,
    rules: Seq<Rule>,
    st: StrictHeads,
    sc: Script,
    i: Int,
    k: Int,
    c: Int,
) -> bool {
    pearlite! {
        exists<b: Addr> valid_addr(sc, b) && pos_before(b, i, k, c)
            && cmd_ask_r(cat, rules, st, sc, b)
    }
}

/// `forgiven` holds before position `(i, k, c)`.
#[cfg(creusot)]
#[logic(open(crate))]
pub fn forgiven_upto(cat: Catalog, st: StrictHeads, sc: Script, i: Int, k: Int, c: Int) -> bool {
    pearlite! {
        exists<b: Addr> valid_addr(sc, b) && pos_before(b, i, k, c) && forgiven(cat, st, sc, b)
    }
}

/// Some command of `sc` is Ask and not forgiven.
#[cfg(creusot)]
#[logic(open(crate))]
pub fn any_ask_r(cat: Catalog, rules: Seq<Rule>, st: StrictHeads, sc: Script) -> bool {
    pearlite! { exists<a: Addr> cmd_ask_r(cat, rules, st, sc, a) }
}

/// Some command of `sc` is forgiven.
#[cfg(creusot)]
#[logic(open(crate))]
pub fn any_forgiven(cat: Catalog, st: StrictHeads, sc: Script) -> bool {
    pearlite! { exists<a: Addr> forgiven(cat, st, sc, a) }
}

/// The relaxed decision for `sc`: Block as `decision_of`; with a strict
/// command anywhere, nothing is forgiven, so Ask exactly when `decision_of`
/// asks; otherwise Ask only when some command that needs an Ask is not
/// forgiven; otherwise Allow.
#[cfg(creusot)]
#[logic(open(crate))]
pub fn decision_relaxed(cat: Catalog, rules: Seq<Rule>, st: StrictHeads, sc: Script) -> Decision {
    if any_block(cat, rules, sc) {
        Decision::Block
    } else if any_strict(st, sc) {
        if any_ask(cat, rules, sc) {
            Decision::Ask
        } else {
            Decision::Allow
        }
    } else if any_ask_r(cat, rules, st, sc) {
        Decision::Ask
    } else {
        Decision::Allow
    }
}

/// Lemma 1: the relaxed decision is Block exactly when `decision_of` is.
#[cfg(creusot)]
#[logic]
#[ensures((decision_relaxed(c, r, st, s) == Decision::Block) == (decision_of(c, r, s) == Decision::Block))]
pub fn lemma_relaxed_block(c: Catalog, r: Seq<Rule>, st: StrictHeads, s: Script) {}

/// Lemma 2: relaxing never raises the decision.
#[cfg(creusot)]
#[logic]
#[ensures(le(decision_relaxed(c, r, st, s), decision_of(c, r, s)))]
pub fn lemma_relaxed_le(c: Catalog, r: Seq<Rule>, st: StrictHeads, s: Script) {}

/// Lemma 3: with no forgiven command, or a strict command somewhere, the
/// decisions are equal.
#[cfg(creusot)]
#[logic]
#[requires(!any_forgiven(c, st, s) || any_strict(st, s))]
#[ensures(decision_relaxed(c, r, st, s) == decision_of(c, r, s))]
pub fn lemma_relaxed_exact(c: Catalog, r: Seq<Rule>, st: StrictHeads, s: Script) {}

/// Lemma 4a: adding rules never lowers the relaxed decision.
#[cfg(creusot)]
#[logic]
#[requires(forall<i> 0 <= i && i < r.len() ==> exists<j> 0 <= j && j < r2.len() && r2[j] == r[i])]
#[ensures(le(decision_relaxed(c, r, st, s), decision_relaxed(c, r2, st, s)))]
pub fn lemma_relaxed_monotone_rules(
    c: Catalog,
    r: Seq<Rule>,
    r2: Seq<Rule>,
    st: StrictHeads,
    s: Script,
) {
    crate::decide::lemma_cmd_monotone(c, r, r2, s)
}

/// A strict head of `s1` is also one of `s2`.
#[cfg(creusot)]
#[logic(open(crate))]
pub fn heads_subset(s1: StrictHeads, s2: StrictHeads) -> bool {
    pearlite! {
        forall<i> 0 <= i && i < s1.heads@.len()
            ==> exists<j> 0 <= j && j < s2.heads@.len() && s2.heads@[j]@ == s1.heads@[i]@
    }
}

/// More strict heads make more commands strict.
#[cfg(creusot)]
#[logic]
#[requires(heads_subset(s1, s2))]
#[ensures(forall<b: Seq<u8>> head_eq_l(s1, b) ==> head_eq_l(s2, b))]
#[ensures(forall<b: Seq<u8>> head_pre_l(s1, b) ==> head_pre_l(s2, b))]
pub fn lemma_heads_mono(s1: StrictHeads, s2: StrictHeads) {}

/// More strict heads make more commands strict.
#[cfg(creusot)]
#[logic]
#[requires(heads_subset(s1, s2))]
#[ensures(forall<ws: Seq<Word>> strict_cmd(s1, ws) ==> strict_cmd(s2, ws))]
pub fn lemma_strict_mono(s1: StrictHeads, s2: StrictHeads) {
    lemma_heads_mono(s1, s2)
}

/// More strict heads make more scripts have a strict command.
#[cfg(creusot)]
#[logic]
#[requires(heads_subset(s1, s2))]
#[ensures(any_strict(s1, s) ==> any_strict(s2, s))]
pub fn lemma_any_strict_mono(s1: StrictHeads, s2: StrictHeads, s: Script) {
    lemma_strict_mono(s1, s2)
}

/// Lemma 4b: adding strict heads never lowers the relaxed decision.
#[cfg(creusot)]
#[logic]
#[requires(heads_subset(s1, s2))]
#[ensures(le(decision_relaxed(c, r, s1, s), decision_relaxed(c, r, s2, s)))]
pub fn lemma_relaxed_monotone_heads(
    c: Catalog,
    r: Seq<Rule>,
    s1: StrictHeads,
    s2: StrictHeads,
    s: Script,
) {
    lemma_strict_mono(s1, s2);
    lemma_any_strict_mono(s1, s2, s)
}

/// A forgiven command is uncovered, so no rule hits it and no path check
/// fails on it.
#[cfg(creusot)]
#[logic]
#[ensures(forall<a: Addr> forgiven(c, st, s, a) ==>
    (forall<x> 0 <= x && x < r.len() ==> !hits_at(c, r[x], s, a)) && !path_fails_at(c, s, a))]
pub fn lemma_forgiven_inert(c: Catalog, r: Seq<Rule>, st: StrictHeads, s: Script) {}

/// Lemma 5: when the relaxed decision is Allow and some command is
/// forgiven, no rule hits anywhere, no path check fails, no command of the
/// script is strict, and some command is uncovered.
#[cfg(creusot)]
#[logic]
#[requires(decision_relaxed(c, r, st, s) == Decision::Allow)]
#[requires(any_forgiven(c, st, s))]
#[ensures(no_hits(c, r, s))]
#[ensures(no_path_fail(c, s))]
#[ensures(!any_strict(st, s))]
#[ensures(exists<a: Addr> valid_addr(s, a) && !covered_simple(c, simple_at_l(s, a))
    && !strict_cmd(st, simple_at_l(s, a).words@))]
pub fn lemma_relaxed_corollary(c: Catalog, r: Seq<Rule>, st: StrictHeads, s: Script) {
    lemma_hit_finding(c, r, s);
    lemma_forgiven_inert(c, r, st, s)
}

/// Commands at the same position agree on every per-command predicate.
#[cfg(creusot)]
#[logic]
#[requires(valid_addr(sc, a))]
#[ensures(forall<b: Addr> valid_addr(sc, b) && b.item == a.item && b.link == a.link
    && b.cmd == a.cmd ==> forgiven(cat, st, sc, b) == forgiven(cat, st, sc, a)
        && strict_at(st, sc, b) == strict_at(st, sc, a)
        && cmd_ask_r(cat, rules, st, sc, b) == cmd_ask_r(cat, rules, st, sc, a))]
pub fn lemma_same_cmd_r(cat: Catalog, rules: Seq<Rule>, st: StrictHeads, sc: Script, a: Addr) {
    lemma_same_cmd(cat, rules, sc, a)
}

/// Stepping over the command at `a` adds exactly its predicates.
#[cfg(creusot)]
#[logic]
#[requires(valid_addr(sc, a))]
#[ensures(ask_r_upto(cat, rules, st, sc, a.item@, a.link@, a.cmd@ + 1)
    == (ask_r_upto(cat, rules, st, sc, a.item@, a.link@, a.cmd@)
        || cmd_ask_r(cat, rules, st, sc, a)))]
#[ensures(forgiven_upto(cat, st, sc, a.item@, a.link@, a.cmd@ + 1)
    == (forgiven_upto(cat, st, sc, a.item@, a.link@, a.cmd@) || forgiven(cat, st, sc, a)))]
#[ensures(strict_upto(st, sc, a.item@, a.link@, a.cmd@ + 1)
    == (strict_upto(st, sc, a.item@, a.link@, a.cmd@) || strict_at(st, sc, a)))]
pub fn lemma_upto_step_r(cat: Catalog, rules: Seq<Rule>, st: StrictHeads, sc: Script, a: Addr) {
    lemma_same_cmd_r(cat, rules, st, sc, a)
}

/// After the last command of a pipeline comes the next link.
#[cfg(creusot)]
#[logic]
#[requires(0 <= i && i < sc.items@.len() && 0 <= k && k <= sc.items@[i].rest@.len())]
#[ensures(ask_r_upto(cat, rules, st, sc, i, k, pipe_len(sc, i, k))
    == ask_r_upto(cat, rules, st, sc, i, k + 1, 0))]
#[ensures(forgiven_upto(cat, st, sc, i, k, pipe_len(sc, i, k))
    == forgiven_upto(cat, st, sc, i, k + 1, 0))]
#[ensures(strict_upto(st, sc, i, k, pipe_len(sc, i, k)) == strict_upto(st, sc, i, k + 1, 0))]
pub fn lemma_upto_link_r(
    cat: Catalog,
    rules: Seq<Rule>,
    st: StrictHeads,
    sc: Script,
    i: Int,
    k: Int,
) {
}

/// After the last link of an item comes the next item.
#[cfg(creusot)]
#[logic]
#[requires(0 <= i && i < sc.items@.len())]
#[ensures(ask_r_upto(cat, rules, st, sc, i, sc.items@[i].rest@.len() + 1, 0)
    == ask_r_upto(cat, rules, st, sc, i + 1, 0, 0))]
#[ensures(forgiven_upto(cat, st, sc, i, sc.items@[i].rest@.len() + 1, 0)
    == forgiven_upto(cat, st, sc, i + 1, 0, 0))]
#[ensures(strict_upto(st, sc, i, sc.items@[i].rest@.len() + 1, 0) == strict_upto(st, sc, i + 1, 0, 0))]
pub fn lemma_upto_item_r(cat: Catalog, rules: Seq<Rule>, st: StrictHeads, sc: Script, i: Int) {}

/// Nothing precedes the first position; everything precedes the end.
#[cfg(creusot)]
#[logic]
#[ensures(!ask_r_upto(cat, rules, st, sc, 0, 0, 0) && !forgiven_upto(cat, st, sc, 0, 0, 0)
    && !strict_upto(st, sc, 0, 0, 0))]
#[ensures(strict_upto(st, sc, sc.items@.len(), 0, 0) == any_strict(st, sc))]
#[ensures(ask_r_upto(cat, rules, st, sc, sc.items@.len(), 0, 0) == any_ask_r(cat, rules, st, sc))]
#[ensures(forgiven_upto(cat, st, sc, sc.items@.len(), 0, 0) == any_forgiven(cat, st, sc))]
pub fn lemma_upto_ends_r(cat: Catalog, rules: Seq<Rule>, st: StrictHeads, sc: Script) {}

// ---------------------------------------------------------------------------
// The verdict
// ---------------------------------------------------------------------------

/// Proof that a script may run without asking because it is assumed to run
/// sandboxed (P4): only [`decide_relaxed`] builds one. Some command of the
/// script is forgiven, no command is strict, and the relaxed decision is
/// Allow.
#[cfg_attr(not(creusot), derive(Debug))]
pub struct Relaxed {
    _sealed: (),
    /// The script, unchanged.
    pub(crate) script: Script,
    /// The catalog the script was checked against (ghost).
    #[cfg(creusot)]
    pub(crate) cat: Snapshot<Catalog>,
    /// The rules the script was checked against (ghost).
    #[cfg(creusot)]
    pub(crate) rules: Snapshot<Seq<Rule>>,
    /// The strict heads the script was checked against (ghost).
    #[cfg(creusot)]
    pub(crate) strict: Snapshot<StrictHeads>,
}

#[cfg(creusot)]
impl Invariant for Relaxed {
    #[logic(open(crate))]
    fn invariant(self) -> bool {
        pearlite! {
            decision_relaxed(*self.cat, *self.rules, *self.strict, self.script) == Decision::Allow
                && any_forgiven(*self.cat, *self.strict, self.script)
                && !any_strict(*self.strict, self.script)
        }
    }
}

impl Relaxed {
    /// The script.
    #[cfg_attr(creusot, check(terminates))]
    #[cfg_attr(creusot, ensures(*result == self.script))]
    #[must_use]
    pub fn script(&self) -> &Script {
        &self.script
    }
}

/// The relaxed kernel's answer for a script. Every arm owns the script.
#[cfg_attr(not(creusot), derive(Debug))]
#[expect(
    clippy::module_name_repetitions,
    reason = "the verdict names the relaxed decision, as `Verdict` does for `decide`"
)]
pub enum RelaxedVerdict {
    /// Run without asking: every command is covered, as for [`Verdict::Allow`].
    Allow(Allowed),
    /// Run without asking, because every command no row covers is assumed to
    /// run sandboxed (P4).
    Relaxed(Relaxed),
    /// Ask the user first: the script and the first Ask-level reason of a
    /// command that is not forgiven.
    Ask(Script, Reason),
    /// Refuse: the script and the first Block rule hit.
    Block(Script, Reason),
}

/// The decision a relaxed verdict stands for.
#[cfg(creusot)]
#[logic(open)]
pub fn rverdict_decision(v: RelaxedVerdict) -> Decision {
    match v {
        RelaxedVerdict::Allow(_) => Decision::Allow,
        RelaxedVerdict::Relaxed(_) => Decision::Allow,
        RelaxedVerdict::Ask(_, _) => Decision::Ask,
        RelaxedVerdict::Block(_, _) => Decision::Block,
    }
}

/// The script a relaxed verdict owns.
#[cfg(creusot)]
#[logic(open(crate))]
pub fn rverdict_script(v: RelaxedVerdict) -> Script {
    match v {
        RelaxedVerdict::Allow(a) => a.witness.script,
        RelaxedVerdict::Relaxed(r) => r.script,
        RelaxedVerdict::Ask(s, _) | RelaxedVerdict::Block(s, _) => s,
    }
}

impl RelaxedVerdict {
    /// The decision alone; `Relaxed` is an Allow.
    #[cfg_attr(creusot, check(terminates))]
    #[cfg_attr(creusot, ensures(result == rverdict_decision(*self)))]
    #[must_use]
    pub fn decision(&self) -> Decision {
        match self {
            RelaxedVerdict::Allow(_) | RelaxedVerdict::Relaxed(_) => Decision::Allow,
            RelaxedVerdict::Ask(_, _) => Decision::Ask,
            RelaxedVerdict::Block(_, _) => Decision::Block,
        }
    }
}

// ---------------------------------------------------------------------------
// Program side
// ---------------------------------------------------------------------------

/// What the relaxed scan has found: the first Block reason, the first
/// Ask-level reason of a command that is not forgiven, whether a
/// working-directory change was seen, whether a forgiven command was seen,
/// and whether a strict command was seen.
struct RScan {
    block: Option<Reason>,
    ask: Option<Reason>,
    cwd: bool,
    forgiven: bool,
    strict: bool,
}

/// `st` is the scan state just before position `(i, k, c)`.
#[cfg(creusot)]
#[logic]
fn scan_at_r(
    st: RScan,
    cat: Catalog,
    rules: Seq<Rule>,
    strict: StrictHeads,
    sc: Script,
    i: Int,
    k: Int,
    c: Int,
) -> bool {
    (st.block != None) == block_upto(cat, rules, sc, i, k, c)
        && (st.ask != None) == ask_r_upto(cat, rules, strict, sc, i, k, c)
        && st.cwd == cwd_upto(cat, sc, i, k, c)
        && st.forgiven == forgiven_upto(cat, strict, sc, i, k, c)
        && st.strict == strict_upto(strict, sc, i, k, c)
}

/// Scans one simple command like `scan_simple`, but a forgiven command
/// contributes no Ask and sets `forgiven`.
#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures((result.block != None) == exists<r> 0 <= r && r < rules@.len()
    && rules@[r].outcome == Outcome::Block && sel_hit(cat.rows@, rules@[r], s.words@, piped)))]
#[cfg_attr(creusot, ensures((result.ask != None) == ((!covered_simple(*cat, *s)
    || sel_path_fail(cat.rows@, s.words@, cwd)
    || exists<r> 0 <= r && r < rules@.len() && rules@[r].outcome == Outcome::Ask
        && sel_hit(cat.rows@, rules@[r], s.words@, piped))
    && !forgiven_simple(*cat, *strict, *s))))]
#[cfg_attr(creusot, ensures(result.forgiven == forgiven_simple(*cat, *strict, *s)))]
#[cfg_attr(creusot, ensures(result.strict == strict_cmd(*strict, s.words@)))]
#[cfg_attr(creusot, ensures(result.cwd == sel_cwd(cat.rows@, s.words@)))]
fn scan_simple_r(
    cat: &Catalog,
    rules: &[Rule],
    strict: &StrictHeads,
    s: &Simple,
    at: Addr,
    piped: bool,
    cwd: bool,
) -> RScan {
    let r: Scan = scan_simple(cat, rules, s, at, piped, cwd);
    let forgiven = forgiven_p(cat, strict, s);
    let ask = if forgiven { None } else { r.ask };
    RScan {
        block: r.block,
        ask,
        cwd: r.cwd,
        forgiven,
        strict: strict_cmd_p(strict, &s.words),
    }
}

/// Scans the pipeline at item `i`, link `link`, carrying the state `st`.
#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, requires(i@ < sc.items@.len() && link@ <= sc.items@[i@].rest@.len()))]
#[cfg_attr(creusot, requires(scan_at_r(st, *cat, rules@, *strict, *sc, i@, link@, 0)))]
#[cfg_attr(creusot, ensures(scan_at_r(result, *cat, rules@, *strict, *sc, i@, link@ + 1, 0)))]
fn scan_pipeline_r(
    cat: &Catalog,
    rules: &[Rule],
    strict: &StrictHeads,
    sc: &Script,
    i: usize,
    link: usize,
    mut st: RScan,
) -> RScan {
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
    #[cfg_attr(creusot, invariant(scan_at_r(st, *cat, rules@, *strict, *sc, i@, link@, c@)))]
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
        proof_assert! { lemma_upto_step(*cat, rules@, *sc, at);
        lemma_upto_step_r(*cat, rules@, *strict, *sc, at); true };
        let r = scan_simple_r(cat, rules, strict, &cmds[c], at, c > 0, st.cwd);
        st = RScan {
            block: st.block.or(r.block),
            ask: st.ask.or(r.ask),
            cwd: st.cwd || r.cwd,
            forgiven: st.forgiven || r.forgiven,
            strict: st.strict || r.strict,
        };
        c += 1;
    }
    #[cfg(creusot)]
    proof_assert! { lemma_upto_link(*cat, rules@, *sc, i@, link@);
    lemma_upto_link_r(*cat, rules@, *strict, *sc, i@, link@); true };
    st
}

/// Decides a script against a catalog, rules and strict heads: the verdict's
/// decision is `decision_relaxed`, and every arm returns the script
/// unchanged.
///
/// `Allow` only when every command is covered; the decision is then
/// [`decide`]'s, as it is whenever some command is strict. `Relaxed` when
/// some command is forgiven, no command is strict and nothing else asks.
#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(rverdict_decision(result) == decision_relaxed(*cat, rules@, *strict, sc)))]
#[cfg_attr(creusot, ensures(rverdict_script(result) == sc))]
#[cfg_attr(creusot, ensures(match result {
    RelaxedVerdict::Allow(a) => *a.witness.cat == *cat && *a.rules == rules@,
    RelaxedVerdict::Relaxed(r) => *r.cat == *cat && *r.rules == rules@ && *r.strict == *strict,
    RelaxedVerdict::Ask(_, _) => true,
    RelaxedVerdict::Block(_, _) => true,
}))]
#[must_use]
#[expect(
    clippy::module_name_repetitions,
    reason = "the milestone API names decide and decide_relaxed"
)]
pub fn decide_relaxed(
    cat: &Catalog,
    rules: &[Rule],
    strict: &StrictHeads,
    sc: Script,
) -> RelaxedVerdict {
    let mut st = RScan {
        block: None,
        ask: None,
        cwd: false,
        forgiven: false,
        strict: false,
    };
    #[cfg(creusot)]
    proof_assert! { lemma_upto_ends(*cat, rules@, sc); lemma_upto_ends_r(*cat, rules@, *strict, sc); true };
    let mut i: usize = 0;
    #[cfg_attr(creusot, variant(sc.items@.len() - i@))]
    #[cfg_attr(creusot, invariant(i@ <= sc.items@.len()))]
    #[cfg_attr(creusot, invariant(scan_at_r(st, *cat, rules@, *strict, sc, i@, 0, 0)))]
    while i < sc.items.len() {
        st = scan_pipeline_r(cat, rules, strict, &sc, i, 0, st);
        let mut k: usize = 0;
        #[cfg_attr(creusot, variant(sc.items@[i@].rest@.len() - k@))]
        #[cfg_attr(creusot, invariant(k@ <= sc.items@[i@].rest@.len()))]
        #[cfg_attr(creusot, invariant(scan_at_r(st, *cat, rules@, *strict, sc, i@, k@ + 1, 0)))]
        while k < sc.items[i].rest.len() {
            st = scan_pipeline_r(cat, rules, strict, &sc, i, k + 1, st);
            k += 1;
        }
        #[cfg(creusot)]
        proof_assert! { lemma_upto_item(*cat, rules@, sc, i@);
        lemma_upto_item_r(*cat, rules@, *strict, sc, i@); true };
        i += 1;
    }
    #[cfg(creusot)]
    proof_assert! { lemma_upto_ends(*cat, rules@, sc); lemma_upto_ends_r(*cat, rules@, *strict, sc); true };
    if let Some(r) = st.block {
        return RelaxedVerdict::Block(sc, r);
    }
    if st.strict {
        #[cfg(creusot)]
        proof_assert! { lemma_relaxed_exact(*cat, rules@, *strict, sc); true };
        return via_decide(cat, rules, sc);
    }
    if let Some(r) = st.ask {
        return RelaxedVerdict::Ask(sc, r);
    }
    if st.forgiven {
        return RelaxedVerdict::Relaxed(Relaxed {
            _sealed: (),
            script: sc,
            #[cfg(creusot)]
            cat: snapshot!(*cat),
            #[cfg(creusot)]
            rules: snapshot!(rules@),
            #[cfg(creusot)]
            strict: snapshot!(*strict),
        });
    }
    #[cfg(creusot)]
    proof_assert! { lemma_relaxed_exact(*cat, rules@, *strict, sc); true };
    via_decide(cat, rules, sc)
}

/// [`decide`]'s verdict as a relaxed verdict.
#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(rverdict_decision(result) == decision_of(*cat, rules@, sc)))]
#[cfg_attr(creusot, ensures(rverdict_script(result) == sc))]
#[cfg_attr(creusot, ensures(match result {
    RelaxedVerdict::Allow(a) => *a.witness.cat == *cat && *a.rules == rules@,
    RelaxedVerdict::Relaxed(_) => false,
    RelaxedVerdict::Ask(_, _) => true,
    RelaxedVerdict::Block(_, _) => true,
}))]
fn via_decide(cat: &Catalog, rules: &[Rule], sc: Script) -> RelaxedVerdict {
    match decide(cat, rules, sc) {
        Verdict::Allow(a) => RelaxedVerdict::Allow(a),
        Verdict::Ask(s, r) => RelaxedVerdict::Ask(s, r),
        Verdict::Block(s, r) => RelaxedVerdict::Block(s, r),
    }
}

#[cfg(test)]
mod tests {
    use super::{RelaxedVerdict, StrictHeads, canon, decide_relaxed};
    use crate::ast::{AndOr, Part, Pipeline, Script, Simple, Word};
    use crate::catalog::{Catalog, Cwd, DashDash, Grammar, Order, PlusWords, Role, Row, RunsCode};
    use crate::decision::Decision;
    use crate::rule::{Outcome, Rule, RuleId, Scope};

    fn bytes(s: &str) -> Vec<u8> {
        s.as_bytes().to_vec()
    }

    fn catalog() -> Catalog {
        let gnu = || {
            Grammar::new(
                Vec::new(),
                Vec::new(),
                Some(Role::Path),
                Order::Permute,
                DashDash::Ends,
                PlusWords::Reject,
            )
        };
        let row =
            |k: &str| Row::new(vec![bytes(k)], gnu(), RunsCode::No, Cwd::Keeps).expect("valid key");
        Catalog::new(vec![row("ls"), row("rm")], Vec::new())
    }

    fn heads(hs: &[&str]) -> StrictHeads {
        StrictHeads::new(hs.iter().map(|h| bytes(h)).collect()).expect("canonical heads")
    }

    fn script(words: &[&str]) -> Script {
        let ws: Vec<Word> = words
            .iter()
            .map(|w| Word::new(vec![Part::Lit(bytes(w))]).expect("non-empty"))
            .collect();
        let cmd = Simple::new(ws, Vec::new()).expect("non-empty");
        Script::new(vec![AndOr::new(
            Pipeline::new(vec![cmd]).expect("non-empty"),
            Vec::new(),
        )])
    }

    fn rules() -> Vec<Rule> {
        let block_rm = Rule::new(
            RuleId(1),
            Scope::Simple,
            vec![bytes("rm")],
            Vec::new(),
            Vec::new(),
            Outcome::Block,
        )
        .expect("valid");
        vec![block_rm]
    }

    #[test]
    fn canon_takes_the_basename_and_folds() {
        assert_eq!(canon(b"/usr/bin/GIT"), b"git");
        assert_eq!(canon(b"GIT"), b"git");
        assert_eq!(canon(b"a/"), b"");
        assert_eq!(canon(b""), b"");
        assert_eq!(canon(b"./x"), b"x");
    }

    #[test]
    fn strict_heads_reject_non_canonical_heads() {
        assert!(StrictHeads::new(vec![bytes("git")]).is_some());
        assert!(StrictHeads::new(vec![bytes("")]).is_none());
        assert!(StrictHeads::new(vec![bytes("a/b")]).is_none());
        assert!(StrictHeads::new(vec![bytes("Git")]).is_none());
    }

    #[test]
    fn relaxed_only_for_rowless_non_strict_commands() {
        let cat = catalog();
        let st = heads(&["git", "gh", "rm"]);
        let r = rules();
        let go = |ws: &[&str]| decide_relaxed(&cat, &r, &st, script(ws));
        assert!(matches!(go(&["ls"]), RelaxedVerdict::Allow(_)));
        assert!(matches!(
            go(&["pnpm", "install"]),
            RelaxedVerdict::Relaxed(_)
        ));
        assert_eq!(go(&["pnpm", "install"]).decision(), Decision::Allow);
        // A strict head anywhere, a known head, or a Block hit keeps it.
        assert!(matches!(go(&["pnpm", "git"]), RelaxedVerdict::Ask(..)));
        assert!(matches!(go(&["ghq", "get"]), RelaxedVerdict::Ask(..)));
        assert!(matches!(go(&["ls", "--bogus"]), RelaxedVerdict::Ask(..)));
        assert!(matches!(go(&["rm", "x"]), RelaxedVerdict::Block(..)));
    }
}
