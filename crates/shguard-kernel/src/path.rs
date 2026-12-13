//! How a path word is read and matched against rule targets, and when it
//! fails the path check.
//!
//! Everything here only raises a decision, so a notion that fires more often
//! than intended is safe.
//!
//! Points a future edit must keep:
//!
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
use crate::argv::{has_opaque, lit_prefix};
use crate::argv::{parts_view, word_view};
use crate::ast::{Opaque, Part, Word};
use crate::bytes::{DOT, SLASH, bytes_eq, fold_ascii, has_nonascii, normalize_path, starts_with};
#[cfg(creusot)]
use crate::bytes::{fold_l, has_nonascii_l, is_prefix, lemma_sub_snoc, norm_l};
use crate::rule::{Pat, PatKind};
use crate::verdict::UnknownKind;
#[cfg(creusot)]
use creusot_std::prelude::*;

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
#[logic(open)]
pub fn sub_at_l(p: Seq<u8>, k: Seq<u8>, i: Int) -> bool {
    pearlite! { 0 <= i && i + p.len() <= k.len() && k.subsequence(i, i + p.len()) == p }
}

#[cfg(creusot)]
#[logic(open)]
pub fn contains_l(p: Seq<u8>, k: Seq<u8>) -> bool {
    pearlite! { exists<i> sub_at_l(p, k, i) }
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
                    PatKind::Contains => false,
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
                PatKind::Contains => false,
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
                PatKind::Contains => contains_l(path_key(pat.parts@), wkey),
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
pub fn word_path_fails(parts: Seq<Part>, cwd: bool) -> bool {
    path_more(parts)
        || has_dotdot_l(path_lead(parts))
        || has_nonascii_l(path_lead(parts))
        || (cwd && !path_tilde(parts) && !starts_slash(path_lead(parts)))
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
#[cfg_attr(creusot, ensures(result == contains_l(p@, k@)))]
fn contains(k: &[u8], p: &[u8]) -> bool {
    if p.len() > k.len() {
        #[cfg(creusot)]
        proof_assert!(forall<j> !sub_at_l(p@, k@, j));
        return false;
    }
    let last = k.len() - p.len();
    let mut i: usize = 0;
    #[cfg_attr(creusot, variant(last@ - i@))]
    #[cfg_attr(creusot, invariant(i@ <= last@))]
    #[cfg_attr(creusot, invariant(forall<j> 0 <= j && j < i@ ==> !sub_at_l(p@, k@, j)))]
    while i < last {
        if eq_at(k, i, p) {
            return true;
        }
        i += 1;
    }
    let hit = eq_at(k, last, p);
    #[cfg(creusot)]
    proof_assert!(hit || forall<j> 0 <= j && j <= last@ ==> !sub_at_l(p@, k@, j));
    #[cfg(creusot)]
    proof_assert!(hit || forall<j> !sub_at_l(p@, k@, j));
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
        PatKind::Contains => return contains(&w.key, &p.key),
        PatKind::Exact | PatKind::Prefix | PatKind::Under => {}
    }
    if p.tilde != w.tilde {
        return !p.tilde
            && <[u8]>::is_empty(&p.lead)
            && match pat.kind {
                PatKind::Prefix => true,
                PatKind::Exact
                | PatKind::Under
                | PatKind::Component
                | PatKind::ComponentPrefix
                | PatKind::Contains => false,
            };
    }
    match pat.kind {
        PatKind::Exact => !w.more && (bytes_eq(&w.norm, &p.lead) || bytes_eq(&w.key, &p.key)),
        PatKind::Prefix => starts_with(&w.norm, &p.lead) || starts_with(&w.key, &p.key),
        PatKind::Under => under(&w.norm, &p.lead) || under(&w.key, &p.key),
        PatKind::Component | PatKind::ComponentPrefix | PatKind::Contains => false,
    }
}

#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(result == some_pat_matches(targets@, w.parts@)))]
pub(crate) fn any_pat_matches(targets: &[Pat], w: &Word) -> bool {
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
pub(crate) fn inline_hit(targets: &[Pat], w: &Word, off: usize) -> bool {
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
#[cfg_attr(creusot, ensures((result != None) == word_path_fails(w.parts@, cwd)))]
pub(crate) fn word_path_check(w: &Word, cwd: bool) -> Option<UnknownKind> {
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
pub(crate) fn inline_path_check(w: &Word, off: usize, cwd: bool) -> Option<UnknownKind> {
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

#[cfg(test)]
mod tests {
    use super::{component, contains, inline_hit, inline_path_check, word_path_check};
    use crate::ast::{Opaque, Part, Word};
    use crate::rule::{Pat, PatKind};
    use crate::verdict::UnknownKind;

    fn bytes(s: &str) -> Vec<u8> {
        s.as_bytes().to_vec()
    }

    fn lit(s: &str) -> Part {
        Part::Lit(bytes(s))
    }

    fn word(parts: Vec<Part>) -> Word {
        Word::new(parts).expect("non-empty")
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
    fn contains_edges() {
        assert!(contains(b"", b""));
        assert!(contains(b"x", b""));
        assert!(!contains(b"", b"x"));
        assert!(contains(b"x", b"x"));
        assert!(contains(b"a::b", b"::"));
        assert!(!contains(b"a:b:", b"::"));
        assert!(!contains(b"ab", b"abc"));
        assert!(contains(b"xabc", b"abc"));
        assert!(contains(b"abcx", b"abc"));
        assert!(contains(b"a/b", b"/"));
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
    fn non_ascii_path_words_are_unreadable() {
        let w = word(vec![lit("caf\u{E9}")]);
        assert_eq!(word_path_check(&w, false), Some(UnknownKind::PathNonAscii));
        let w = word(vec![lit("-t/x/\u{E9}")]);
        assert_eq!(
            inline_path_check(&w, 2, false),
            Some(UnknownKind::PathNonAscii)
        );
    }
}
