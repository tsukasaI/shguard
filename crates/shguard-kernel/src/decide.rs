//! Rule hits and path checks over a script, combined into the final
//! [`Verdict`]: theorem T3 (`decide` computes `decision_of`) and theorem T4
//! (`decision_of` is monotone in the rules).
//!
//! Everything here only raises a decision. Soundness means no wrong Allow,
//! so a notion that fires more often than intended is safe.
//!
//! A future edit must keep this: an uncovered simple command contributes Ask
//! (its classification reason) and nothing else, so a Block rule on a command
//! whose parse fails yields Ask, not Block.

#[cfg(creusot)]
use crate::argv::{ArgvL, Phase, argv_spec, lemma_go_no_code, no_code};
use crate::argv::{ArgvResult, parse_argv};
#[cfg(creusot)]
use crate::ast::Word;
use crate::ast::{Script, Simple};
use crate::catalog::Catalog;
#[cfg(creusot)]
use crate::catalog::Row;
use crate::classify::{Classified, SimpleClass, Witness, classify_script, classify_simple};
#[cfg(creusot)]
use crate::classify::{covered_script, covered_simple, row_covers};
use crate::decision::Decision;
#[cfg(creusot)]
use crate::decision::le;
#[cfg(creusot)]
use crate::hit::{hit_row, path_fail_row};
use crate::hit::{path_check, rule_hits};
use crate::rule::{Outcome, Rule};
use crate::verdict::{Addr, Reason, UnknownKind};
#[cfg(creusot)]
use crate::verdict::{simple_at_l, valid_addr};
#[cfg(creusot)]
use creusot_std::prelude::{Clone, PartialEq, *};

/// Where the call starts. `Elsewhere` is decided as if a `cd` had already run
/// on the line, so relative paths and `cwd_sensitive` rows ask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(creusot, derive(DeepModel))]
pub enum StartDir {
    Project,
    Elsewhere,
}

impl StartDir {
    #[cfg_attr(creusot, check(terminates))]
    #[cfg_attr(creusot, ensures(result == (self == StartDir::Elsewhere)))]
    pub(crate) fn is_elsewhere(self) -> bool {
        match self {
            StartDir::Project => false,
            StartDir::Elsewhere => true,
        }
    }
}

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
#[logic(open(crate))]
pub fn sel_hit(rows: Seq<Row>, rule: Rule, ws: Seq<Word>, piped: bool) -> bool {
    pearlite! { exists<j> selected_row(rows, j, ws) && hit_row(rule, rows[j], ws, piped) }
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
pub fn cwd_upto(cat: Catalog, start: StartDir, sc: Script, i: Int, k: Int, c: Int) -> bool {
    pearlite! {
        start == StartDir::Elsewhere
            || exists<b: Addr> valid_addr(sc, b) && pos_before(b, i, k, c)
                && sel_cwd(cat.rows@, simple_at_l(sc, b).words@)
    }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn cwd_before(cat: Catalog, start: StartDir, sc: Script, a: Addr) -> bool {
    pearlite! { cwd_upto(cat, start, sc, a.item@, a.link@, a.cmd@) }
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
pub fn path_fails_at(cat: Catalog, start: StartDir, sc: Script, a: Addr) -> bool {
    pearlite! {
        valid_addr(sc, a)
            && sel_path_fail(cat.rows@, simple_at_l(sc, a).words@, cwd_before(cat, start, sc, a))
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
pub fn cmd_ask(cat: Catalog, rules: Seq<Rule>, start: StartDir, sc: Script, a: Addr) -> bool {
    pearlite! {
        (valid_addr(sc, a) && !covered_simple(cat, simple_at_l(sc, a)))
            || path_fails_at(cat, start, sc, a)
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
pub fn ask_upto(
    cat: Catalog,
    rules: Seq<Rule>,
    start: StartDir,
    sc: Script,
    i: Int,
    k: Int,
    c: Int,
) -> bool {
    pearlite! {
        exists<b: Addr> valid_addr(sc, b) && pos_before(b, i, k, c)
            && cmd_ask(cat, rules, start, sc, b)
    }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn any_block(cat: Catalog, rules: Seq<Rule>, sc: Script) -> bool {
    pearlite! { exists<a: Addr> cmd_block(cat, rules, sc, a) }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn any_ask(cat: Catalog, rules: Seq<Rule>, start: StartDir, sc: Script) -> bool {
    pearlite! { exists<a: Addr> cmd_ask(cat, rules, start, sc, a) }
}

#[cfg(creusot)]
#[logic(open(crate))]
pub fn decision_of(cat: Catalog, rules: Seq<Rule>, start: StartDir, sc: Script) -> Decision {
    if any_block(cat, rules, sc) {
        Decision::Block
    } else if any_ask(cat, rules, start, sc) {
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
pub fn no_path_fail(cat: Catalog, start: StartDir, sc: Script) -> bool {
    pearlite! { forall<a: Addr> !path_fails_at(cat, start, sc, a) }
}

#[cfg(creusot)]
#[logic]
#[requires(forall<i> 0 <= i && i < r.len() ==> exists<j> 0 <= j && j < r2.len() && r2[j] == r[i])]
#[ensures(le(decision_of(c, r, start, s), decision_of(c, r2, start, s)))]
pub fn lemma_decide_monotone(c: Catalog, r: Seq<Rule>, r2: Seq<Rule>, start: StartDir, s: Script) {
    lemma_cmd_monotone(c, r, r2, start, s)
}

#[cfg(creusot)]
#[logic]
#[requires(forall<i> 0 <= i && i < r.len() ==> exists<j> 0 <= j && j < r2.len() && r2[j] == r[i])]
#[ensures(forall<a: Addr> cmd_block(c, r, s, a) ==> cmd_block(c, r2, s, a))]
#[ensures(forall<a: Addr> cmd_ask(c, r, start, s, a) ==> cmd_ask(c, r2, start, s, a))]
pub fn lemma_cmd_monotone(c: Catalog, r: Seq<Rule>, r2: Seq<Rule>, start: StartDir, s: Script) {}

#[cfg(creusot)]
#[logic]
#[ensures(decision_of(c, r, start, s) == Decision::Allow ==> covered_script(c, s))]
#[ensures(decision_of(c, r, start, s) == Decision::Allow ==> no_hits(c, r, s))]
#[ensures(decision_of(c, r, start, s) == Decision::Allow ==> no_path_fail(c, start, s))]
pub fn lemma_allow_corollary(c: Catalog, r: Seq<Rule>, start: StartDir, s: Script) {
    lemma_hit_finding(c, r, start, s)
}

#[cfg(creusot)]
#[logic]
#[ensures(forall<x, a: Addr> 0 <= x && x < r.len() && hits_at(c, r[x], s, a)
    ==> cmd_block(c, r, s, a) || cmd_ask(c, r, start, s, a))]
pub fn lemma_hit_finding(c: Catalog, r: Seq<Rule>, start: StartDir, s: Script) {}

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
        && cmd_ask(cat, rules, start, sc, b) == cmd_ask(cat, rules, start, sc, a))]
pub fn lemma_same_cmd(cat: Catalog, rules: Seq<Rule>, start: StartDir, sc: Script, a: Addr) {}

#[cfg(creusot)]
#[logic]
#[requires(valid_addr(sc, a))]
#[ensures(block_upto(cat, rules, sc, a.item@, a.link@, a.cmd@ + 1)
    == (block_upto(cat, rules, sc, a.item@, a.link@, a.cmd@) || cmd_block(cat, rules, sc, a)))]
#[ensures(ask_upto(cat, rules, start, sc, a.item@, a.link@, a.cmd@ + 1)
    == (ask_upto(cat, rules, start, sc, a.item@, a.link@, a.cmd@)
        || cmd_ask(cat, rules, start, sc, a)))]
#[ensures(cwd_upto(cat, start, sc, a.item@, a.link@, a.cmd@ + 1)
    == (cwd_upto(cat, start, sc, a.item@, a.link@, a.cmd@)
        || sel_cwd(cat.rows@, simple_at_l(sc, a).words@)))]
pub fn lemma_upto_step(cat: Catalog, rules: Seq<Rule>, start: StartDir, sc: Script, a: Addr) {
    lemma_same_cmd(cat, rules, start, sc, a)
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
#[ensures(ask_upto(cat, rules, start, sc, i, k, pipe_len(sc, i, k))
    == ask_upto(cat, rules, start, sc, i, k + 1, 0))]
#[ensures(cwd_upto(cat, start, sc, i, k, pipe_len(sc, i, k))
    == cwd_upto(cat, start, sc, i, k + 1, 0))]
pub fn lemma_upto_link(
    cat: Catalog,
    rules: Seq<Rule>,
    start: StartDir,
    sc: Script,
    i: Int,
    k: Int,
) {
}

#[cfg(creusot)]
#[logic]
#[requires(0 <= i && i < sc.items@.len())]
#[ensures(block_upto(cat, rules, sc, i, sc.items@[i].rest@.len() + 1, 0)
    == block_upto(cat, rules, sc, i + 1, 0, 0))]
#[ensures(ask_upto(cat, rules, start, sc, i, sc.items@[i].rest@.len() + 1, 0)
    == ask_upto(cat, rules, start, sc, i + 1, 0, 0))]
#[ensures(cwd_upto(cat, start, sc, i, sc.items@[i].rest@.len() + 1, 0)
    == cwd_upto(cat, start, sc, i + 1, 0, 0))]
pub fn lemma_upto_item(cat: Catalog, rules: Seq<Rule>, start: StartDir, sc: Script, i: Int) {}

#[cfg(creusot)]
#[logic]
#[ensures(!block_upto(cat, rules, sc, 0, 0, 0) && !ask_upto(cat, rules, start, sc, 0, 0, 0)
    && cwd_upto(cat, start, sc, 0, 0, 0) == (start == StartDir::Elsewhere))]
#[ensures(block_upto(cat, rules, sc, sc.items@.len(), 0, 0) == any_block(cat, rules, sc))]
#[ensures(ask_upto(cat, rules, start, sc, sc.items@.len(), 0, 0) == any_ask(cat, rules, start, sc))]
pub fn lemma_upto_ends(cat: Catalog, rules: Seq<Rule>, start: StartDir, sc: Script) {}

/// Proof that a script may run without asking: only [`decide`] builds one
/// (`_sealed` is private to this module and there is no public constructor
/// or conversion).
#[cfg_attr(not(creusot), derive(Debug))]
pub struct Allowed {
    _sealed: (),
    pub(crate) witness: Witness,
    #[cfg(creusot)]
    pub(crate) rules: Snapshot<Seq<Rule>>,
    #[cfg(creusot)]
    pub(crate) start: Snapshot<StartDir>,
}

impl Allowed {
    #[cfg_attr(creusot, check(terminates))]
    #[cfg_attr(creusot, ensures(*result == self.witness.script))]
    #[must_use]
    pub fn script(&self) -> &Script {
        self.witness.script()
    }
}

#[cfg(creusot)]
impl Invariant for Allowed {
    #[logic(open(crate))]
    fn invariant(self) -> bool {
        pearlite! {
            covered_script(*self.witness.cat, self.witness.script)
                && no_hits(*self.witness.cat, *self.rules, self.witness.script)
                && no_path_fail(*self.witness.cat, *self.start, self.witness.script)
        }
    }
}

/// The kernel's answer for a script. Every arm owns the script (#1006).
#[cfg_attr(not(creusot), derive(Debug))]
pub enum Verdict {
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
fn scan_at(
    st: Scan,
    cat: Catalog,
    rules: Seq<Rule>,
    start: StartDir,
    sc: Script,
    i: Int,
    k: Int,
    c: Int,
) -> bool {
    (st.block != None) == block_upto(cat, rules, sc, i, k, c)
        && (st.ask != None) == ask_upto(cat, rules, start, sc, i, k, c)
        && st.cwd == cwd_upto(cat, start, sc, i, k, c)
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
#[cfg_attr(creusot, requires(scan_at(st, *cat, rules@, start, *sc, i@, link@, 0)))]
#[cfg_attr(creusot, ensures(scan_at(result, *cat, rules@, start, *sc, i@, link@ + 1, 0)))]
#[cfg_attr(
    not(creusot),
    expect(unused_variables, reason = "start is only named by the contract")
)]
fn scan_pipeline(
    cat: &Catalog,
    rules: &[Rule],
    start: StartDir,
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
    #[cfg_attr(creusot, invariant(scan_at(st, *cat, rules@, start, *sc, i@, link@, c@)))]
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
        proof_assert! { lemma_upto_step(*cat, rules@, start, *sc, at); true };
        let r = scan_simple(cat, rules, &cmds[c], at, c > 0, st.cwd);
        st = Scan {
            block: st.block.or(r.block),
            ask: st.ask.or(r.ask),
            cwd: st.cwd || r.cwd,
        };
        c += 1;
    }
    #[cfg(creusot)]
    proof_assert! { lemma_upto_link(*cat, rules@, start, *sc, i@, link@); true };
    st
}

/// Decides a script against a catalog and rules (theorem T3): the verdict's
/// decision is `decision_of`, and every arm returns the script unchanged.
/// `StartDir::Elsewhere` decides as if a `cd` had already run on the line.
#[cfg_attr(creusot, check(terminates))]
#[cfg_attr(creusot, ensures(verdict_decision(result) == decision_of(*cat, rules@, start, sc)))]
#[cfg_attr(creusot, ensures(verdict_script(result) == sc))]
#[cfg_attr(creusot, ensures(match result {
    Verdict::Allow(a) => *a.witness.cat == *cat && *a.rules == rules@ && *a.start == start,
    Verdict::Ask(_, _) => true,
    Verdict::Block(_, _) => true,
}))]
#[must_use]
pub fn decide(cat: &Catalog, rules: &[Rule], start: StartDir, sc: Script) -> Verdict {
    let mut st = Scan {
        block: None,
        ask: None,
        cwd: start.is_elsewhere(),
    };
    #[cfg(creusot)]
    proof_assert! { lemma_upto_ends(*cat, rules@, start, sc); true };
    let mut i: usize = 0;
    #[cfg_attr(creusot, variant(sc.items@.len() - i@))]
    #[cfg_attr(creusot, invariant(i@ <= sc.items@.len()))]
    #[cfg_attr(creusot, invariant(scan_at(st, *cat, rules@, start, sc, i@, 0, 0)))]
    while i < sc.items.len() {
        st = scan_pipeline(cat, rules, start, &sc, i, 0, st);
        let mut k: usize = 0;
        #[cfg_attr(creusot, variant(sc.items@[i@].rest@.len() - k@))]
        #[cfg_attr(creusot, invariant(k@ <= sc.items@[i@].rest@.len()))]
        #[cfg_attr(creusot, invariant(scan_at(st, *cat, rules@, start, sc, i@, k@ + 1, 0)))]
        while k < sc.items[i].rest.len() {
            st = scan_pipeline(cat, rules, start, &sc, i, k + 1, st);
            k += 1;
        }
        #[cfg(creusot)]
        proof_assert! { lemma_upto_item(*cat, rules@, start, sc, i@); true };
        i += 1;
    }
    #[cfg(creusot)]
    proof_assert! { lemma_upto_ends(*cat, rules@, start, sc); true };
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
            #[cfg(creusot)]
            start: snapshot!(start),
        }),
        // Unreachable: no Ask-level reason means every command is covered.
        Classified::Uncovered(sc, r) => Verdict::Ask(sc, r),
    }
}

#[cfg(test)]
mod tests {
    use super::{StartDir, Verdict, decide};
    use crate::ast::{AndOr, Connector, Link, Opaque, Part, Pipeline, Script, Simple, Word};
    use crate::catalog::{
        Catalog, Cwd, DashDash, Grammar, LongName, Opt, OptName, OptValue, Order, PlusWords, Role,
        Row, RunsCode, ShortName,
    };
    use crate::decision::Decision;
    use crate::rule::{OptAlts, Outcome, Pat, PatKind, Rule, RuleId, Scope};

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
        Catalog::new(vec![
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
        ])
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
        let v: Verdict = decide(&catalog(), rules, StartDir::Project, sc.clone());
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
        let Verdict::Allow(a) = decide(&catalog(), &rules(), StartDir::Project, sc.clone()) else {
            panic!("allow");
        };
        assert_eq!(*a.witness.script(), sc);
    }

    fn check_in(cat: &Catalog, rules: &[Rule], sc: Script, want: Decision) {
        let v = decide(cat, rules, StartDir::Project, sc.clone());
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
        let d = decide(&catalog(), &r, StartDir::Project, sc).decision();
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
    fn contains_targets_match_anywhere_in_the_word() {
        let colon = pat(":", PatKind::Contains);
        for w in ["a:b", "main:main", ":x", "x:", "u/a:b/c"] {
            assert!(rm_hits(&colon, w), "{w}");
        }
        for w in ["main", "origin", ".", "a/b"] {
            assert!(!rm_hits(&colon, w), "{w}");
        }
        let double = pat("::", PatKind::Contains);
        assert!(rm_hits(&double, "a::b"));
        assert!(!rm_hits(&double, "a:b:"));
        assert!(!rm_hits(&pat("abc", PatKind::Contains), "ab"));
        assert!(rm_hits(&pat("MAIN:", PatKind::Contains), "main:x"));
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
        let cat = Catalog::new(vec![rm]);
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
        let cat = Catalog::new(vec![rm]);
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
        let first_short = Catalog::new(vec![short_only.clone(), both.clone()]);
        check_in(&first_short, &r, sc.clone(), Decision::Allow);
        let first_both = Catalog::new(vec![both, short_only]);
        check_in(&first_both, &r, sc, Decision::Block);
    }

    fn at(start: StartDir, sc: Script) -> Decision {
        decide(&catalog(), &rules(), start, sc).decision()
    }

    #[test]
    fn elsewhere_asks_for_relative_paths_and_cwd_sensitive_rows() {
        for cmd_line in [&["rm", "-rf", "usr"][..], &["git"], &["git", "status"]] {
            let sc = || seq(vec![cmd(cmd_line)]);
            assert_eq!(at(StartDir::Project, sc()), Decision::Allow, "{cmd_line:?}");
            assert_eq!(at(StartDir::Elsewhere, sc()), Decision::Ask, "{cmd_line:?}");
        }
    }

    #[test]
    fn elsewhere_keeps_absolute_paths_and_inert_commands() {
        for cmd_line in [&["cd", "/x"][..], &["cat", "/x"], &["echo", "hi"], &["ls"]] {
            for start in [StartDir::Project, StartDir::Elsewhere] {
                assert_eq!(
                    at(start, seq(vec![cmd(cmd_line)])),
                    Decision::Allow,
                    "{cmd_line:?}"
                );
            }
        }
    }

    #[test]
    fn elsewhere_never_changes_a_block() {
        for start in [StartDir::Project, StartDir::Elsewhere] {
            assert_eq!(
                at(start, seq(vec![cmd(&["rm", "-rf", "/"])])),
                Decision::Block
            );
            let piped = Script::new(vec![AndOr::new(
                pipe(vec![cmd(&["curl", "x"]), cmd(&["sh"])]),
                Vec::new(),
            )]);
            assert_eq!(at(start, piped), Decision::Block);
        }
    }
}
