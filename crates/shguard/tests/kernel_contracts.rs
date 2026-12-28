//! Contracts of the kernel's public API, and invariants the kernel takes from
//! the crates that build its input.

#[expect(
    dead_code,
    reason = "each test crate uses only part of the shared helpers"
)]
mod common;

use common::{embedded, tildes_only_lead_words, words};
use proptest::prelude::*;
use proptest::test_runner::FileFailurePersistence;
use shguard::catalog::{Loaded, Origin, Source, load};
use shguard_kernel::ast::{AndOr, Opaque, Part, Pipeline, Script, Simple, Word};
use shguard_kernel::catalog::{LongName, OptName, ShortName};
use shguard_kernel::decide::{StartDir, decide};
use shguard_kernel::decision::Decision;
use shguard_kernel::relaxed::StrictHeads;
use shguard_kernel::rule::{OptAlts, Outcome, Pat, PatKind, Rule, RuleId, Scope};

fn word(bytes: &[u8]) -> Word {
    Word::with_first(Part::Lit(bytes.to_vec()), Vec::new())
}

#[test]
fn a_word_needs_a_part() {
    assert!(Word::new(Vec::new()).is_none());
    assert!(Word::new(vec![Part::Lit(Vec::new())]).is_some());
}

#[test]
fn a_simple_command_needs_a_word() {
    assert!(Simple::new(Vec::new(), Vec::new()).is_none());
    assert!(Simple::new(vec![word(b"ls")], Vec::new()).is_some());
}

#[test]
fn a_pipeline_needs_a_command() {
    let cmd = Simple::with_first(word(b"ls"), Vec::new(), Vec::new());
    assert!(Pipeline::new(Vec::new()).is_none());
    assert!(Pipeline::new(vec![cmd]).is_some());
}

#[test]
fn strict_heads_refuse_an_empty_head_a_slash_and_ascii_uppercase() {
    let build = |head: &str| StrictHeads::new(vec![head.as_bytes().to_vec()]);
    for head in ["", "bin/git", "A", "Z", "gIt"] {
        assert!(build(head).is_none(), "{head:?} must be refused");
    }
    for head in ["a", "z", "git", "@", "["] {
        assert!(build(head).is_some(), "{head:?} must be accepted");
    }
}

#[test]
fn a_path_operand_with_a_non_ascii_byte_is_not_allowed() {
    let l = embedded();
    let cat = |operand: &[u8]| {
        let simple = Simple::with_first(word(b"cat"), vec![word(operand)], Vec::new());
        let pipeline = Pipeline::with_first(simple, Vec::new());
        let script = Script::new(vec![AndOr::new(pipeline, Vec::new())]);
        decide(l.catalog(), l.rules(), StartDir::Project, script).decision()
    };
    assert_eq!(cat(b"x"), Decision::Allow);
    assert_ne!(cat(&[0x80]), Decision::Allow);
}

fn rm_only() -> Loaded {
    // Not one option carrying both `r` and `recursive`: either spelling would
    // then match both halves of an `OptName::Both`, and
    // `a_rule_option_with_both_spellings_hits_either_one` would detect nothing.
    let text = "[[row]]\nkey = [\"rm\"]\nsource = \"https://example.com\"\norder = \"permute\"\ndashdash = \"ends\"\nrest = \"path\"\n[[row.opt]]\nshort = \"r\"\n[[row.opt]]\nlong = \"recursive\"\n[[row.opt]]\nshort = \"f\"\n";
    match load(&[Source {
        origin: Origin::User,
        name: "t.toml",
        text,
    }]) {
        Ok(c) => c.loaded,
        Err(e) => panic!("load failed: {e:?}"),
    }
}

fn rm_operand(rules: &[Rule], operand: Word) -> Decision {
    let words = vec![word(b"--"), operand];
    let simple = Simple::with_first(word(b"rm"), words, Vec::new());
    let pipeline = Pipeline::with_first(simple, Vec::new());
    let script = Script::new(vec![AndOr::new(pipeline, Vec::new())]);
    decide(rm_only().catalog(), rules, StartDir::Project, script).decision()
}

fn block_rm(target: Vec<Part>) -> [Rule; 1] {
    let Some(pat) = Pat::new(target, PatKind::Exact) else {
        panic!("a target needs a part");
    };
    let Some(rule) = Rule::new(
        RuleId(0),
        Scope::Simple,
        vec![b"rm".to_vec()],
        Vec::new(),
        vec![pat],
        Outcome::Block,
    ) else {
        panic!("`rm` is a rule key");
    };
    [rule]
}

#[test]
fn a_tilde_behind_literal_bytes_does_not_make_a_home_path() {
    let tilde = Part::Opaque(Opaque::Tilde);
    let leading = Word::with_first(tilde.clone(), Vec::new());
    let behind = Word::with_first(Part::Lit(b"a".to_vec()), vec![tilde]);
    assert_eq!(rm_operand(&[], leading), Decision::Allow);
    assert_ne!(rm_operand(&[], behind), Decision::Allow);
}

#[test]
fn a_tilde_behind_empty_literals_is_still_the_home_directory() {
    let tilde = Part::Opaque(Opaque::Tilde);
    let rules = block_rm(vec![tilde.clone()]);
    let home = Word::with_first(Part::Lit(Vec::new()), vec![tilde.clone()]);
    let behind = Word::with_first(Part::Lit(b"a".to_vec()), vec![tilde]);
    assert_eq!(rm_operand(&rules, home), Decision::Block);
    assert_ne!(rm_operand(&rules, behind), Decision::Block);
    assert_eq!(rm_operand(&rules, word(b"x")), Decision::Allow);
}

#[test]
fn a_target_with_an_expansion_matches_every_word() {
    let variable = Part::Opaque(Opaque::Var(b"HOME".to_vec()));
    let open = block_rm(vec![variable, Part::Lit(b"/x".to_vec())]);
    let closed = block_rm(vec![Part::Lit(b"/x".to_vec())]);
    assert_eq!(rm_operand(&open, word(b"y")), Decision::Block);
    assert_eq!(rm_operand(&closed, word(b"y")), Decision::Allow);
}

#[test]
fn a_rule_option_with_both_spellings_hits_either_one() {
    let loaded = rm_only();
    let both = OptName::Both(
        ShortName::new(b'r').unwrap(),
        LongName::new(b"recursive".to_vec()).unwrap(),
    );
    let rules = [Rule::new(
        RuleId(0),
        Scope::Simple,
        vec![b"rm".to_vec()],
        vec![OptAlts::new(vec![both]).unwrap()],
        Vec::new(),
        Outcome::Block,
    )
    .unwrap()];
    let decision = |cmd: &str| {
        let script = shguard_syntax::parse(cmd.as_bytes()).unwrap();
        decide(loaded.catalog(), &rules, StartDir::Project, script).decision()
    };
    assert_eq!(decision("rm -r x"), Decision::Block);
    assert_eq!(decision("rm --recursive x"), Decision::Block);
    assert_eq!(decision("rm -f x"), Decision::Allow);
}

#[test]
fn the_parser_puts_a_tilde_only_at_the_start_of_a_word() {
    let parsed = |cmd: &str| match shguard_syntax::parse(cmd.as_bytes()) {
        Ok(script) => script,
        Err(e) => panic!("`{cmd}` is outside the subset: {e}"),
    };
    for cmd in ["echo ~", "echo ~/a", "echo ~/\"$V\"", "a; b && c | ~ ~/d"] {
        assert!(
            words(&parsed(cmd)).any(|w| w.parts().first() == Some(&Part::Opaque(Opaque::Tilde))),
            "`{cmd}` has a tilde"
        );
    }
    for cmd in [
        "echo ~",
        "echo ~/a",
        "echo ~/~",
        "echo a/~",
        "echo \"$V\"~",
        "echo \"$V\"/~",
        "a; b && c~ | ~ d/~",
    ] {
        assert!(tildes_only_lead_words(&parsed(cmd)), "`{cmd}`");
    }
    for cmd in ["echo \"~\"", "echo \\~", "echo a~"] {
        assert!(
            words(&parsed(cmd)).all(|w| !w.parts().contains(&Part::Opaque(Opaque::Tilde))),
            "`{cmd}` has no tilde"
        );
    }
}

const FRAGMENTS: &[&str] = &[
    "~",
    "/",
    "a",
    ".",
    "=",
    ":",
    "+",
    "\"\"",
    "''",
    "\"$V\"",
    "\"~\"",
    "\\~",
    " ",
    " ; ",
    " | ",
    " && ",
    " >/dev/null ",
];

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: Some(Box::new(FileFailurePersistence::WithSource(
            "proptest-regressions"
        ))),
        ..ProptestConfig::default()
    })]

    #[test]
    fn a_tilde_in_any_accepted_line_starts_its_word(
        fragments in prop::collection::vec(prop::sample::select(FRAGMENTS), 0..12)
    ) {
        let line = format!("echo {}", fragments.concat());
        let parsed = shguard_syntax::parse(line.as_bytes());
        prop_assume!(parsed.is_ok());
        if let Ok(script) = parsed {
            prop_assert!(tildes_only_lead_words(&script), "`{}`", line);
        }
    }
}
