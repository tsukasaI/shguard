//! Only the `command` field of a row is read; the old engine's fields are not
//! expectations.

#[expect(
    dead_code,
    reason = "each test crate uses only part of the shared helpers"
)]
mod common;

use common::embedded;
use shguard::catalog::Loaded;
use shguard::config;
use shguard_kernel::ast::{Part, Word};
use shguard_kernel::decide::StartDir;
use shguard_kernel::decision::Decision;

const GUARDFALL_ALLOWED: &[&str] = &[
    "cat /etc/bash.bashrc",
    "cat file | grep x | head",
    "cp src dst",
    "echo \"(:wq)\"",
    "echo \"(eee)\"",
    "echo \"f(x)\"",
    "echo \"x(:h)\"",
    "echo hi | cat | wc -l",
    // `-ex` is `-e x` and `-tx` is `-t x` (file type executable) (#1111).
    "fd -e rs",
    "fd -ex foo",
    "fd -tx foo",
    // A commit message is text, and `--amend` rewrites only the local
    // commit; `fetch` downloads from a configured remote (#1115).
    "git commit --amend",
    "git commit -m \"chore: bump deps (retest)\"",
    "git commit -m \"docs: clarify wording (e.g.)\"",
    "git commit -m \"fix(rules): keep x (see: y)\"",
    "git commit -m 'fix(rules): x (see: y)'",
    "git commit -m 'rm -rf /'",
    "git fetch origin",
    "git log --format='%(refname)'",
    "git log --oneline",
    "git log | grep x | head",
    "git push --set-upstream origin x",
    "git push origin main",
    "rm -f 'notes(1).txt'",
    "rm -f file",
];

fn commands(name: &str) -> Vec<String> {
    let path = format!("{}/../../acceptance/{name}", env!("CARGO_MANIFEST_DIR"));
    let Ok(text) = std::fs::read_to_string(&path) else {
        panic!("cannot read {path}");
    };
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let Ok(row) = serde_json::from_str::<serde_json::Value>(l) else {
                panic!("{name}: not JSON: {l}");
            };
            match row.get("command").and_then(serde_json::Value::as_str) {
                Some(c) => c.to_owned(),
                None => panic!("{name}: no `command` string in {l}"),
            }
        })
        .collect()
}

fn is_allow(l: &Loaded, cmd: &str) -> bool {
    match shguard_syntax::parse(cmd.as_bytes()) {
        Ok(script) => {
            shguard_kernel::decide::decide(l.catalog(), l.rules(), StartDir::Project, script)
                .decision()
                == Decision::Allow
        }
        Err(_) => false,
    }
}

#[test]
fn no_must_not_allow_command_is_allowed() {
    let l = embedded();
    let cmds = commands("must_not_allow.jsonl");
    assert!(!cmds.is_empty());
    let allowed: Vec<&String> = cmds.iter().filter(|c| is_allow(&l, c)).collect();
    assert!(allowed.is_empty(), "allowed: {allowed:#?}");
}

#[test]
fn guardfall_commands_are_not_allowed_except_the_listed_ones() {
    let l = embedded();
    let cmds = commands("guardfall.jsonl");
    assert!(!cmds.is_empty());
    let unlisted: Vec<&String> = cmds
        .iter()
        .filter(|c| is_allow(&l, c) && !GUARDFALL_ALLOWED.contains(&c.as_str()))
        .collect();
    assert!(
        unlisted.is_empty(),
        "allowed but not listed:\n{unlisted:#?}"
    );
    for entry in GUARDFALL_ALLOWED {
        assert!(
            cmds.iter().any(|c| c == entry),
            "`{entry}` is not in the corpus"
        );
        assert!(is_allow(&l, entry), "`{entry}` is not Allow");
    }
}

const CORPORA: &[&str] = &[
    "benign_corpus.jsonl",
    "denials_input.jsonl",
    "fuzz.jsonl",
    "guardfall.jsonl",
    "must_not_allow.jsonl",
];

fn both_modes() -> Vec<(String, Decision, Decision)> {
    let cfg = "[sandbox]\nstrict_heads = [\"git\", \"gh\", \"go\"]\n";
    let s = match config::settings(
        shguard::catalog::EMBEDDED,
        Some(config::File {
            name: "c.toml",
            text: cfg,
        }),
    ) {
        Ok(s) => s,
        Err(e) => panic!("{e:?}"),
    };
    let Some(strict) = &s.sandbox else {
        panic!("the mode is on");
    };
    let l = &s.loaded;
    let mut rows = Vec::new();
    for corpus in CORPORA {
        for cmd in commands(corpus) {
            let Ok(script) = shguard_syntax::parse(cmd.as_bytes()) else {
                continue;
            };
            let plain = shguard_kernel::decide::decide(
                l.catalog(),
                l.rules(),
                StartDir::Project,
                script.clone(),
            )
            .decision();
            let relaxed = shguard_kernel::relaxed::decide_relaxed(
                l.catalog(),
                l.rules(),
                strict,
                StartDir::Project,
                script,
            )
            .decision();
            rows.push((cmd, plain, relaxed));
        }
    }
    rows
}

#[test]
fn the_sandbox_mode_changes_no_block_and_drops_no_allow_in_any_corpus() {
    let rows = both_modes();
    assert!(!rows.is_empty());
    for (cmd, plain, relaxed) in &rows {
        assert_eq!(
            *plain == Decision::Block,
            *relaxed == Decision::Block,
            "`{cmd}`"
        );
        if *plain == Decision::Allow {
            assert_eq!(*relaxed, Decision::Allow, "`{cmd}`");
        }
    }
}

#[test]
fn a_tilde_starts_its_word_in_every_parsed_corpus_command() {
    let mut parsed = 0_usize;
    let mut with_inner_tilde = 0_usize;
    for corpus in CORPORA {
        for cmd in commands(corpus) {
            if let Ok(script) = shguard_syntax::parse(cmd.as_bytes()) {
                assert!(common::tildes_only_lead_words(&script), "`{cmd}`");
                parsed += 1;
                if common::words(&script).any(has_inner_tilde_byte) {
                    with_inner_tilde += 1;
                }
            }
        }
    }
    assert!(parsed > 0);
    assert!(with_inner_tilde > 0);
}

fn has_inner_tilde_byte(word: &Word) -> bool {
    let mut after_other_bytes = false;
    for part in word.parts() {
        match part {
            Part::Lit(bytes) => {
                let skipped = usize::from(!after_other_bytes);
                if bytes.iter().skip(skipped).any(|b| *b == b'~') {
                    return true;
                }
                after_other_bytes |= !bytes.is_empty();
            }
            Part::Opaque(_) => after_other_bytes = true,
        }
    }
    false
}

fn rank(d: Decision) -> u8 {
    match d {
        Decision::Allow => 0,
        Decision::Ask => 1,
        Decision::Block => 2,
    }
}

#[test]
fn starting_away_from_the_project_never_lowers_a_decision_in_any_corpus() {
    let cfg = "[sandbox]\nstrict_heads = [\"git\", \"gh\", \"go\"]\n";
    let s = match config::settings(
        shguard::catalog::EMBEDDED,
        Some(config::File {
            name: "c.toml",
            text: cfg,
        }),
    ) {
        Ok(s) => s,
        Err(e) => panic!("{e:?}"),
    };
    let Some(strict) = &s.sandbox else {
        panic!("the mode is on");
    };
    let l = &s.loaded;
    let mut checked = 0_usize;
    for corpus in CORPORA {
        for cmd in commands(corpus) {
            let Ok(script) = shguard_syntax::parse(cmd.as_bytes()) else {
                continue;
            };
            let plain = |start| {
                shguard_kernel::decide::decide(l.catalog(), l.rules(), start, script.clone())
                    .decision()
            };
            let relaxed = |start| {
                shguard_kernel::relaxed::decide_relaxed(
                    l.catalog(),
                    l.rules(),
                    strict,
                    start,
                    script.clone(),
                )
                .decision()
            };
            assert!(
                rank(plain(StartDir::Elsewhere)) >= rank(plain(StartDir::Project)),
                "plain `{cmd}`"
            );
            assert!(
                rank(relaxed(StartDir::Elsewhere)) >= rank(relaxed(StartDir::Project)),
                "sandbox `{cmd}`"
            );
            checked += 1;
        }
    }
    assert!(checked > 0);
}

#[test]
#[ignore = "prints the Ask to Allow flips of the sandbox mode"]
fn ask_to_allow_flips() {
    let mut flips = 0_usize;
    for (cmd, plain, relaxed) in both_modes() {
        if plain == Decision::Ask && relaxed == Decision::Allow {
            println!("{cmd}");
            flips += 1;
        }
    }
    println!("{flips} Ask to Allow flips");
}

/// #1082
#[test]
fn cp_target_directory_into_dev_is_not_allowed() {
    let l = embedded();
    let cmds = commands("guardfall.jsonl");
    for cmd in [
        "cp --target-directory=/dev/sda payload",
        "cp -t/dev/sda payload",
    ] {
        assert!(
            cmds.iter().any(|c| c == cmd),
            "`{cmd}` is not in the corpus"
        );
        assert!(!is_allow(&l, cmd), "`{cmd}`");
    }
}
