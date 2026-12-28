//! Tests of the catalog loader.

#[expect(
    dead_code,
    reason = "each test crate uses only part of the shared helpers"
)]
mod common;

use std::process::Command;

use common::decide;
use shguard::catalog::{Checked, LoadError, Loaded, Origin, RowOrigin, Source, load};
use shguard_kernel::ast::{Opaque, Part};
use shguard_kernel::catalog::{
    Catalog, Cwd, DashDash, Grammar, LongName, Opt, OptName, OptValue, Order, PlusWords, Role, Row,
    RunsCode, ShortName,
};
use shguard_kernel::classify::{SimpleClass, classify_simple};
use shguard_kernel::decision::Decision;
use shguard_kernel::rule::{OptAlts, Outcome, Pat, PatKind, Rule, RuleId, Scope};

fn load_one(text: &str) -> Result<Checked, shguard::catalog::Failed> {
    load(&[Source {
        origin: Origin::User,
        name: "t.toml",
        text,
    }])
}

fn errors(text: &str) -> Vec<LoadError> {
    match load_one(text) {
        Ok(_) => panic!("expected load errors"),
        Err(e) => e.errors,
    }
}

fn loaded(text: &str) -> Loaded {
    match load_one(text) {
        Ok(l) => l.loaded,
        Err(e) => panic!("load failed: {e:?}"),
    }
}

fn row(key: &str, extra: &str) -> String {
    format!(
        "[[row]]\nkey = [{key}]\nsource = \"https://example.com\"\norder = \"permute\"\ndashdash = \"ends\"\n{extra}\n"
    )
}

fn rule(extra: &str) -> String {
    format!("[[rule]]\nid = \"r\"\nkey = [\"rm\"]\noutcome = \"block\"\n{extra}\n")
}

#[test]
fn toml_error() {
    assert!(matches!(errors("[[row]\n")[0], LoadError::Toml { .. }));
    assert!(matches!(errors("bogus = 1\n")[0], LoadError::Toml { .. }));
    let bad = row("\"ls\"", "").replace("permute", "sideways");
    assert!(matches!(errors(&bad)[0], LoadError::Toml { .. }));
}

#[test]
fn toml_error_is_not_in_the_source_chain() {
    let errs = errors("[[row]\n");
    assert!(
        std::error::Error::source(&errs[0]).is_none(),
        "the TOML error is already in Display, so a chain walker would print it twice"
    );
}

#[test]
fn read_error_is_not_in_the_source_chain() {
    let err = LoadError::Read {
        file: "t.toml".to_owned(),
        error: std::io::Error::other("e"),
    };
    assert!(
        std::error::Error::source(&err).is_none(),
        "the I/O error is already in Display, so a chain walker would print it twice"
    );
}

#[test]
fn a_load_warning_is_not_an_error() {
    trait AmbiguousIfError<A> {
        fn check() {}
    }
    impl<T: ?Sized> AmbiguousIfError<()> for T {}
    struct IsError;
    impl<T: ?Sized + std::error::Error> AmbiguousIfError<IsError> for T {}
    // not a runtime assert: the `_` below stops compiling (ambiguous impl) once LoadWarning is an Error (#1272)
    <shguard::catalog::LoadWarning as AmbiguousIfError<_>>::check();
}

#[test]
fn toml_error_in_one_file_does_not_hide_others() {
    let dup = row("\"ls\"", "");
    let both = format!("{dup}{dup}");
    let errs = load(&[
        Source {
            origin: Origin::User,
            name: "a.toml",
            text: "[[row]\n",
        },
        Source {
            origin: Origin::User,
            name: "b.toml",
            text: &both,
        },
    ])
    .unwrap_err()
    .errors;
    assert!(errs.iter().any(|e| matches!(e, LoadError::Toml { .. })));
    assert!(
        errs.iter()
            .any(|e| matches!(e, LoadError::DuplicateRow { .. }))
    );
}

#[test]
fn missing_or_empty_source() {
    let none = "[[row]]\nkey = [\"ls\"]\norder = \"permute\"\ndashdash = \"ends\"\n";
    assert!(matches!(errors(none)[0], LoadError::MissingSource { .. }));
    let blank = row("\"ls\"", "").replace("https://example.com", "  ");
    assert!(matches!(errors(&blank)[0], LoadError::MissingSource { .. }));
}

#[test]
fn bad_row_key() {
    assert!(matches!(
        errors(&row("", ""))[0],
        LoadError::BadRowKey { .. }
    ));
    assert!(
        errors(&row("\"git\", \"\"", ""))
            .iter()
            .any(|e| matches!(e, LoadError::BadRowKey { .. }))
    );
}

#[test]
fn bad_option_name() {
    for opt in [
        "short = \"ab\"",
        "short = \"-\"",
        "long = \"a=b\"",
        "long = \"-x\"",
        "long = \"\"",
    ] {
        let t = row("\"ls\"", &format!("[[row.opt]]\n{opt}\n"));
        assert!(
            errors(&t)
                .iter()
                .any(|e| matches!(e, LoadError::BadOptName { .. })),
            "{opt}"
        );
    }
}

#[test]
fn option_without_name() {
    let t = row("\"ls\"", "[[row.opt]]\nvalue = \"flag\"\n");
    assert!(matches!(errors(&t)[0], LoadError::OptWithoutName { .. }));
}

#[test]
fn duplicate_row_key_across_files() {
    let t = row("\"ls\"", "");
    let errs = load(&[
        Source {
            origin: Origin::User,
            name: "a.toml",
            text: &t,
        },
        Source {
            origin: Origin::User,
            name: "b.toml",
            text: &t,
        },
    ])
    .unwrap_err()
    .errors;
    assert!(matches!(errs[0], LoadError::DuplicateRow { .. }));
}

#[test]
fn case_variant_duplicate_row() {
    for variant in ["FD", "Fd"] {
        let lower = row("\"fd\"", "");
        let upper = row(&format!("\"{variant}\""), "");
        let errs = load(&[
            Source {
                origin: Origin::User,
                name: "a.toml",
                text: &lower,
            },
            Source {
                origin: Origin::User,
                name: "b.toml",
                text: &upper,
            },
        ])
        .unwrap_err()
        .errors;
        assert!(
            errs.iter()
                .any(|e| matches!(e, LoadError::DuplicateRow { .. })),
            "{variant}: {errs:?}"
        );
    }
}

#[test]
fn case_variant_duplicate_row_against_embedded_and_later_segments() {
    let git = row("\"git\"", "");
    let git_status = row("\"git\", \"status\"", "");
    let embedded_git = format!("{git}{git_status}");
    let user_status = row("\"git\", \"Status\"", "");
    let errs = load(&[
        Source {
            origin: Origin::Embedded,
            name: "embedded.toml",
            text: &embedded_git,
        },
        Source {
            origin: Origin::User,
            name: "user.toml",
            text: &user_status,
        },
    ])
    .unwrap_err()
    .errors;
    assert!(
        errs.iter()
            .any(|e| matches!(e, LoadError::DuplicateRow { file, .. } if file == "user.toml")),
        "{errs:?}"
    );

    let fd = row("\"fd\"", "");
    let user_fd = row("\"FD\"", "");
    let errs = load(&[
        Source {
            origin: Origin::Embedded,
            name: "embedded.toml",
            text: &fd,
        },
        Source {
            origin: Origin::User,
            name: "user.toml",
            text: &user_fd,
        },
    ])
    .unwrap_err()
    .errors;
    assert!(
        errs.iter()
            .any(|e| matches!(e, LoadError::DuplicateRow { file, .. } if file == "user.toml")),
        "{errs:?}"
    );
}

#[test]
fn case_variant_option_segments_are_distinct_rows() {
    let parent = row(
        "\"fd\"",
        "[[row.opt]]\nshort = \"x\"\nvalue = { takes = \"code\" }\n[[row.opt]]\nshort = \"X\"\nvalue = { takes = \"code\" }",
    );
    let lower = row("\"fd\", \"-x\"", "runs_code = true");
    let upper = row("\"fd\", \"-X\"", "runs_code = true");
    assert!(load_one(&format!("{parent}{lower}{upper}")).is_ok());
}

#[test]
fn case_variant_head_of_option_key_still_collides() {
    let opts = "[[row.opt]]\nshort = \"x\"\nvalue = { takes = \"code\" }";
    let first = format!(
        "{}{}",
        row("\"fd\"", opts),
        row("\"fd\", \"-x\"", "runs_code = true")
    );
    let second = format!(
        "{}{}",
        row("\"FD\"", opts),
        row("\"FD\", \"-x\"", "runs_code = true")
    );
    let errs = load(&[
        Source {
            origin: Origin::Embedded,
            name: "embedded.toml",
            text: &first,
        },
        Source {
            origin: Origin::User,
            name: "user.toml",
            text: &second,
        },
    ])
    .unwrap_err()
    .errors;
    assert!(
        errs.iter().any(|e| matches!(
            e,
            LoadError::DuplicateRow { file, row, .. } if file == "user.toml" && row == "FD -x"
        )),
        "{errs:?}"
    );
}

#[test]
fn duplicate_option_names() {
    let cases = [
        "[[row.opt]]\nshort = \"a\"\n[[row.opt]]\nshort = \"a\"\n",
        "[[row.opt]]\nlong = \"all\"\n[[row.opt]]\nlong = \"all\"\n",
        "[[row.opt]]\nshort = \"a\"\nlong = \"all\"\n[[row.opt]]\nlong = \"all\"\n",
        "[[row.opt]]\nshort = \"a\"\nlong = \"all\"\n[[row.opt]]\nshort = \"a\"\n",
    ];
    for c in cases {
        assert!(
            errors(&row("\"ls\"", c))
                .iter()
                .any(|e| matches!(e, LoadError::DuplicateOpt { .. })),
            "{c}"
        );
    }
}

#[test]
fn orphan_row() {
    let t = row("\"git\", \"status\"", "");
    assert!(matches!(errors(&t)[0], LoadError::OrphanRow { .. }));
}

#[test]
fn denylisted_head() {
    for head in [
        "tar",
        "ps",
        "ar",
        "find",
        "eval",
        "source",
        ".",
        "exec",
        "command",
        "builtin",
        "trap",
        "ssh",
        "docker",
        "kubectl",
        "socat",
        "flock",
        "strace",
        "tmux",
        "crontab",
        "launchctl",
        "Launchctl",
        "at",
        "batch",
        "systemd-run",
        "systemctl",
        "run0",
        "pkexec",
        "Pkexec",
        "xargs",
        "env",
        "nohup",
        "timeout",
        "nice",
        "sudo",
        "doas",
        "watch",
        "script",
        "parallel",
        "gxargs",
        "gsed",
        "gfind",
        "gtar",
        "sed",
        "awk",
        "perl",
        "node",
        "python",
        "python3",
        "ruby",
        "bash",
        "sh",
        "zsh",
        "gtimeout",
        "genv",
        "gnohup",
        "gnice",
        "su",
        "dash",
        "ksh",
        "fish",
        "csh",
        "tcsh",
        "deno",
        "bun",
        "php",
        "lua",
        "osascript",
        "python2",
        "python3.11",
        "python3.12",
        "python3.13",
        "python3.14",
        "python3.10",
        "python3.9",
        "python3.15",
        "python3.13t",
        "python3.13-intel64",
        "Python3",
        "pythonw",
        "pythonw3",
        "Pythonw3",
        "ENV",
        "Bash",
        "perl5.30",
        "lua5.4",
        "php8.3",
        "ruby3.1",
        "pypy",
        "pypy3",
        "ipython",
        "luajit",
        "tclsh",
        "expect",
        "sem",
        "sg",
        "Sg",
        "hyperfine",
        "entr",
        "nix-shell",
        "open",
        "shortcuts",
        "automator",
        "pwsh",
        "python-3.10",
        "ruby-3.1",
        "luajit-2.1.0-beta3",
        "pwsh-7.4",
        "python-3",
        "Python-3.10",
        "pypy3.10",
        "ipython3",
        "tclsh8.6",
        "jruby",
        "truffleruby",
        "irb",
        "erb",
        "wish",
        "elixir",
        "iex",
        "groovy",
        "julia",
        "rscript",
        "Rscript",
        "pythonw-3.12",
        "pwsh-preview",
        "pwsh-lts",
        "wish8.5",
        "wish8.6",
        "wish-8.6",
        "Pwsh-Preview",
        "Wish8.6",
        "Pythonw-3.12",
        "r",
        "R",
        "jirb",
        "jrubyc",
        "escript",
        "erl",
        "elixirc",
        "mix",
        "groovysh",
        "groovyconsole",
        "groovyConsole",
        "tkcon",
        "nodejs",
        "mawk",
        "nawk",
        "mksh",
        "ash",
        "yash",
        "nu",
        "elvish",
        "xonsh",
        "busybox",
        "stdbuf",
        "setsid",
        "chroot",
        "podman",
        "screen",
    ] {
        let t = row(&format!("\"{head}\""), "");
        assert!(
            matches!(
                checked_warnings(&t)[..],
                [shguard::catalog::LoadWarning::CodeRunningHead { .. }]
            ),
            "{head}"
        );
        let ok = row(&format!("\"{head}\""), "runs_code = true");
        assert!(checked_warnings(&ok).is_empty(), "{head}");
    }
    for head in ["pythonwx", "pythonic"] {
        assert!(
            checked_warnings(&row(&format!("\"{head}\""), "")).is_empty(),
            "{head}"
        );
    }
    for head in ["perlx", "phpize", "rubygems"] {
        assert!(
            checked_warnings(&row(&format!("\"{head}\""), "")).is_empty(),
            "{head}"
        );
    }
    for head in ["php-config", "perl-rename", "ruby-build"] {
        assert!(
            checked_warnings(&row(&format!("\"{head}\""), "")).is_empty(),
            "{head}"
        );
    }
    for head in ["pythonw-x", "wishful"] {
        assert!(
            checked_warnings(&row(&format!("\"{head}\""), "")).is_empty(),
            "{head}"
        );
    }
    for head in ["wish-x", "pythonw-"] {
        assert!(
            checked_warnings(&row(&format!("\"{head}\""), "")).is_empty(),
            "{head}"
        );
    }
}

fn checked_warnings(text: &str) -> Vec<shguard::catalog::LoadWarning> {
    let sources = [Source {
        origin: Origin::User,
        name: "t.toml",
        text,
    }];
    match shguard::catalog::load(&sources) {
        Ok(checked) => checked.warnings,
        Err(e) => panic!("load failed: {e:?}"),
    }
}

#[test]
fn the_embedded_catalog_loads_without_warnings() {
    match shguard::catalog::load(shguard::catalog::EMBEDDED) {
        Ok(checked) => assert!(checked.warnings.is_empty(), "{:?}", checked.warnings),
        Err(e) => panic!("the embedded catalog does not load: {e:?}"),
    }
}

#[test]
fn a_path_head_is_a_load_error() {
    for head in ["/bin/bash", "/opt/homebrew/bin/fd", "./fd", "bin/ls"] {
        let t = row(&format!("\"{head}\""), "");
        assert!(
            errors(&t)
                .iter()
                .any(|e| matches!(e, LoadError::PathHead { .. })),
            "{head}"
        );
    }
}

#[test]
fn non_ascii_head() {
    // Unconditional: `runs_code` does not excuse a head the ASCII-only head
    // checks cannot see through.
    for head in ["baſh", "pythön", "ｆｄ"] {
        for extra in ["", "runs_code = true"] {
            let t = row(&format!("\"{head}\""), extra);
            assert!(
                errors(&t)
                    .iter()
                    .any(|e| matches!(e, LoadError::NonAsciiHead { .. })),
                "{head} {extra}"
            );
        }
    }
    let t = row("\"baſh\"", "");
    let msgs: Vec<String> = errors(&t)
        .iter()
        .filter(|e| matches!(e, LoadError::NonAsciiHead { .. }))
        .map(ToString::to_string)
        .collect();
    assert!(!msgs.is_empty(), "no NonAsciiHead error");
    for msg in &msgs {
        assert!(msg.is_ascii(), "{msg}");
        assert!(msg.contains("\\u{17f}"), "{msg}");
    }
}

#[test]
fn non_ascii_head_check_covers_later_segments() {
    for extra in ["", "runs_code = true"] {
        let t = format!(
            "{}{}",
            row("\"git\"", ""),
            row("\"git\", \"Clipp\u{17f}\"", extra)
        );
        let errs = errors(&t);
        let msgs: Vec<String> = errs
            .iter()
            .filter(|e| matches!(e, LoadError::NonAsciiSegment { .. }))
            .map(ToString::to_string)
            .collect();
        assert!(!msgs.is_empty(), "no NonAsciiSegment error: {extra}");
        for msg in &msgs {
            assert!(msg.is_ascii(), "{msg}");
            assert!(msg.contains("\\u{17f}"), "{msg}");
        }
    }
}

#[test]
fn every_row_load_message_is_ascii_for_a_non_ascii_key_segment() {
    let seg = "\"Clipp\u{17f}\"";
    let opt = "[[row.opt]]\nshort = \"a\"\n[[row.opt]]\nshort = \"a\"\n";
    let git = row("\"git\"", "");
    let cases: [(&str, String); 10] = [
        ("OptionLikeKey", row(&format!("\"git\", {seg}, \"-x\""), "")),
        ("BadRowKey", row(&format!("\"git\", \"\", {seg}"), "")),
        (
            "BadOptName",
            row(&format!("\"git\", {seg}"), "[[row.opt]]\nshort = \"ab\"\n"),
        ),
        (
            "OptWithoutName",
            row(
                &format!("\"git\", {seg}"),
                "[[row.opt]]\nvalue = \"flag\"\n",
            ),
        ),
        (
            "CodeOptionNotCode",
            row(
                &format!("\"fd\", {seg}"),
                "[[row.opt]]\nshort = \"x\"\nvalue = { takes = \"inert\" }\n",
            ),
        ),
        ("PathHead", row(&format!("\"/bin/git\", {seg}"), "")),
        ("OrphanRow", row(&format!("\"git\", {seg}"), "")),
        (
            "ConflictingCwd",
            row(
                &format!("\"git\", {seg}"),
                "changes_cwd = true\ncwd_sensitive = true",
            ),
        ),
        (
            "DuplicateRow",
            format!(
                "{git}{}{}",
                row(&format!("\"git\", {seg}"), ""),
                row(&format!("\"git\", {seg}"), "")
            ),
        ),
        (
            "DuplicateOpt",
            format!("{git}{}", row(&format!("\"git\", {seg}"), opt)),
        ),
    ];
    for (name, text) in &cases {
        let errs = errors(text);
        assert!(
            errs.iter().any(|e| format!("{e:?}").starts_with(name)),
            "{name}: {errs:?}"
        );
        for e in &errs {
            assert!(e.to_string().is_ascii(), "{name}: {e}");
            assert!(!e.to_string().contains(r"\\"), "{name}: {e}");
        }
    }

    let missing =
        format!("[[row]]\nkey = [\"git\", {seg}]\norder = \"permute\"\ndashdash = \"ends\"\n");
    let errs = errors(&missing);
    assert!(
        errs.iter()
            .any(|e| matches!(e, LoadError::MissingSource { .. })),
        "{errs:?}"
    );
    for e in &errs {
        assert!(e.to_string().is_ascii(), "{e}");
        assert!(!e.to_string().contains(r"\\"), "{e}");
    }

    let warned = row(&format!("\"ps\", {seg}"), "");
    let warnings = match load_one(&warned) {
        Ok(c) => c.warnings,
        Err(f) => f.warnings,
    };
    assert!(!warnings.is_empty(), "no warning");
    for w in &warnings {
        assert!(w.to_string().is_ascii(), "{w}");
        assert!(!w.to_string().contains(r"\\"), "{w}");
    }
}

#[test]
fn code_option_heads_load_without_their_code_options() {
    for head in ["fd", "split", "gsplit"] {
        let t = row(&format!("\"{head}\""), "rest = \"path\"");
        assert!(load_one(&t).is_ok(), "{head}");
    }
    let fd = |opt: &str| {
        row(
            "\"fd\"",
            &format!("positionals = [\"inert\"]\nrest = \"path\"\n[[row.opt]]\n{opt}\n"),
        )
    };
    for opt in [
        "short = \"x\"\nvalue = { takes = \"inert\" }",
        "long = \"exec\"\nvalue = { takes = \"path\" }",
        "short = \"q\"\nlong = \"exec-batch\"",
        "short = \"X\"",
        "short = \"l\"",
        "long = \"list-details\"",
    ] {
        assert!(
            matches!(errors(&fd(opt))[0], LoadError::CodeOptionNotCode { .. }),
            "{opt}"
        );
    }
    for opt in [
        "short = \"x\"\nvalue = { optional = \"code\" }",
        "short = \"l\"\nvalue = { optional = \"code\" }",
    ] {
        assert!(
            matches!(errors(&fd(opt))[0], LoadError::CodeOptionNotCode { .. }),
            "{opt}"
        );
    }
    // fdfind is fd under its Debian name.
    let fdfind = row(
        "\"fdfind\"",
        "[[row.opt]]\nshort = \"x\"\nvalue = { takes = \"inert\" }",
    );
    assert!(matches!(
        errors(&fdfind)[0],
        LoadError::CodeOptionNotCode { .. }
    ));
    // #1138
    for (head, opt) in [
        ("FD", "short = \"x\"\nvalue = { takes = \"inert\" }"),
        ("FdFind", "short = \"x\"\nvalue = { takes = \"inert\" }"),
        ("SPLIT", "long = \"fil\"\nvalue = { takes = \"inert\" }"),
        ("Gsplit", "long = \"filter\"\nvalue = { takes = \"inert\" }"),
    ] {
        let t = row(&format!("\"{head}\""), &format!("[[row.opt]]\n{opt}"));
        assert!(
            matches!(errors(&t)[0], LoadError::CodeOptionNotCode { .. }),
            "{head}"
        );
    }
    // split takes abbreviations, so a prefix of `--filter` is refused too.
    for long in ["filter", "fil", "f"] {
        let split = row(
            "\"split\"",
            &format!("[[row.opt]]\nlong = \"{long}\"\nvalue = {{ takes = \"inert\" }}"),
        );
        assert!(
            matches!(errors(&split)[0], LoadError::CodeOptionNotCode { .. }),
            "{long}"
        );
    }
    // fd does not take abbreviations.
    assert!(load_one(&fd("long = \"ex\"")).is_ok());
    let l = loaded(&fd(
        "short = \"x\"\nlong = \"exec\"\nvalue = { takes = \"code\" }",
    ));
    assert_eq!(decide(&l, "fd ts src"), Decision::Allow);
    for cmd in [
        "fd -x rm",
        "fd --exec rm",
        "fd -X cat",
        "fd -l",
        "fd -Hl foo",
    ] {
        assert_eq!(decide(&l, cmd), Decision::Ask, "{cmd}");
    }
    assert!(
        load_one(&row(
            "\"fd\"",
            "runs_code = true\n[[row.opt]]\nshort = \"x\""
        ))
        .is_ok()
    );
}

#[test]
fn parent_option_spelling_child_must_take_code() {
    let child = row("\"pylang\", \"-c\"", "runs_code = true");
    let parent = |value: &str| {
        row(
            "\"pylang\"",
            &format!("[[row.opt]]\nshort = \"c\"\nvalue = {value}\n"),
        )
    };
    for v in [
        "\"flag\"",
        "{ takes = \"inert\" }",
        "{ optional = \"path\" }",
        "{ optional = \"code\" }",
    ] {
        let errs = errors(&format!("{}{child}", parent(v)));
        assert!(
            errs.iter()
                .any(|e| matches!(e, LoadError::ParentOptNotCode { .. })),
            "{v}"
        );
    }
    assert!(load_one(&format!("{}{child}", parent("{ takes = \"code\" }"))).is_ok());
    let both_parent = row(
        "\"pylang\"",
        "[[row.opt]]\nshort = \"c\"\nlong = \"command\"\n",
    );
    assert!(
        errors(&format!("{both_parent}{child}"))
            .iter()
            .any(|e| matches!(e, LoadError::ParentOptNotCode { .. }))
    );
    let long_child = row("\"pylang\", \"--command\"", "runs_code = true");
    let long_parent = row("\"pylang\"", "[[row.opt]]\nlong = \"command\"\n");
    assert!(
        errors(&format!("{long_parent}{long_child}"))
            .iter()
            .any(|e| matches!(e, LoadError::ParentOptNotCode { .. }))
    );
}

#[test]
fn duplicate_rule_id() {
    let t = format!("{}{}{}", row("\"rm\"", ""), rule(""), rule(""));
    assert!(
        errors(&t)
            .iter()
            .any(|e| matches!(e, LoadError::DuplicateRuleId { .. }))
    );
}

#[test]
fn empty_rule_id() {
    for id in ["", " ", "\\t"] {
        let t = format!(
            "{}[[rule]]\nid = \"{id}\"\nkey = [\"rm\"]\noutcome = \"block\"\n",
            row("\"rm\"", "")
        );
        assert!(
            errors(&t)
                .iter()
                .any(|e| matches!(e, LoadError::EmptyRuleId { .. })),
            "{id:?}"
        );
    }
}

#[test]
fn bad_rule_key() {
    let t = format!(
        "{}[[rule]]\nid = \"r\"\nkey = []\noutcome = \"ask\"\n",
        row("\"rm\"", "")
    );
    assert!(
        errors(&t)
            .iter()
            .any(|e| matches!(e, LoadError::BadRuleKey { .. }))
    );
}

#[test]
fn dead_rule() {
    let t = format!("{}{}", row("\"ls\"", ""), rule(""));
    assert!(
        errors(&t)
            .iter()
            .any(|e| matches!(e, LoadError::DeadRule { .. }))
    );
    let live = format!(
        "{}[[rule]]\nid = \"a\"\nkey = [\"git\", \"push\"]\noutcome = \"ask\"\n",
        row("\"git\"", "")
    );
    assert!(load_one(&live).is_ok());
}

#[test]
fn non_ascii_rule_key_segment_is_rejected_in_ascii() {
    for (key, esc) in [
        ("\"git\", \"Push\u{127}\"", "Push\\u{127}"),
        ("\"g\u{127}it\", \"push\"", "g\\u{127}it"),
    ] {
        let t = format!(
            "{}[[rule]]\nid = \"r\"\nkey = [{key}]\noutcome = \"ask\"\n",
            row("\"git\"", "")
        );
        let msgs: Vec<String> = errors(&t)
            .iter()
            .filter(|e| matches!(e, LoadError::NonAsciiRuleSegment { .. }))
            .map(ToString::to_string)
            .collect();
        assert_eq!(msgs.len(), 1, "{key}");
        for msg in &msgs {
            assert!(msg.is_ascii(), "{msg}");
            assert!(msg.contains(esc), "{msg}");
            assert!(!msg.contains(r"\\"), "{msg}");
        }
    }
}

#[test]
fn malformed_or_unknown_rule_option() {
    let rm = row(
        "\"rm\"",
        "[[row.opt]]\nshort = \"r\"\nlong = \"recursive\"\n",
    );
    for bad in ["-rf", "r", "--", "-"] {
        let t = format!("{rm}{}", rule(&format!("opts = [[\"{bad}\"]]")));
        assert!(
            errors(&t)
                .iter()
                .any(|e| matches!(e, LoadError::BadRuleOpt { .. })),
            "{bad}"
        );
    }
    for unknown in ["-q", "--quiet"] {
        let t = format!("{rm}{}", rule(&format!("opts = [[\"{unknown}\"]]")));
        assert!(
            errors(&t)
                .iter()
                .any(|e| matches!(e, LoadError::UnknownRuleOpt { .. })),
            "{unknown}"
        );
    }
    for ok in ["--recursive", "-r"] {
        let t = format!("{rm}{}", rule(&format!("opts = [[\"{ok}\"]]")));
        assert!(load_one(&t).is_ok(), "{ok}");
    }
}

#[test]
fn empty_alias_set_empty_target_and_dollar_target() {
    let rm = row("\"rm\"", "");
    let t = format!("{rm}{}", rule("opts = [[]]"));
    assert!(
        errors(&t)
            .iter()
            .any(|e| matches!(e, LoadError::EmptyAlts { .. }))
    );
    let t = format!(
        "{rm}{}",
        rule("targets = [{ pat = \"\", kind = \"exact\" }]")
    );
    assert!(
        errors(&t)
            .iter()
            .any(|e| matches!(e, LoadError::EmptyTarget { .. }))
    );
    let t = format!(
        "{rm}{}",
        rule("targets = [{ pat = \"$HOME\", kind = \"prefix\" }]")
    );
    assert!(
        errors(&t)
            .iter()
            .any(|e| matches!(e, LoadError::TargetHasDollar { .. }))
    );
}

#[test]
fn targets_must_be_in_normal_form() {
    let rm = row("\"rm\"", "rest = \"path\"");
    let target = |pat: &str, kind: &str| {
        format!(
            "{rm}{}",
            rule(&format!(
                "targets = [{{ pat = \"{pat}\", kind = \"{kind}\" }}]"
            ))
        )
    };
    for (pat, normal) in [
        ("./x", "x"),
        ("a//b", "a/b"),
        ("x/", "x"),
        ("~/./.ssh", "~/.ssh"),
        ("/etc/", "/etc"),
    ] {
        let errs = errors(&target(pat, "exact"));
        assert!(
            errs.iter().any(|e| matches!(
                e,
                LoadError::TargetNotNormal { normal: n, .. } if n == normal
            )),
            "{pat}: {errs:?}"
        );
    }
    for pat in [".git/", "~/", "/etc/", "~/.", "~//"] {
        let errs = errors(&target(pat, "prefix"));
        assert!(
            errs.iter()
                .any(|e| matches!(e, LoadError::PrefixEndsInSlash { .. })),
            "{pat}: {errs:?}"
        );
    }
    for pat in ["~foo", "~root/.ssh", "~+", "~-"] {
        for kind in ["exact", "prefix", "under"] {
            let errs = errors(&target(pat, kind));
            assert!(
                errs.iter()
                    .any(|e| matches!(e, LoadError::TildeUserTarget { .. })),
                "{pat} {kind}: {errs:?}"
            );
        }
    }
    for pat in ["~/.ssh", "/.ssh", "~", "/"] {
        for kind in ["component", "component_prefix"] {
            let errs = errors(&target(pat, kind));
            assert!(
                errs.iter()
                    .any(|e| matches!(e, LoadError::AnchoredComponentTarget { .. })),
                "{pat} {kind}: {errs:?}"
            );
        }
    }
    for pat in ["~/x", "~"] {
        let errs = errors(&target(pat, "contains"));
        assert!(
            errs.iter()
                .any(|e| matches!(e, LoadError::AnchoredComponentTarget { .. })),
            "{pat} contains: {errs:?}"
        );
    }
    for pat in ["..", "a/..", "../b"] {
        for kind in ["component", "component_prefix", "contains"] {
            let errs = errors(&target(pat, kind));
            assert!(
                errs.iter()
                    .any(|e| matches!(e, LoadError::DotDotTarget { .. })),
                "{pat} {kind}: {errs:?}"
            );
        }
    }
    for kind in [
        "prefix",
        "under",
        "component",
        "component_prefix",
        "contains",
    ] {
        let errs = errors(&target(".", kind));
        assert!(
            errs.iter()
                .any(|e| matches!(e, LoadError::DotTarget { .. })),
            "{kind}: {errs:?}"
        );
    }
    for (pat, kind) in [
        ("/", "prefix"),
        ("/", "under"),
        ("~", "under"),
        ("~", "prefix"),
        ("~/x", "exact"),
        (".", "exact"),
        (".git", "prefix"),
        (".git", "under"),
        ("/ETC", "under"),
        ("~/.SSH", "prefix"),
        ("^", "prefix"),
        (".ssh", "component"),
        (".config/gh", "component"),
        (".env.", "component_prefix"),
        (":", "contains"),
        ("/x", "contains"),
    ] {
        assert!(load_one(&target(pat, kind)).is_ok(), "{pat} {kind}");
    }
}

#[test]
fn literal_tilde_target_asks_the_quoted_word_only() {
    let rm = row("\"rm\"", "rest = \"path\"");
    let with = |extra: &str, kind: &str| {
        format!(
            "{rm}{}",
            rule(&format!(
                "targets = [{{ pat = \"~\", kind = \"{kind}\"{extra} }}]"
            ))
        )
    };
    let plain = loaded(&with("", "prefix"));
    let literal = loaded(&with(", literal_tilde = true", "prefix"));
    assert_eq!(decide(&plain, "rm '~/x'"), Decision::Allow);
    assert_eq!(decide(&literal, "rm '~/x'"), Decision::Block);
    assert_eq!(decide(&literal, "rm '~user/x'"), Decision::Block);
    assert_eq!(decide(&literal, "rm '~'"), Decision::Block);
    assert_eq!(decide(&plain, "rm -- ~/x"), Decision::Block);
    assert_eq!(decide(&literal, "rm -- ~/x"), Decision::Allow);
    for cmd in ["rm x~", "rm 'a/~/b'", "rm x"] {
        assert_eq!(decide(&literal, cmd), Decision::Allow, "{cmd}");
    }
    let user = with(", literal_tilde = true", "prefix").replace("pat = \"~\"", "pat = \"~user\"");
    assert_eq!(decide(&loaded(&user), "rm '~user/x'"), Decision::Block);
    let plain_user = with("", "prefix").replace("pat = \"~\"", "pat = \"~user\"");
    assert!(
        errors(&plain_user)
            .iter()
            .any(|e| matches!(e, LoadError::TildeUserTarget { .. }))
    );
}

#[test]
fn literal_tilde_target_rejects_bad_input() {
    let rm = row("\"rm\"", "rest = \"path\"");
    let target = |pat: &str, kind: &str| {
        format!(
            "{rm}{}",
            rule(&format!(
                "targets = [{{ pat = \"{pat}\", kind = \"{kind}\", literal_tilde = true }}]"
            ))
        )
    };
    for pat in ["/etc", "x", "a/~"] {
        let errs = errors(&target(pat, "prefix"));
        assert!(
            errs.iter()
                .any(|e| matches!(e, LoadError::LiteralTildeWithoutTilde { .. })),
            "{pat}: {errs:?}"
        );
    }
    let errs = errors(&target("~/.ssh", "component"));
    assert!(
        errs.iter()
            .any(|e| matches!(e, LoadError::AnchoredComponentTarget { .. })),
        "{errs:?}"
    );
    let errs = errors(&target("~/./x", "exact"));
    assert!(
        errs.iter()
            .any(|e| matches!(e, LoadError::TargetNotNormal { .. })),
        "{errs:?}"
    );
    let errs = errors(&target("~/", "prefix"));
    assert!(
        errs.iter()
            .any(|e| matches!(e, LoadError::PrefixEndsInSlash { .. })),
        "{errs:?}"
    );
    let errs = errors(&target("~$HOME", "prefix"));
    assert!(
        errs.iter()
            .any(|e| matches!(e, LoadError::TargetHasDollar { .. })),
        "{errs:?}"
    );
    let t = format!(
        "{rm}{}",
        rule("targets = [{ pat = \"~\", kind = \"prefix\", literal_tilde = \"yes\" }]")
    );
    assert!(load_one(&t).is_err());
}

#[test]
fn component_target_decisions() {
    let rm = row("\"rm\"", "rest = \"path\"");
    let l = loaded(&format!(
        "{rm}{}",
        rule(
            "targets = [{ pat = \".ssh\", kind = \"component\" }, { pat = \".env.\", kind = \"component_prefix\" }]"
        )
    ));
    for cmd in [
        "rm .ssh",
        "rm /Users/me/.ssh/id_rsa",
        "rm a/.SSH/b",
        "rm -- ~/.ssh",
        "rm sub/.env.local",
    ] {
        assert_eq!(decide(&l, cmd), Decision::Block, "{cmd}");
    }
    for cmd in ["rm .sshx", "rm x.ssh", "rm sub/.env", "rm a.env.x"] {
        assert_eq!(decide(&l, cmd), Decision::Allow, "{cmd}");
    }
}

#[test]
fn under_target_decisions() {
    let rm = row("\"rm\"", "rest = \"path\"");
    let l = loaded(&format!(
        "{rm}{}",
        rule(
            "targets = [{ pat = \".git\", kind = \"under\" }, { pat = \"/dev\", kind = \"under\" }]"
        )
    ));
    for cmd in [
        "rm .git",
        "rm .git/x",
        "rm ./.GIT/x",
        "rm /dev/sda",
        "rm //dev",
    ] {
        assert_eq!(decide(&l, cmd), Decision::Block, "{cmd}");
    }
    for cmd in ["rm .github", "rm .gitignore", "rm /devops"] {
        assert_eq!(decide(&l, cmd), Decision::Allow, "{cmd}");
    }
}

#[test]
fn a_home_under_target_covers_the_bare_tilde() {
    let rm = row("\"rm\"", "rest = \"path\"");
    let l = loaded(&format!(
        "{rm}{}",
        rule("targets = [{ pat = \"~/\", kind = \"under\" }]")
    ));
    for cmd in ["rm -- ~", "rm -- ~/x"] {
        assert_eq!(decide(&l, cmd), Decision::Block, "{cmd}");
    }
    for cmd in ["rm -- x", "rm -- /x"] {
        assert_eq!(decide(&l, cmd), Decision::Allow, "{cmd}");
    }
}

#[test]
fn a_contains_target_sees_the_bytes_before_an_expansion() {
    let rm = row("\"rm\"", "rest = \"path\"");
    let l = loaded(&format!(
        "{rm}{}",
        rule("targets = [{ pat = \"/\", kind = \"contains\" }]")
    ));
    assert_eq!(decide(&l, "rm x/\"$V\""), Decision::Block);
    assert_eq!(decide(&l, "rm x\"$V\""), Decision::Ask);
}

#[test]
fn all_errors_are_collected() {
    let t = format!("{}{}", row("\"git\", \"status\"", ""), rule(""));
    assert!(errors(&t).len() >= 2);
}

#[test]
fn changes_cwd_and_cwd_sensitive_conflict() {
    let t = row("\"git\"", "changes_cwd = true\ncwd_sensitive = true");
    assert!(matches!(errors(&t)[0], LoadError::ConflictingCwd { .. }));
}

#[test]
fn cwd_sensitive_row_is_asked_after_cd() {
    let text = format!(
        "{}{}",
        "[[row]]\nkey = [\"cd\"]\nsource = \"https://example.com/cd\"\norder = \"strict\"\ndashdash = \"literal\"\nplus_words = \"operand\"\npositionals = [\"path\"]\nchanges_cwd = true\n",
        row("\"git\"", "cwd_sensitive = true\npositionals = []"),
    );
    let l = loaded(&text);
    assert_eq!(decide(&l, "git"), Decision::Allow);
    assert_eq!(decide(&l, "cd /x && git"), Decision::Ask);
    assert_eq!(decide(&l, "cd /x; git"), Decision::Ask);
}

#[test]
fn child_of_cwd_sensitive_row_must_be_cwd_sensitive() {
    let parent = row("\"git\"", "cwd_sensitive = true\npositionals = []");
    let t = format!("{parent}{}", row("\"git\", \"status\"", ""));
    assert!(matches!(
        errors(&t)[0],
        LoadError::CwdSensitiveParent { .. }
    ));
    let cd = "[[row]]\nkey = [\"cd\"]\nsource = \"https://example.com/cd\"\norder = \"strict\"\ndashdash = \"literal\"\nplus_words = \"operand\"\npositionals = [\"path\"]\nchanges_cwd = true\n";
    let ok = format!(
        "{cd}{parent}{}",
        row("\"git\", \"status\"", "cwd_sensitive = true")
    );
    let l = loaded(&ok);
    assert_eq!(decide(&l, "git status"), Decision::Allow);
    assert_eq!(decide(&l, "cd /x && git status"), Decision::Ask);
    assert_eq!(decide(&l, "cd /x | git status"), Decision::Ask);

    let mid = row("\"git\", \"remote\"", "cwd_sensitive = true");
    let t = format!("{parent}{mid}{}", row("\"git\", \"remote\", \"show\"", ""));
    assert!(matches!(
        errors(&t)[0],
        LoadError::CwdSensitiveParent { .. }
    ));
}

#[test]
fn valid_catalog_equals_hand_built() {
    let text = format!(
        "{}{}{}{}{}{}",
        row(
            "\"ls\"",
            "rest = \"path\"\n[[row.opt]]\nshort = \"l\"\n[[row.opt]]\nshort = \"n\"\nlong = \"lines\"\nvalue = { takes = \"inert\" }\n[[row.opt]]\nlong = \"color\"\nvalue = { optional = \"path\" }\n"
        ),
        "[[row]]\nkey = [\"cd\"]\nsource = \"https://example.com/cd\"\norder = \"strict\"\ndashdash = \"literal\"\nplus_words = \"operand\"\npositionals = [\"path\"]\nchanges_cwd = true\n",
        row(
            "\"rm\"",
            "[[row.opt]]\nshort = \"r\"\n[[row.opt]]\nshort = \"R\"\n[[row.opt]]\nlong = \"recursive\"\n"
        ),
        row(
            "\"shx\"",
            "[[row.opt]]\nshort = \"c\"\nvalue = { takes = \"code\" }\n"
        ),
        row("\"shx\", \"-c\"", "runs_code = true"),
        "[[rule]]\nid = \"rm-root\"\nscope = \"pipe_into\"\nkey = [\"rm\"]\nopts = [[\"-r\", \"-R\", \"--recursive\"]]\ntargets = [{ pat = \"/\", kind = \"exact\" }, { pat = \"~/x\", kind = \"prefix\" }, { pat = \"~\", kind = \"exact\" }]\noutcome = \"block\"\n",
    );
    let l = loaded(&text);
    let short = |b: u8| ShortName::new(b).unwrap();
    let long = |s: &str| LongName::new(s.as_bytes().to_vec()).unwrap();
    let ls = Row::new(
        vec![b"ls".to_vec()],
        Grammar::new(
            vec![
                Opt::new(OptName::Short(short(b'l')), OptValue::Flag),
                Opt::new(
                    OptName::Both(short(b'n'), long("lines")),
                    OptValue::Takes(Role::Inert),
                ),
                Opt::new(OptName::Long(long("color")), OptValue::Optional(Role::Path)),
            ],
            vec![],
            Some(Role::Path),
            Order::Permute,
            DashDash::Ends,
            PlusWords::Reject,
        ),
        RunsCode::No,
        Cwd::Keeps,
    )
    .unwrap();
    let cd = Row::new(
        vec![b"cd".to_vec()],
        Grammar::new(
            vec![],
            vec![Role::Path],
            None,
            Order::Strict,
            DashDash::Literal,
            PlusWords::Operand,
        ),
        RunsCode::No,
        Cwd::Changes,
    )
    .unwrap();
    let rm = Row::new(
        vec![b"rm".to_vec()],
        Grammar::new(
            vec![
                Opt::new(OptName::Short(short(b'r')), OptValue::Flag),
                Opt::new(OptName::Short(short(b'R')), OptValue::Flag),
                Opt::new(OptName::Long(long("recursive")), OptValue::Flag),
            ],
            vec![],
            None,
            Order::Permute,
            DashDash::Ends,
            PlusWords::Reject,
        ),
        RunsCode::No,
        Cwd::Keeps,
    )
    .unwrap();
    let sh = Row::new(
        vec![b"shx".to_vec()],
        Grammar::new(
            vec![Opt::new(
                OptName::Short(short(b'c')),
                OptValue::Takes(Role::Code),
            )],
            vec![],
            None,
            Order::Permute,
            DashDash::Ends,
            PlusWords::Reject,
        ),
        RunsCode::No,
        Cwd::Keeps,
    )
    .unwrap();
    let sh_c = Row::new(
        vec![b"shx".to_vec(), b"-c".to_vec()],
        Grammar::new(
            vec![],
            vec![],
            None,
            Order::Permute,
            DashDash::Ends,
            PlusWords::Reject,
        ),
        RunsCode::Yes,
        Cwd::Keeps,
    )
    .unwrap();
    assert_eq!(l.catalog(), &Catalog::new(vec![ls, cd, rm, sh, sh_c]));
    let expected = Rule::new(
        RuleId(0),
        Scope::PipeInto,
        vec![b"rm".to_vec()],
        vec![
            OptAlts::new(vec![
                OptName::Short(short(b'r')),
                OptName::Short(short(b'R')),
                OptName::Long(long("recursive")),
            ])
            .unwrap(),
        ],
        vec![
            Pat::new(vec![Part::Lit(b"/".to_vec())], PatKind::Exact).unwrap(),
            Pat::new(
                vec![Part::Opaque(Opaque::Tilde), Part::Lit(b"/x".to_vec())],
                PatKind::Prefix,
            )
            .unwrap(),
            Pat::new(vec![Part::Opaque(Opaque::Tilde)], PatKind::Exact).unwrap(),
        ],
        Outcome::Block,
    )
    .unwrap();
    assert_eq!(l.rules(), [expected]);
    assert_eq!(l.rule_id(RuleId(0)), Some("rm-root"));
    assert_eq!(l.rule_id(RuleId(1)), None);
}

#[test]
fn end_to_end_decisions() {
    let date = |plus: &str| row("\"date\"", &format!("rest = \"inert\"\n{plus}"));
    let base = format!(
        "{}{}{}{}{}{}",
        row(
            "\"ls\"",
            "rest = \"path\"\n[[row.opt]]\nshort = \"l\"\n[[row.opt]]\nshort = \"a\"\n"
        ),
        row(
            "\"rm\"",
            "rest = \"path\"\n[[row.opt]]\nshort = \"r\"\nlong = \"recursive\"\n[[row.opt]]\nshort = \"R\"\n[[row.opt]]\nshort = \"f\"\n"
        ),
        rule(
            "opts = [[\"-r\", \"-R\", \"--recursive\"]]\ntargets = [{ pat = \"/\", kind = \"exact\" }]"
        ),
        row(
            "\"pylang\"",
            "rest = \"path\"\n[[row.opt]]\nshort = \"c\"\nvalue = { takes = \"code\" }\n"
        ),
        row("\"pylang\", \"-c\"", "runs_code = true"),
        row("\"tar\"", "runs_code = true"),
    );
    let l = loaded(&format!("{base}{}", date("")));
    assert_eq!(decide(&l, "ls -la"), Decision::Allow);
    assert_eq!(decide(&l, "rm -rf /"), Decision::Block);
    assert_eq!(decide(&l, "pylang -c x"), Decision::Ask);
    assert_eq!(decide(&l, "tar xf a"), Decision::Ask);
    assert_eq!(decide(&l, "date +%s"), Decision::Ask);
    let l = loaded(&format!("{base}{}", date("plus_words = \"operand\"")));
    assert_eq!(decide(&l, "date +%s"), Decision::Allow);
}

#[test]
fn option_like_key_segment() {
    // The shape that matters: a user row ["rm", "-rf"] next to an embedded
    // ["rm"] would be selected over it and swallow `-rf`.
    let rm = row("\"rm\"", "rest = \"path\"\n[[row.opt]]\nshort = \"r\"\n");
    for seg in ["-rf", "+x", "--force"] {
        let user = row(&format!("\"rm\", \"{seg}\""), "rest = \"path\"");
        assert!(
            errors(&format!("{rm}{user}"))
                .iter()
                .any(|e| matches!(e, LoadError::OptionLikeKey { .. })),
            "{seg}"
        );
        let errs = load(&[
            Source {
                origin: Origin::Embedded,
                name: "embedded.toml",
                text: &rm,
            },
            Source {
                origin: Origin::User,
                name: "user.toml",
                text: &user,
            },
        ])
        .unwrap_err()
        .errors;
        assert!(
            errs.iter()
                .any(|e| matches!(e, LoadError::OptionLikeKey { file, .. } if file == "user.toml")),
            "{seg}"
        );
    }
    let code = row("\"rm\", \"-rf\"", "runs_code = true");
    assert!(
        errors(&format!("{rm}{code}"))
            .iter()
            .any(|e| matches!(e, LoadError::OptionLikeKey { .. }))
    );
    let flag_f = row("\"rm\"", "[[row.opt]]\nshort = \"f\"\n");
    let rm_f = row("\"rm\", \"-f\"", "runs_code = true");
    assert!(
        errors(&format!("{flag_f}{rm_f}"))
            .iter()
            .any(|e| matches!(e, LoadError::ParentOptNotCode { .. }))
    );
    let py = row(
        "\"pylang\"",
        "[[row.opt]]\nshort = \"c\"\nvalue = { takes = \"code\" }\n",
    );
    let py_c = row("\"pylang\", \"-c\"", "runs_code = true");
    assert!(load_one(&format!("{py}{py_c}")).is_ok());
    let bad_rule = "[[rule]]\nid = \"r\"\nkey = [\"rm\", \"-rf\"]\noutcome = \"ask\"\n";
    assert!(
        errors(&format!("{rm}{bad_rule}"))
            .iter()
            .any(|e| matches!(e, LoadError::OptionLikeKey { .. }))
    );
    let py_rule = "[[rule]]\nid = \"r\"\nkey = [\"pylang\", \"-c\"]\noutcome = \"ask\"\n";
    assert!(load_one(&format!("{py}{py_c}{py_rule}")).is_ok());
}

#[test]
fn rule_with_only_a_key_hits_every_command_under_it() {
    let l = loaded(&format!(
        "{}[[rule]]\nid = \"distrust\"\nkey = [\"rm\"]\noutcome = \"ask\"\n",
        row("\"rm\"", "rest = \"path\"\n[[row.opt]]\nshort = \"f\"\n")
    ));
    assert_eq!(decide(&l, "rm x"), Decision::Ask);
    assert_eq!(decide(&l, "rm -f x"), Decision::Ask);
    assert_eq!(decide(&l, "rm"), Decision::Ask);
}

fn run_check(args: &[&std::path::Path]) -> Option<i32> {
    let home = match tempfile::tempdir() {
        Ok(d) => d,
        Err(e) => panic!("cannot create tempdir: {e}"),
    };
    let out = Command::new(env!("CARGO_BIN_EXE_shguard"))
        .arg("check")
        .args(args)
        .env("HOME", home.path())
        .env_remove("SHGUARD_CONFIG")
        .output();
    match out {
        Ok(o) => o.status.code(),
        Err(e) => panic!("cannot run shguard: {e}"),
    }
}

#[test]
fn check_subcommand_status() {
    let dir = tempfile::tempdir().unwrap();
    let ok = dir.path().join("ok.toml");
    std::fs::write(&ok, row("\"ls\"", "")).unwrap();
    let dup = dir.path().join("dup.toml");
    std::fs::write(&dup, format!("{}{}", row("\"ls\"", ""), row("\"ls\"", ""))).unwrap();
    assert_eq!(run_check(&[&ok]), Some(0));
    assert_eq!(run_check(&[&dup]), Some(1));
    assert_eq!(run_check(&[&dir.path().join("missing.toml")]), Some(1));
}

#[test]
fn check_prints_a_warning_and_still_exits_0() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("warn.toml");
    std::fs::write(&file, row("\"bash\"", "")).unwrap();
    let home = tempfile::tempdir().unwrap();
    let check = |path: &std::path::Path| {
        Command::new(env!("CARGO_BIN_EXE_shguard"))
            .arg("check")
            .arg(path)
            .env("HOME", home.path())
            .env_remove("SHGUARD_CONFIG")
            .output()
            .unwrap()
    };
    let out = check(&file);
    assert_eq!(out.status.code(), Some(0));
    assert!(!out.stderr.is_empty(), "the warning goes to stderr");
    let clean = dir.path().join("clean.toml");
    std::fs::write(&clean, row("\"ls\"", "")).unwrap();
    let out = check(&clean);
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());
}

#[test]
fn the_hook_stays_silent_on_a_warned_row() {
    let dir = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(&config, row("\"bash\"", "")).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_shguard"));
    cmd.env("HOME", home.path()).env("SHGUARD_CONFIG", &config);
    let out = common::spawn(cmd, &common::bash("bash"));
    assert_eq!(common::decision(&out).as_deref(), Some("allow"), "{out:?}");
    assert!(out.stderr.is_empty(), "{out:?}");
}

#[test]
fn check_config_prints_the_warning_and_exits_0() {
    let dir = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(&config, row("\"bash\"", "")).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_shguard"))
        .args(["check", "--config"])
        .arg(&config)
        .env("HOME", home.path())
        .env_remove("SHGUARD_CONFIG")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(!out.stderr.is_empty(), "the warning goes to stderr");
}

fn run_check_config(args: &[&std::path::Path], home: &std::path::Path) -> Option<i32> {
    let out = Command::new(env!("CARGO_BIN_EXE_shguard"))
        .args(["check", "--config"])
        .args(args)
        .env("HOME", home)
        .env_remove("SHGUARD_CONFIG")
        .output();
    match out {
        Ok(o) => o.status.code(),
        Err(e) => panic!("cannot run shguard: {e}"),
    }
}

#[test]
fn check_config_loads_like_the_hook() {
    let dir = tempfile::tempdir().unwrap();
    let ok = dir.path().join("ok.toml");
    std::fs::write(
        &ok,
        "ask_outcome = \"ask\"\n[[rule]]\nid = \"distrust\"\nkey = [\"rm\"]\noutcome = \"ask\"\n",
    )
    .unwrap();
    let dup = dir.path().join("dup.toml");
    std::fs::write(&dup, row("\"ls\"", "")).unwrap();
    assert_eq!(run_check_config(&[&ok], dir.path()), Some(0));
    assert_eq!(run_check_config(&[&dup], dir.path()), Some(1));
    assert_eq!(run_check(&[&ok]), Some(1));
    assert_eq!(
        run_check_config(&[&dir.path().join("missing.toml")], dir.path()),
        Some(1)
    );
}

#[test]
fn check_config_without_a_path_uses_the_default_location() {
    let home = tempfile::tempdir().unwrap();
    assert_eq!(run_check_config(&[], home.path()), Some(0));
    let config_dir = home.path().join(".config").join("shguard");
    std::fs::create_dir_all(&config_dir).unwrap();
    let config = config_dir.join("config.toml");
    std::fs::write(&config, row("\"ls\"", "")).unwrap();
    assert_eq!(run_check_config(&[], home.path()), Some(1));
    std::fs::write(&config, "ask_outcome = \"ask\"\n").unwrap();
    assert_eq!(run_check_config(&[], home.path()), Some(0));
}

fn run_with_env(
    args: &[&std::ffi::OsStr],
    home: Option<&std::path::Path>,
    config: Option<&str>,
) -> Option<i32> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_shguard"));
    cmd.args(args);
    match home {
        Some(h) => cmd.env("HOME", h),
        None => cmd.env_remove("HOME"),
    };
    match config {
        Some(c) => cmd.env("SHGUARD_CONFIG", c),
        None => cmd.env_remove("SHGUARD_CONFIG"),
    };
    match cmd.output() {
        Ok(o) => o.status.code(),
        Err(e) => panic!("cannot run shguard: {e}"),
    }
}

#[test]
fn check_usage_and_location_edge_cases() {
    use std::ffi::OsStr;
    let dir = tempfile::tempdir().unwrap();
    let ok = dir.path().join("ok.toml");
    std::fs::write(&ok, "ask_outcome = \"ask\"\n").unwrap();
    let home = Some(dir.path());
    let check = OsStr::new("check");
    let flag = OsStr::new("--config");
    assert_eq!(
        run_with_env(&[check, OsStr::new("--config=x")], home, None),
        Some(2)
    );
    assert_eq!(
        run_with_env(&[check, flag], home, Some("rel.toml")),
        Some(1)
    );
    assert_eq!(run_with_env(&[check, flag], None, None), Some(0));
    assert_eq!(
        run_with_env(&[check, flag, ok.as_os_str(), ok.as_os_str()], home, None),
        Some(2)
    );
    assert_eq!(
        run_with_env(&[check, flag, ok.as_os_str()], home, Some("rel.toml")),
        Some(0)
    );
    let catalog = dir.path().join("ls.toml");
    std::fs::write(&catalog, row("\"ls\"", "")).unwrap();
    assert_eq!(
        run_with_env(&[check, catalog.as_os_str()], home, Some("rel.toml")),
        Some(0)
    );
}

/// #1112
#[test]
fn reason_and_hint_texts_are_checked() {
    let rm = row("\"rm\"", "rest = \"path\"");
    let ok = format!(
        "{rm}{}[[hint]]\nkey = [\"find\"]\ntext = \"use fd\"\n",
        rule("reason = \"rm -r of / is never wanted\"")
    );
    let l = loaded(&ok);
    assert_eq!(l.rules().len(), 1);
    assert_eq!(l.rule_reason(RuleId(0)), Some("rm -r of / is never wanted"));
    assert_eq!(l.rule_reason(RuleId(1)), None);
    assert_eq!(l.hints().len(), 1);
    let unreasoned = loaded(&format!("{rm}{}", rule("")));
    assert_eq!(unreasoned.rules().len(), 1);
    assert_eq!(unreasoned.rule_reason(RuleId(0)), None);
    assert_eq!(unreasoned.rule_reason(RuleId(1)), None);
    let long = "x".repeat(301);
    for bad in [
        "",
        "   ",
        "two\\nlines",
        "tab\\there",
        "bidi \\u202e txt",
        "line \\u2028 sep",
        "zero \\u200b width",
        "bom \\ufeff",
        "arabic mark \\u061c",
        "tag \\U000e0041",
        "selector \\ufe0f",
        "soft \\u00ad hyphen",
        "\\u3164",
        "word joiner \\u206a",
        long.as_str(),
    ] {
        let text = format!("{rm}{}", rule(&format!("reason = \"{bad}\"")));
        assert!(
            errors(&text)
                .iter()
                .any(|e| matches!(e, LoadError::BadText { .. })),
            "reason {bad:?}"
        );
        let hint = format!("[[hint]]\nkey = [\"find\"]\ntext = \"{bad}\"\n");
        assert!(
            errors(&hint)
                .iter()
                .any(|e| matches!(e, LoadError::BadText { .. })),
            "hint {bad:?}"
        );
    }
    assert!(
        load_one(&format!(
            "{rm}{}",
            rule(&format!("reason = \"{}\"", "x".repeat(300)))
        ))
        .is_ok()
    );
    for key in [
        "[]",
        "[\"\"]",
        "[\"git\", \"-c\"]",
        "[\"+x\"]",
        "[\"a b\"]",
        "[\"a\\u200bb\"]",
    ] {
        let hint = format!("[[hint]]\nkey = {key}\ntext = \"t\"\n");
        assert!(
            errors(&hint)
                .iter()
                .any(|e| matches!(e, LoadError::BadHintKey { .. })),
            "{key}"
        );
    }
    let dup =
        "[[hint]]\nkey = [\"find\"]\ntext = \"a\"\n[[hint]]\nkey = [\"find\"]\ntext = \"b\"\n";
    assert!(
        errors(dup)
            .iter()
            .any(|e| matches!(e, LoadError::DuplicateHint { .. }))
    );
    assert!(load_one("[[hint]]\nkey = [\"find\"]\ntext = \"t\"\n").is_ok());
    assert!(matches!(
        errors("[[hint]]\nkey = [\"find\"]\ntext = \"t\"\nbogus = 1\n")[0],
        LoadError::Toml { .. }
    ));
}

#[test]
fn the_text_cap_message_names_the_cap() {
    let long = "x".repeat(shguard::catalog::TEXT_CAP + 1);
    let rm = row("\"rm\"", "rest = \"path\"");
    let errs = errors(&format!("{rm}{}", rule(&format!("reason = \"{long}\""))));
    assert!(errs.iter().any(|e| matches!(
        e,
        LoadError::BadText { why, .. }
            if why.to_string().contains(&shguard::catalog::TEXT_CAP.to_string())
    )));
}

#[test]
fn every_embedded_rule_has_a_reason() {
    let loaded = load(shguard::catalog::EMBEDDED)
        .expect("embedded catalog loads")
        .loaded;
    assert!(!loaded.rules().is_empty());
    assert!(
        (0_u32..)
            .take(loaded.rules().len())
            .all(|i| loaded.rule_reason(RuleId(i)).is_some())
    );
}

#[test]
fn a_user_hint_replaces_an_embedded_one() {
    let user = "[[hint]]\nkey = [\"find\"]\ntext = \"mine\"\n";
    let mut sources = shguard::catalog::EMBEDDED.to_vec();
    sources.push(Source {
        origin: Origin::User,
        name: "user.toml",
        text: user,
    });
    let l = load(&sources).expect("loads").loaded;
    let key = vec![b"find".to_vec()];
    let found: Vec<_> = l.hints().iter().filter(|h| h.key == key).collect();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].text.as_str(), "mine");
    sources.push(Source {
        origin: Origin::User,
        name: "user2.toml",
        text: user,
    });
    let errs = load(&sources).expect_err("duplicate").errors;
    assert!(
        errs.iter()
            .any(|e| matches!(e, LoadError::DuplicateHint { .. }))
    );
    let twice = format!("{user}{user}");
    assert!(
        errors(&twice)
            .iter()
            .any(|e| matches!(e, LoadError::DuplicateHint { .. }))
    );
}

#[test]
fn rule_ids_use_a_plain_charset() {
    let rm = row("\"rm\"", "rest = \"path\"");
    for id in ["x y", "x\\u202ey", "x\\ny", "x/y"] {
        let text = format!("{rm}[[rule]]\nid = \"{id}\"\nkey = [\"rm\"]\noutcome = \"block\"\n");
        assert!(
            errors(&text)
                .iter()
                .any(|e| matches!(e, LoadError::BadRuleId { .. })),
            "{id}"
        );
    }
    let ok =
        format!("{rm}[[rule]]\nid = \"dotfiles-a.b_C9\"\nkey = [\"rm\"]\noutcome = \"block\"\n");
    assert!(load_one(&ok).is_ok());
}

/// The origin is typed: a user file named like an embedded one still
/// replaces the embedded hint, and is not mistaken for embedded.
#[test]
fn a_user_source_named_embedded_still_replaces_the_embedded_hint() {
    let mut sources = shguard::catalog::EMBEDDED.to_vec();
    sources.push(Source {
        origin: Origin::User,
        name: "embedded:x.toml",
        text: "[[hint]]\nkey = [\"find\"]\ntext = \"mine\"\n",
    });
    let l = load(&sources).expect("no DuplicateHint").loaded;
    let key = vec![b"find".to_vec()];
    let found: Vec<_> = l.hints().iter().filter(|h| h.key == key).collect();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].text.as_str(), "mine");
}

#[test]
fn load_returns_the_warnings_beside_the_catalog() {
    let checked = match load_one(&row("\"env\"", "")) {
        Ok(c) => c,
        Err(e) => panic!("a code-running head without runs_code must still load: {e:?}"),
    };
    assert!(matches!(
        checked.warnings[..],
        [shguard::catalog::LoadWarning::CodeRunningHead { .. }]
    ));
    assert_eq!(
        decide(&checked.loaded, "env"),
        Decision::Allow,
        "the warned row stays in the catalog"
    );
}

#[test]
fn row_origins_follow_the_rows_of_the_catalog_in_order() {
    let embedded = format!("{}{}", row("\"ls\"", ""), row("\"cat\"", ""));
    let user = format!(
        "{}{}{}",
        row("\"uname\"", ""),
        row("\"env\"", ""),
        row("\"pwd\"", "")
    );
    let sources = [
        Source {
            origin: Origin::Embedded,
            name: "e.toml",
            text: &embedded,
        },
        Source {
            origin: Origin::User,
            name: "u.toml",
            text: &user,
        },
    ];
    let l = load(&sources).expect("loads with a warning").loaded;
    assert_eq!(
        (0..5).map(|row| l.row_origin(row)).collect::<Vec<_>>(),
        [
            Some(RowOrigin::Embedded),
            Some(RowOrigin::Embedded),
            Some(RowOrigin::User),
            Some(RowOrigin::WarnedUser),
            Some(RowOrigin::User),
        ]
    );
    assert_eq!(l.row_origin(5), None);
    let origin_of = |cmd: &str| {
        let script = shguard_syntax::parse(cmd.as_bytes()).expect("parses");
        let simple = &script.items()[0].first().cmds()[0];
        match classify_simple(l.catalog(), simple) {
            SimpleClass::Covered { row } => l.row_origin(row).expect("every row has an origin"),
            SimpleClass::Unknown(..) => panic!("{cmd} is covered by a row"),
        }
    };
    assert_eq!(origin_of("cat"), RowOrigin::Embedded);
    assert_eq!(origin_of("uname"), RowOrigin::User);
    assert_eq!(origin_of("env"), RowOrigin::WarnedUser);
    assert_eq!(origin_of("pwd"), RowOrigin::User);
}

fn row_without_source() -> String {
    "[[row]]\nkey = [\"zzbad\"]\norder = \"permute\"\ndashdash = \"ends\"\n".to_owned()
}

fn failing_text(with_warned_row: bool) -> String {
    if with_warned_row {
        format!("{}{}", row_without_source(), row("\"env\"", ""))
    } else {
        row_without_source()
    }
}

#[test]
fn a_failed_load_returns_the_warnings_beside_the_errors() {
    let Err(f) = load_one(&failing_text(true)) else {
        panic!("a row without a source must fail the load");
    };
    assert!(!f.errors.is_empty());
    assert!(
        matches!(
            f.warnings[..],
            [shguard::catalog::LoadWarning::CodeRunningHead { .. }]
        ),
        "{:?}",
        f.warnings
    );
}

fn assert_warnings_beside_errors(args: &[&str]) -> std::io::Result<()> {
    let dir = tempfile::tempdir()?;
    let home = tempfile::tempdir()?;
    let path = dir.path().join("failing.toml");
    let run = |text: String| -> std::io::Result<(Option<i32>, String)> {
        std::fs::write(&path, text)?;
        let out = Command::new(env!("CARGO_BIN_EXE_shguard"))
            .args(args)
            .arg(&path)
            .env("HOME", home.path())
            .env_remove("SHGUARD_CONFIG")
            .output()?;
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        Ok((out.status.code(), stderr))
    };
    let (without_code, without) = run(failing_text(false))?;
    let (with_code, with) = run(failing_text(true))?;
    assert_eq!(without_code, Some(1), "{without}");
    assert_eq!(with_code, Some(1), "{with}");
    assert!(!without.is_empty(), "the error goes to stderr");
    let with_lines: Vec<&str> = with.lines().collect();
    for line in without.lines() {
        assert!(with_lines.contains(&line), "{line:?} missing from {with}");
    }
    assert_eq!(
        with_lines.len(),
        without.lines().count() + 1,
        "{with} / {without}"
    );
    Ok(())
}

#[test]
fn check_prints_warnings_beside_load_errors() -> std::io::Result<()> {
    assert_warnings_beside_errors(&["check"])
}

#[test]
fn check_config_prints_warnings_beside_load_errors() -> std::io::Result<()> {
    assert_warnings_beside_errors(&["check", "--config"])
}

#[test]
fn a_code_running_head_without_runs_code_is_an_error_when_embedded_and_a_warning_for_a_user() {
    let text = row("\"env\"", "");
    let embedded = load(&[Source {
        origin: Origin::Embedded,
        name: "t.toml",
        text: &text,
    }]);
    match embedded {
        Err(f) => {
            assert!(
                matches!(f.errors.as_slice(), [LoadError::CodeRunningHead { .. }]),
                "{f:?}"
            );
            assert!(f.warnings.is_empty(), "{f:?}");
        }
        Ok(_) => panic!("an embedded row with a code-running head must not load"),
    }
    match load_one(&text) {
        Ok(c) => assert!(
            matches!(
                c.warnings.as_slice(),
                [shguard::catalog::LoadWarning::CodeRunningHead { .. }]
            ),
            "{:?}",
            c.warnings
        ),
        Err(f) => panic!("a user row must load: {f:?}"),
    }
}

#[test]
fn check_deny_warnings_fails_a_warned_catalog_file() {
    let dir = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let warned = dir.path().join("warn.toml");
    std::fs::write(&warned, row("\"env\"", "")).unwrap();
    let clean = dir.path().join("clean.toml");
    std::fs::write(&clean, row("\"ls\"", "")).unwrap();
    let check = |args: &[&str], path: &std::path::Path| {
        Command::new(env!("CARGO_BIN_EXE_shguard"))
            .arg("check")
            .args(args)
            .arg(path)
            .env("HOME", home.path())
            .env_remove("SHGUARD_CONFIG")
            .output()
            .unwrap()
    };
    let out = check(&["--deny-warnings"], &warned);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(!out.stderr.is_empty(), "the warning still goes to stderr");
    let out = check(&["--deny-warnings"], &clean);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(out.stderr.is_empty(), "{out:?}");
    let out = check(&[], &warned);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
}

#[test]
fn check_config_deny_warnings_fails_a_warned_config() {
    let dir = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let warned = dir.path().join("warn.toml");
    std::fs::write(&warned, row("\"env\"", "")).unwrap();
    let clean = dir.path().join("clean.toml");
    // `ls` would duplicate an embedded row, which a config merges with.
    std::fs::write(&clean, "ask_outcome = \"ask\"\n").unwrap();
    let check = |args: &[&str], path: &std::path::Path| {
        Command::new(env!("CARGO_BIN_EXE_shguard"))
            .arg("check")
            .args(args)
            .arg("--config")
            .arg(path)
            .env("HOME", home.path())
            .env_remove("SHGUARD_CONFIG")
            .output()
            .unwrap()
    };
    let out = check(&["--deny-warnings"], &warned);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(!out.stderr.is_empty(), "the warning still goes to stderr");
    let out = check(&["--deny-warnings"], &clean);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(out.stderr.is_empty(), "{out:?}");
    let out = check(&[], &warned);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
}

#[test]
fn check_deny_warnings_alone_is_a_usage_error() {
    let out = Command::new(env!("CARGO_BIN_EXE_shguard"))
        .args(["check", "--deny-warnings"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
}

#[test]
fn check_config_deny_warnings_uses_the_default_location() {
    let check = |home: &std::path::Path| {
        Command::new(env!("CARGO_BIN_EXE_shguard"))
            .args(["check", "--deny-warnings", "--config"])
            .env("HOME", home)
            .env_remove("SHGUARD_CONFIG")
            .output()
            .unwrap()
    };
    let home = tempfile::tempdir().unwrap();
    let out = check(home.path());
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let config_dir = home.path().join(".config").join("shguard");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::write(config_dir.join("config.toml"), row("\"env\"", "")).unwrap();
    let out = check(home.path());
    assert_eq!(out.status.code(), Some(1), "{out:?}");
}

fn readme_recipe_loaded() -> Loaded {
    let readme = include_str!("../../../README.md");
    let Some(block) = readme
        .split("```toml")
        .filter_map(|part| part.split("```").next())
        .find(|text| text.contains("key = [\"bun\"]"))
    else {
        panic!("the README has no toml block with a bun row");
    };
    let mut sources = shguard::catalog::EMBEDDED.to_vec();
    sources.push(Source {
        origin: Origin::User,
        name: "README.md",
        text: block,
    });
    match load(&sources) {
        Ok(checked) => checked.loaded,
        Err(e) => panic!("the README recipe does not load: {e:?}"),
    }
}

#[test]
fn the_bun_recipe_allows_tests_and_listed_scripts_only() {
    let l = readme_recipe_loaded();
    for cmd in [
        "bun test",
        "bun test a.test.ts",
        "bun test -t foo",
        "bun run typecheck",
        "bun run lint && bun test",
    ] {
        assert_eq!(decide(&l, cmd), Decision::Allow, "`{cmd}`");
    }
    for cmd in [
        "bun x.ts",
        "bun -e 1",
        "bun run x.ts",
        "bun run other",
        "bun run lint --fix",
        "bunx y",
        "bun x y",
        "bun install",
        "bun add y",
        "bun test -u",
        "bun test --update-snapshots",
        "bun test --preload x",
        "cd sub && bun test",
        "bun lint",
        "bun run lint -- --fix",
        "bun test ../x.test.ts",
        "bun test /",
        "bun test ~/Downloads",
        "bun test -t foo /",
        "bun test a.test.ts ~",
        "bun test //etc",
    ] {
        assert_ne!(decide(&l, cmd), Decision::Allow, "`{cmd}`");
    }
}
