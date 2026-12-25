//! The decision flow of hook mode, from a parsed request to a response. It is
//! pure: `main` reads stdin, the environment and the config, parses the input,
//! and writes the result.
//!
//! If the config or catalog failed to load, every Bash call is denied,
//! whatever `ask_outcome` says. A Block is always a deny.
//!
//! The reasons say what was found. None of them says a command is safe, and
//! none holds bytes of the command: a rule's `reason` and a hint's `text`
//! come from the catalog files.

use std::iter;

use shguard_kernel::ast::{Link, Part, Pipeline, Script};
use shguard_kernel::classify::{SimpleClass, classify_simple};
use shguard_kernel::decide::{StartDir, Verdict, decide};
use shguard_kernel::relaxed::{RelaxedVerdict, decide_relaxed};
use shguard_kernel::verdict::{Addr, Reason, UnknownKind, simple_at};
use shguard_syntax::parse;

use crate::catalog::{GuidanceText, Hint, LoadError, Loaded, RowOrigin};
use crate::config::{AskOutcome, Settings};
use crate::decision_class::DecisionClass;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// A tool other than Bash. The hook gives no decision for it.
    NotBash,
    /// A Bash call, its command, whether the call opts out of the harness
    /// sandbox, and the top-level `cwd` when the input has one.
    Command {
        command: String,
        sandbox: SandboxChoice,
        cwd: Option<String>,
    },
    /// The input is not what the hook contract promises. The text says why
    /// and never contains input bytes.
    Malformed(&'static str),
}

/// Whether a Bash call asks to run outside the harness sandbox
/// (`tool_input.dangerouslyDisableSandbox`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxChoice {
    /// The call keeps the sandbox: the field is absent or `false`.
    Default,
    /// The call opts out: the field is `true`.
    OptedOut,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    Allow(String),
    Ask(String),
    Deny(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WireDecision<'reason> {
    pub word: &'static str,
    pub reason: &'reason str,
}

impl Response {
    #[must_use]
    pub(crate) fn decision(&self) -> WireDecision<'_> {
        let (word, reason) = match self {
            Self::Allow(r) => ("allow", r),
            Self::Ask(r) => ("ask", r),
            Self::Deny(r) => ("deny", r),
        };
        WireDecision { word, reason }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AllowKind {
    Catalog,
    UserRow,
    UserCodeRow,
    Relaxed,
}

impl AllowKind {
    fn reason(self) -> &'static str {
        match self {
            Self::Catalog => "covered by the catalog; no rule hit",
            Self::UserRow => "covered by the catalog through a user [[row]]; no rule hit",
            Self::UserCodeRow => {
                "covered by the catalog through a user [[row]] that does not set `runs_code` for a head that runs other code or has option syntax the grammar cannot express; shguard cannot check such a command; no rule hit"
            }
            Self::Relaxed => {
                "no catalog row for the command head and no strict or Block-rule head in it; allowed by [sandbox] mode; no rule hit"
            }
        }
    }

    fn class(self) -> DecisionClass {
        match self {
            Self::Catalog => DecisionClass::Allow,
            Self::UserRow => DecisionClass::AllowUserRow,
            Self::UserCodeRow => DecisionClass::AllowUserCodeRow,
            Self::Relaxed => DecisionClass::AllowRelaxed,
        }
    }
}

enum Judged {
    Allow(AllowKind),
    Ask(String, DecisionClass),
    Deny(String, DecisionClass),
}

#[derive(Debug)]
pub struct Decided {
    pub response: Response,
    pub class: DecisionClass,
}

/// One answer: the Bash command of the request (if it had one) and the decision
/// (`None` when there is none, as for a non-Bash tool).
#[derive(Debug)]
pub struct Answered {
    pub command: Option<String>,
    pub decision: Option<Decided>,
}

impl Answered {
    /// What the hook answers: the decision's response, or `None` for no decision.
    #[must_use]
    pub fn response(&self) -> Option<&Response> {
        self.decision.as_ref().map(|d| &d.response)
    }
}

/// `start_of` maps the call's `cwd` to where it starts; `main` supplies it, so
/// that this module does no I/O.
#[must_use]
pub fn answer(
    request: Request,
    settings: Result<&Settings, &[LoadError]>,
    start_of: impl Fn(Option<&str>) -> StartDir,
) -> Answered {
    let command = match &request {
        Request::Command { command, .. } => Some(command.clone()),
        Request::NotBash | Request::Malformed(_) => None,
    };
    Answered {
        command,
        decision: decide_request(request, settings, &start_of),
    }
}

fn decide_request(
    request: Request,
    settings: Result<&Settings, &[LoadError]>,
    start_of: &impl Fn(Option<&str>) -> StartDir,
) -> Option<Decided> {
    match (request, settings) {
        (Request::NotBash, Ok(_) | Err(_)) => None,
        (Request::Malformed(_) | Request::Command { .. }, Err(errs)) => Some(Decided {
            response: Response::Deny(load_reason(errs)),
            class: DecisionClass::LoadError,
        }),
        (Request::Malformed(why), Ok(s)) => Some(settle(
            Judged::Ask(why.to_owned(), DecisionClass::MalformedInput),
            s,
        )),
        (
            Request::Command {
                command,
                sandbox,
                cwd,
            },
            Ok(s),
        ) => {
            let start = start_of(cwd.as_deref());
            Some(settle(judge(&command, sandbox, start, s), s))
        }
    }
}

fn settle(judged: Judged, settings: &Settings) -> Decided {
    match judged {
        Judged::Allow(kind) => Decided {
            response: Response::Allow(kind.reason().to_owned()),
            class: kind.class(),
        },
        Judged::Deny(r, class) => Decided {
            response: Response::Deny(r),
            class,
        },
        Judged::Ask(r, class) => {
            let response = match settings.ask_outcome {
                AskOutcome::Ask => Response::Ask(r),
                AskOutcome::Deny => Response::Deny(format!("{r} (ask_outcome = deny)")),
            };
            Decided { response, class }
        }
    }
}

fn load_reason(errs: &[LoadError]) -> String {
    let more = match errs.len() {
        0 | 1 => String::new(),
        n => format!(" (+{} more)", n - 1),
    };
    match errs.first() {
        // The TOML error would echo config lines into the model's context.
        Some(LoadError::Toml { file, .. }) => {
            format!(
                "shguard cannot load its config or catalog: {file:?}: invalid TOML or schema{more}"
            )
        }
        Some(first) => format!("shguard cannot load its config or catalog: {first}{more}"),
        None => "shguard cannot load its config or catalog".to_owned(),
    }
}

fn judge(command: &str, choice: SandboxChoice, start: StartDir, settings: &Settings) -> Judged {
    if command.trim().is_empty() {
        return Judged::Ask(
            "the command is empty".to_owned(),
            DecisionClass::EmptyCommand,
        );
    }
    let script = match parse(command.as_bytes()) {
        Ok(s) => s,
        Err(u) => {
            return Judged::Ask(
                format!("outside the supported subset: {u}"),
                DecisionClass::ParseRefusal(u.kind),
            );
        }
    };
    let loaded = &settings.loaded;
    let relaxed = match (&settings.sandbox, choice) {
        (Some(strict), SandboxChoice::Default) => Some(strict),
        (Some(_) | None, SandboxChoice::OptedOut) | (None, SandboxChoice::Default) => None,
    };
    let Some(strict) = relaxed else {
        return match decide(&loaded.catalog, &loaded.rules, start, script) {
            Verdict::Allow(a) => Judged::Allow(allow_kind(a.script(), loaded)),
            Verdict::Ask(script, reason) => {
                Judged::Ask(reason_text(&reason, &script, loaded), reason_class(&reason))
            }
            Verdict::Block(script, reason) => {
                Judged::Deny(reason_text(&reason, &script, loaded), reason_class(&reason))
            }
        };
    };
    match decide_relaxed(&loaded.catalog, &loaded.rules, strict, start, script) {
        RelaxedVerdict::Allow(a) => Judged::Allow(allow_kind(a.script(), loaded)),
        RelaxedVerdict::Relaxed(_) => Judged::Allow(AllowKind::Relaxed),
        RelaxedVerdict::Ask(script, reason) => {
            Judged::Ask(reason_text(&reason, &script, loaded), reason_class(&reason))
        }
        RelaxedVerdict::Block(script, reason) => {
            Judged::Deny(reason_text(&reason, &script, loaded), reason_class(&reason))
        }
    }
}

fn reason_class(reason: &Reason) -> DecisionClass {
    match reason {
        Reason::Unknown(kind, _) => DecisionClass::Unknown(*kind),
        Reason::Rule(..) => DecisionClass::RuleHit,
    }
}

fn allow_kind(script: &Script, loaded: &Loaded) -> AllowKind {
    let mut widest = RowOrigin::Embedded;
    for item in script.items() {
        let pipelines = iter::once(item.first()).chain(item.rest().iter().map(Link::rhs));
        for simple in pipelines.flat_map(Pipeline::cmds) {
            if let SimpleClass::Covered { row } = classify_simple(&loaded.catalog, simple)
                && let Some(origin) = loaded.row_origins.get(row)
            {
                widest = widest.max(*origin);
            }
        }
    }
    match widest {
        RowOrigin::Embedded => AllowKind::Catalog,
        RowOrigin::User => AllowKind::UserRow,
        RowOrigin::WarnedUser => AllowKind::UserCodeRow,
    }
}

fn reason_text(reason: &Reason, script: &Script, loaded: &Loaded) -> String {
    let base = match reason {
        Reason::Unknown(kind, addr) => format!("{} ({})", unknown(*kind), addr_text(*addr)),
        Reason::Rule(id, addr) => {
            let name = usize::try_from(id.0)
                .ok()
                .and_then(|i| loaded.rule_ids.get(i))
                .map_or_else(|| format!("#{}", id.0), Clone::clone);
            format!("rule `{name}` hit ({})", addr_text(*addr))
        }
    };
    match guidance(reason, script, loaded) {
        Some(text) => format!("{base}; {text}"),
        None => base,
    }
}

fn guidance<'a>(reason: &Reason, script: &Script, loaded: &'a Loaded) -> Option<&'a str> {
    match reason {
        Reason::Unknown(_, addr) => hint_for(script, *addr, &loaded.hints),
        Reason::Rule(id, _) => usize::try_from(id.0)
            .ok()
            .and_then(|i| loaded.rule_reasons.get(i))
            .and_then(|r| r.as_ref().map(GuidanceText::as_str)),
    }
}

fn hint_for<'a>(script: &Script, addr: Addr, hints: &'a [Hint]) -> Option<&'a str> {
    // Verdict addresses are always `valid_addr`, so simple_at's extra word bound never drops a hint.
    let simple = simple_at(script, addr)?;
    let mut words: Vec<Vec<u8>> = Vec::new();
    for w in simple.words() {
        let mut bytes = Vec::new();
        for part in w.parts() {
            match part {
                Part::Lit(b) => bytes.extend_from_slice(b),
                Part::Opaque(_) => return longest(&words, hints),
            }
        }
        words.push(bytes);
    }
    longest(&words, hints)
}

fn longest<'a>(words: &[Vec<u8>], hints: &'a [Hint]) -> Option<&'a str> {
    hints
        .iter()
        .filter(|h| words.starts_with(&h.key))
        .max_by_key(|h| h.key.len())
        .map(|h| h.text.as_str())
}

fn addr_text(a: Addr) -> String {
    let base = format!("item {}, link {}, cmd {}", a.item, a.link, a.cmd);
    match a.word {
        Some(w) => format!("{base}, word {w}"),
        None => base,
    }
}

fn unknown(kind: UnknownKind) -> &'static str {
    match kind {
        UnknownKind::NoRow => "no catalog row matches the command",
        UnknownKind::OpaqueCommandName => "the command name is not a literal",
        UnknownKind::UnknownOption => "an option the catalog row does not list",
        UnknownKind::OpaqueOption => "an option position holds a non-literal word",
        UnknownKind::MissingValue => "an option that takes a value has none",
        UnknownKind::FlagGivenValue => "a flag was given a value",
        UnknownKind::DashDashNotAllowed => "`--` in option position is not allowed here",
        UnknownKind::ExtraOperand => "an operand beyond what the catalog row allows",
        UnknownKind::OptionAfterOperand => "a word after an operand might be an option",
        UnknownKind::PlusWord => "a `+` word in option position",
        UnknownKind::CodeRole => "a position whose value is code",
        UnknownKind::RunsCode => "the catalog row marks the command as running other code",
        UnknownKind::UnknownSubcommand => "a subcommand the catalog does not list",
        UnknownKind::PathOpaque => "a path word that cannot be compared with rule targets",
        UnknownKind::PathDotDot => "a path with a `..` segment",
        UnknownKind::PathNonAscii => "a path with a non-ASCII byte",
        UnknownKind::PathAfterCd => {
            "a relative path after a command that changes directory, or in a call that did not start at the project root (run `cd <project's absolute path>` as a separate call; without `cwd` or `CLAUDE_PROJECT_DIR`, use absolute paths)"
        }
        UnknownKind::SensitiveAfterCd => {
            "a command that reads its directory's configuration, after a command that changes directory or in a call that did not start at the project root (run `cd <project's absolute path>` as a separate call; without `cwd` or `CLAUDE_PROJECT_DIR`, use absolute paths)"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{Origin, Source};
    use crate::config::settings;
    use crate::hook::{INPUT_CAP, parse_request, render};
    use serde_json::Value;

    const CATALOG: &str = r#"
[[row]]
key = ["ls"]
source = "https://example.com"
order = "permute"
dashdash = "ends"
rest = "path"
[[row.opt]]
short = "l"
[[row.opt]]
short = "a"
"#;

    fn respond(stdin: &[u8], settings: Result<&Settings, &[LoadError]>) -> Value {
        render(answer(parse_request(stdin), settings, at_root).response())
    }

    fn at_root(_cwd: Option<&str>) -> StartDir {
        StartDir::Project
    }

    fn bash(cmd: &str) -> Vec<u8> {
        let v = serde_json::json!({ "tool_name": "Bash", "tool_input": { "command": cmd } });
        v.to_string().into_bytes()
    }

    fn decision(v: &Value) -> Option<&str> {
        v["hookSpecificOutput"]["permissionDecision"].as_str()
    }

    fn with(ask: &str) -> Settings {
        let embedded = [Source {
            origin: Origin::Embedded,
            name: "t.toml",
            text: CATALOG,
        }];
        let cfg = format!("ask_outcome = \"{ask}\"\n");
        match settings(&embedded, Some(("c.toml", &cfg))) {
            Ok(s) => s,
            Err(e) => panic!("{e:?}"),
        }
    }

    #[test]
    fn flow() {
        let deny = with("deny");
        let ask = with("ask");
        let d = |s: &Settings, input: &[u8]| respond(input, Ok(s));
        assert_eq!(decision(&d(&deny, &bash("ls -la"))), Some("allow"));
        assert_eq!(decision(&d(&ask, &bash("ls -la"))), Some("allow"));
        for cmd in ["", "  \n", "echo $(id)", "uname"] {
            assert_eq!(decision(&d(&deny, &bash(cmd))), Some("deny"), "{cmd:?}");
            assert_eq!(decision(&d(&ask, &bash(cmd))), Some("ask"), "{cmd:?}");
        }
        let other = br#"{"tool_name":"Read"}"#;
        assert_eq!(decision(&d(&deny, other)), None);
        assert_eq!(decision(&d(&deny, b"junk")), Some("deny"));
        assert_eq!(decision(&d(&ask, b"junk")), Some("ask"));
    }

    fn reason(v: &Value) -> &str {
        v["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap_or_default()
    }

    #[test]
    fn rule_reasons_and_hints_change_only_the_text() {
        let embedded = [Source {
            origin: Origin::Embedded,
            name: "t.toml",
            text: CATALOG,
        }];
        let rules =
            "[[rule]]\nid = \"ls-a\"\nkey = [\"ls\"]\nopts = [[\"-a\"]]\noutcome = \"ask\"\n";
        let plain = match settings(&embedded, Some(("c.toml", rules))) {
            Ok(s) => s,
            Err(e) => panic!("{e:?}"),
        };
        let cfg = format!(
            "{rules}reason = \"hidden files; list them by name\"\n\
             [[hint]]\nkey = [\"find\"]\ntext = \"use fd or rg --files\"\n\
             [[hint]]\nkey = [\"git\"]\ntext = \"git hint\"\n\
             [[hint]]\nkey = [\"git\", \"checkout\"]\ntext = \"use git switch\"\n"
        );
        let with = match settings(&embedded, Some(("c.toml", &cfg))) {
            Ok(s) => s,
            Err(e) => panic!("{e:?}"),
        };
        for cmd in [
            "ls -a",
            "ls -l",
            "find . -name x",
            "git checkout main",
            "git status",
            "ls && find .",
            "\"${X}\" checkout",
        ] {
            let a = respond(&bash(cmd), Ok(&plain));
            let b = respond(&bash(cmd), Ok(&with));
            assert_eq!(decision(&a), decision(&b), "{cmd}");
        }
        let g = |cmd: &str| -> Option<String> {
            let script = parse(cmd.as_bytes()).ok()?;
            let l = &with.loaded;
            match decide(&l.catalog, &l.rules, StartDir::Project, script) {
                Verdict::Allow(_) => None,
                Verdict::Ask(sc, r) | Verdict::Block(sc, r) => {
                    guidance(&r, &sc, l).map(str::to_owned)
                }
            }
        };
        let some = |t: &str| Some(t.to_owned());
        assert_eq!(g("ls -a"), some("hidden files; list them by name"));
        assert_eq!(g("find . -name x"), some("use fd or rg --files"));
        assert_eq!(g("ls && find ."), some("use fd or rg --files"));
        assert_eq!(g("git checkout main"), some("use git switch"));
        assert_eq!(g("git status"), some("git hint"));
        assert_eq!(g("uname"), None);
        assert_eq!(g("\"${X}\" checkout"), None);
        assert_eq!(g("ls -l"), None);
        let r = |cmd: &str| reason(&respond(&bash(cmd), Ok(&with))).to_owned();
        assert!(r("find . -name x").contains("use fd or rg --files"));
    }

    fn allow_reason_for(cfg: &str, cmd: &str) -> (String, Value) {
        let embedded = [Source {
            origin: Origin::Embedded,
            name: "t.toml",
            text: CATALOG,
        }];
        let s = match settings(&embedded, Some(("c.toml", cfg))) {
            Ok(s) => s,
            Err(e) => panic!("{e:?}"),
        };
        let answered = answer(parse_request(&bash(cmd)), Ok(&s), at_root);
        let response = answered.response();
        assert_eq!(decision(&render(response)), Some("allow"), "{cmd}");
        let line = answered.decision.as_ref().map(|d| {
            crate::decision_log::entry(1, answered.command.as_deref(), &d.response, d.class)
        });
        (
            reason(&render(response)).to_owned(),
            line.unwrap_or_default(),
        )
    }

    #[test]
    fn an_allow_that_needs_a_user_row_says_so() {
        let user_row = "[[row]]\nkey = [\"uname\"]\nsource = \"https://example.com\"\n\
                        order = \"permute\"\ndashdash = \"ends\"\n";
        let (user, logged) = allow_reason_for(user_row, "uname");
        assert_eq!(user, AllowKind::UserRow.reason());
        assert_eq!(logged["reason"], AllowKind::UserRow.reason());
        let (embedded, _) = allow_reason_for(user_row, "ls -l");
        assert_eq!(embedded, AllowKind::Catalog.reason());
        let (none, _) = allow_reason_for("", "ls -l");
        assert_eq!(none, AllowKind::Catalog.reason());
        assert_ne!(AllowKind::UserRow.reason(), AllowKind::Catalog.reason());
    }

    #[test]
    fn a_user_row_under_an_embedded_row_names_the_command_it_covers() {
        let cfg = "[[row]]\nkey = [\"ls\", \"x\"]\nsource = \"https://example.com\"\n\
                   order = \"permute\"\ndashdash = \"ends\"\n";
        let c = |cmd: &str| class_of(cfg, &bash(cmd));
        assert_eq!(c("ls x"), Some("allow_user_row"));
        assert_eq!(c("ls -l"), Some("allow"));
        assert_eq!(c("ls -l && ls x"), Some("allow_user_row"));
        let (reason, _) = allow_reason_for(cfg, "ls x");
        assert_eq!(reason, AllowKind::UserRow.reason());
    }

    fn class_of(cfg: &str, stdin: &[u8]) -> Option<&'static str> {
        let embedded = [Source {
            origin: Origin::Embedded,
            name: "t.toml",
            text: CATALOG,
        }];
        let s = match settings(&embedded, Some(("c.toml", cfg))) {
            Ok(s) => s,
            Err(e) => panic!("{e:?}"),
        };
        answer(parse_request(stdin), Ok(&s), at_root)
            .decision
            .map(|d| d.class.as_str())
    }

    #[test]
    fn the_class_names_each_path_to_an_answer() {
        let cfg = "[[row]]\nkey = [\"uname\"]\nsource = \"https://example.com\"\n\
                   order = \"permute\"\ndashdash = \"ends\"\n\
                   [[rule]]\nid = \"ls-a\"\nkey = [\"ls\"]\nopts = [[\"-a\"]]\noutcome = \"ask\"\n";
        let c = |cmd: &str| class_of(cfg, &bash(cmd));
        assert_eq!(c("ls -l"), Some("allow"));
        assert_eq!(c("uname"), Some("allow_user_row"));
        assert_eq!(c("ls -a"), Some("rule_hit"));
        let block =
            "[[rule]]\nid = \"ls-a\"\nkey = [\"ls\"]\nopts = [[\"-a\"]]\noutcome = \"block\"\n";
        assert_eq!(class_of(block, &bash("ls -a")), Some("rule_hit"));
        assert_eq!(c("nothere"), Some("unknown:no_row"));
        assert_eq!(c("ls -z"), Some("unknown:unknown_option"));
        assert_eq!(c("echo $(id)"), Some("parse_refusal:unquoted_dollar"));
        assert_eq!(c("a &"), Some("parse_refusal:background_ampersand"));
        assert_eq!(c(" \n"), Some("empty_command"));
        assert_eq!(class_of(cfg, b"junk"), Some("malformed_input"));
        assert_eq!(class_of(cfg, br#"{"tool_name":"Read"}"#), None);
        assert_eq!(
            class_of("ask_outcome = \"deny\"\n", &bash("nothere")),
            Some("unknown:no_row")
        );
        let errs = [LoadError::OptionLikeKey {
            file: "f".to_owned(),
            item: "row `x`".to_owned(),
        }];
        let loaded = answer(parse_request(&bash("ls")), Err(&errs), at_root);
        assert_eq!(
            loaded.decision.map(|d| d.class.as_str()),
            Some("load_error")
        );
    }

    #[test]
    fn load_failure_denies_bash_only() {
        let errs = [LoadError::OptionLikeKey {
            file: "f".to_owned(),
            item: "row `x`".to_owned(),
        }];
        let v = respond(&bash("ls"), Err(&errs));
        assert_eq!(decision(&v), Some("deny"));
        assert_eq!(decision(&respond(b"junk", Err(&errs))), Some("deny"));
        assert_eq!(
            decision(&respond(br#"{"tool_name":"Read"}"#, Err(&errs))),
            None
        );
    }

    #[test]
    fn oversized_input_is_malformed() {
        let ask = with("ask");
        let mut big = bash("ls");
        big.resize(INPUT_CAP + 1, b' ');
        assert_eq!(decision(&respond(&big, Ok(&ask))), Some("ask"));
    }

    #[test]
    fn an_allow_that_needs_a_warned_code_row_says_so() {
        let rows = "[[row]]\nkey = [\"uname\"]\nsource = \"https://example.com\"\n\
                    order = \"permute\"\ndashdash = \"ends\"\n\
                    [[row]]\nkey = [\"env\"]\nsource = \"https://example.com\"\n\
                    order = \"permute\"\ndashdash = \"ends\"\n";
        let (code, logged) = allow_reason_for(rows, "env");
        assert_eq!(code, AllowKind::UserCodeRow.reason());
        assert_eq!(logged["reason"], AllowKind::UserCodeRow.reason());
        assert_eq!(class_of(rows, &bash("env")), Some("allow_user_code_row"));
        let (plain, _) = allow_reason_for(rows, "uname");
        assert_eq!(plain, AllowKind::UserRow.reason());
        assert_eq!(class_of(rows, &bash("uname")), Some("allow_user_row"));
        let (embedded, _) = allow_reason_for(rows, "ls -l");
        assert_eq!(embedded, AllowKind::Catalog.reason());
        assert_eq!(class_of(rows, &bash("ls -l")), Some("allow"));
        let kinds = [
            AllowKind::Catalog,
            AllowKind::UserRow,
            AllowKind::UserCodeRow,
        ];
        for (i, a) in kinds.iter().enumerate() {
            for b in &kinds[i + 1..] {
                assert_ne!(a.reason(), b.reason());
            }
        }
    }

    #[test]
    fn a_warned_row_anywhere_in_the_script_names_the_risk() {
        let row = |key: &str, runs_code: bool| {
            format!(
                "[[row]]\nkey = {key}\nsource = \"https://example.com\"\n\
                 order = \"permute\"\ndashdash = \"ends\"\nruns_code = {runs_code}\n"
            )
        };
        let rows = [
            row("[\"uname\"]", false),
            row("[\"env\"]", false),
            row("[\"docker\"]", true),
            row("[\"docker\", \"ps\"]", false),
        ]
        .concat();
        let c = |cmd: &str| class_of(&rows, &bash(cmd));
        assert_eq!(c("uname && env"), Some("allow_user_code_row"));
        assert_eq!(c("ls -l | env"), Some("allow_user_code_row"));
        assert_eq!(c("docker ps"), Some("allow_user_code_row"));
        assert_eq!(c("uname"), Some("allow_user_row"));
        assert_eq!(c("ls -l"), Some("allow"));
    }

    #[test]
    fn a_warned_bash_user_row_allows_with_its_own_reason_and_class() {
        let rows = "[[row]]\nkey = [\"uname\"]\nsource = \"https://example.com\"\n\
                    order = \"permute\"\ndashdash = \"ends\"\n\
                    [[row]]\nkey = [\"bash\"]\nsource = \"https://example.com\"\n\
                    order = \"permute\"\ndashdash = \"ends\"\n";
        let (code, logged) = allow_reason_for(rows, "bash");
        let (plain, _) = allow_reason_for(rows, "uname");
        assert_eq!(code, AllowKind::UserCodeRow.reason());
        assert_eq!(logged["reason"], AllowKind::UserCodeRow.reason());
        assert_ne!(
            code, plain,
            "a warned bash row must not read as a plain user row"
        );
        assert_ne!(code, AllowKind::UserRow.reason());
        assert_eq!(class_of(rows, &bash("bash")), Some("allow_user_code_row"));
        assert_eq!(class_of(rows, &bash("uname")), Some("allow_user_row"));
    }
}
