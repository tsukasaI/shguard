//! With `ask_outcome = "ask"` the wire word tells the decisions apart: `allow`,
//! `ask` (an Ask or a command outside the parsed subset) and `deny` (a Block).

use proptest::prelude::{Just, Strategy, prop_oneof};
use proptest::test_runner::{Config, TestCaseError, TestRunner};
use serde_json::{Value, json};
use shguard::catalog::{EMBEDDED, LoadError};
use shguard::config::{self, Settings, settings};
use shguard::hook::{parse_request, render};
use shguard::respond::answer;
use shguard_kernel::decide::StartDir;

const DEFAULT: &str = "ask_outcome = \"ask\"\n";
const SANDBOX: &str =
    "ask_outcome = \"ask\"\n[sandbox]\nstrict_heads = [\"git\", \"gh\", \"go\"]\n";

fn at_root(_cwd: Option<&str>) -> StartDir {
    StartDir::Project
}

fn load(text: &str) -> Settings {
    match settings(
        EMBEDDED,
        Some(config::File {
            name: "c.toml",
            text,
        }),
    ) {
        Ok(s) => s,
        Err(e) => panic!("{e:?}"),
    }
}

fn input(cmd: &str, opt_out: Option<bool>) -> Vec<u8> {
    let mut tool_input = json!({ "command": cmd });
    if let (Some(flag), Some(map)) = (opt_out, tool_input.as_object_mut()) {
        map.insert("dangerouslyDisableSandbox".to_owned(), Value::Bool(flag));
    }
    json!({ "tool_name": "Bash", "tool_input": tool_input })
        .to_string()
        .into_bytes()
}

fn word(s: &Settings, cmd: &str, opt_out: Option<bool>) -> String {
    let answered = answer(parse_request(&input(cmd, opt_out)), Ok(s), at_root);
    wire_word(&render(answered.response()), cmd)
}

fn wire_word(v: &Value, cmd: &str) -> String {
    match v
        .get("hookSpecificOutput")
        .and_then(|o| o.get("permissionDecision"))
        .and_then(Value::as_str)
    {
        Some(w) => w.to_owned(),
        None => panic!("no decision for `{cmd}`"),
    }
}

const RELAXED_ALLOW: &[&str] = &[
    "pnpm install",
    "bun test",
    "ls && pnpm i",
    "./scripts/build.sh",
    "cargo2 build",
    "echo hi | pnpm run lint",
    "make test",
    "tsc --noEmit",
    "eslint src",
    "make semver",
    "timeout 5 make test",
    "make 'doas ls'",
    "\\make test",
    "make opener",
    "timeout 5 make shortcut",
    "make automate",
    "timeout 5 make traps",
    "npx prettier --check src",
    "timeout 5 make nix-shells",
];

const SAME: &[(&str, &str)] = &[
    ("go test", "ask"),
    ("ghq get x", "ask"),
    ("gofmt -l .", "ask"),
    ("pnpm exec gh pr list", "ask"),
    ("pnpm rm x", "ask"),
    ("/usr/bin/git reset --hard", "ask"),
    ("/usr/bin/GIT push", "ask"),
    ("/bin/rm -rf .git", "ask"),
    ("RM -rf .git", "ask"),
    ("/usr/bin/env rm -rf .git", "ask"),
    ("env gh pr list", "ask"),
    ("command gh pr list", "ask"),
    ("g''h pr list", "allow"),
    ("\"gh\" pr list", "allow"),
    ("./gh pr list", "ask"),
    ("GH pr list", "ask"),
    ("\\time rm -rf .git", "ask"),
    ("noglob rm -rf .git", "ask"),
    ("=rm -rf .git", "ask"),
    ("\"${X}\" install", "ask"),
    ("pnpm add \"${P}\"", "ask"),
    ("xargs rm -rf x", "ask"),
    ("timeout 5 git push --force", "ask"),
    ("bash -c 'rm -rf ~'", "ask"),
    ("find . -delete", "ask"),
    ("pushd /x && git status", "ask"),
    ("rm --bogus -rf ~", "ask"),
    ("git reset --hard", "ask"),
    ("ls -z", "ask"),
    ("rg x ~", "ask"),
    ("gofmt -l x", "ask"),
    ("find x -delete", "ask"),
    ("pnpm dlx gh pr list", "ask"),
    ("export GIT_SSH_COMMAND='rm -rf /'; git fetch", "ask"),
    ("git status && pnpm test", "ask"),
    ("baſh -c x", "ask"),
    ("ſsh host", "ask"),
    ("env =rm -rf .git", "ask"),
    ("nice =git push --force", "ask"),
    ("env '=rm' -rf .git", "ask"),
    ("'=rm' -rf .git", "ask"),
    ("nice '=git' push --force", "ask"),
    ("cp x =cargo", "ask"),
    ("cp x '=cargo'", "allow"),
    ("cp x \"\"=cargo", "ask"),
    ("rm -rf \"\"~", "ask"),
    ("rm -r ''~/Documents", "ask"),
    ("rm -r \"\"''~root", "ask"),
    ("cp x \"\"~/.zshrc", "ask"),
    ("cat ''~/notes", "ask"),
    ("git push ''~/x main", "ask"),
    ("git fetch \"\"~/x", "ask"),
    ("pnpm run ''~/x", "ask"),
    ("rm \"\"a~", "allow"),
    ("rm ''a=b", "allow"),
    ("rm -rf .gitt#", "ask"),
    ("cp evil .gitt#/config", "ask"),
    ("rm -r sub/^keep", "ask"),
    ("git show HEAD^", "ask"),
    ("git show 'HEAD^'", "allow"),
    ("pnpm run a#b", "ask"),
    ("pnpm run a^b", "ask"),
    ("cp p/* .", "ask"),
    ("cp p/{a,b} .", "ask"),
    ("noglob cd /x && git status", "ask"),
    ("mksh -c 'rm -rf /'", "ask"),
    ("podman ps", "ask"),
    ("env -S 'a.b=c rm -rf ~'", "ask"),
    ("ssh host ls", "ask"),
    ("docker ps", "ask"),
    ("kubectl get pods", "ask"),
    ("socat - TCP:x:1", "ask"),
    ("tmux send-keys -t x ls Enter", "ask"),
    ("screen -ls", "ask"),
    ("sudo ls", "ask"),
    ("doas ls", "ask"),
    ("SUDO ls", "ask"),
    ("/usr/bin/sudo ls", "ask"),
    ("nice sudo ls", "ask"),
    ("launchctl list", "ask"),
    ("launchctl submit -l x -- /bin/sh -c id", "ask"),
    ("Launchctl list", "ask"),
    ("/bin/launchctl list", "ask"),
    ("xargs doas ls", "ask"),
    ("timeout 1 launchctl list", "ask"),
    ("sudoedit x", "ask"),
    ("launchctl submit -l x -- /usr/bin/touch p", "ask"),
    ("launchctl bootstrap gui/501 x.plist", "ask"),
    ("d''oas ls", "ask"),
    ("\"doas\" ls", "ask"),
    ("crontab jobs.txt", "ask"),
    ("at now", "ask"),
    ("batch", "ask"),
    ("systemd-run --user touch p", "ask"),
    ("systemctl --user start x", "ask"),
    ("run0 id", "ask"),
    ("pkexec id", "ask"),
    ("watch 'doas ls'", "ask"),
    ("flock /tmp/l -c 'sudo ls'", "ask"),
    ("parallel ::: 'launchctl list'", "ask"),
    ("script -qc ls /dev/null", "ask"),
    ("expect -c 'spawn ls'", "ask"),
    ("nice crontab x", "ask"),
    ("Crontab jobs.txt", "ask"),
    ("/usr/bin/crontab jobs.txt", "ask"),
    ("/usr/bin/at now", "ask"),
    ("SYSTEMCTL --user start x", "ask"),
    ("\"watch\" 'doas ls'", "ask"),
    ("w''atch 'doas ls'", "ask"),
    ("\\pkexec id", "ask"),
    ("timeout 5 at now", "ask"),
    ("nice -- crontab x", "ask"),
    ("sem 'doas ls'", "ask"),
    ("sg grp -c 'doas ls'", "ask"),
    ("hyperfine 'doas ls'", "ask"),
    ("entr -s 'doas ls'", "ask"),
    (
        "osascript -e 'tell app \"Terminal\" to do script \"ls\"'",
        "ask",
    ),
    ("sem --version", "ask"),
    ("sg grp -c ls", "ask"),
    ("hyperfine 'sleep 0'", "ask"),
    ("entr -h", "ask"),
    ("osascript -e 'return 1'", "ask"),
    ("SEM 'doas ls'", "ask"),
    ("Sg grp -c 'doas ls'", "ask"),
    ("Hyperfine 'doas ls'", "ask"),
    ("ENTR -s 'doas ls'", "ask"),
    ("OSAScript -e 'return 1'", "ask"),
    ("/usr/bin/sem 'doas ls'", "ask"),
    ("/usr/bin/sg grp -c ls", "ask"),
    ("/opt/homebrew/bin/hyperfine 'doas ls'", "ask"),
    ("/opt/homebrew/bin/entr -s 'doas ls'", "ask"),
    ("/usr/bin/osascript -e 'return 1'", "ask"),
    ("\"sem\" 'doas ls'", "ask"),
    ("h''yperfine 'doas ls'", "ask"),
    ("\\entr -s 'doas ls'", "ask"),
    ("timeout 5 sem 'doas ls'", "ask"),
    ("timeout 5 sg grp -c 'doas ls'", "ask"),
    ("timeout 5 hyperfine 'doas ls'", "ask"),
    ("nice entr -s 'doas ls'", "ask"),
    ("timeout 5 osascript -e 'return 1'", "ask"),
    ("genv -S 'sudo ls'", "ask"),
    ("genv -S 'bash -c ls'", "ask"),
    ("genv ls", "ask"),
    ("GENV ls", "ask"),
    ("/opt/homebrew/bin/genv ls", "ask"),
    ("timeout 5 genv -S 'doas ls'", "ask"),
    ("trap 'sudo ls' EXIT", "ask"),
    ("trap 'doas ls' INT TERM", "ask"),
    ("trap - EXIT", "ask"),
    ("TRAP 'sudo ls' EXIT", "ask"),
    ("t''rap 'sudo ls' EXIT", "ask"),
    ("ls && trap 'sudo ls' EXIT", "ask"),
    ("make trap", "ask"),
    ("pwsh-lts -c 'doas ls'", "ask"),
    ("timeout 5 pwsh-lts -c 'doas ls'", "ask"),
    ("timeout 5 pwsh-preview -c 'doas ls'", "ask"),
    ("timeout 5 PWSH-LTS -c 'doas ls'", "ask"),
    ("timeout 5 pwsh -c 'doas ls'", "ask"),
    ("nix-shell --run 'rm -rf /'", "ask"),
    ("nix-shell -p jq --command 'doas ls'", "ask"),
    ("nix-shell", "ask"),
    ("NIX-SHELL --run 'doas ls'", "ask"),
    (
        "/nix/var/nix/profiles/default/bin/nix-shell --run ls",
        "ask",
    ),
    ("nix''-shell --run 'doas ls'", "ask"),
    ("timeout 5 nix-shell --run 'doas ls'", "ask"),
    ("ls | nix-shell --run 'doas ls'", "ask"),
    ("make nix-shell", "ask"),
    ("semgrep scan", "ask"),
    ("sgdisk -p x", "ask"),
    ("./entrypoint.sh", "ask"),
    ("make sg", "ask"),
    ("make src/SEM", "ask"),
    ("open -a Terminal x.sh", "ask"),
    ("open x.command", "ask"),
    ("OPEN x", "ask"),
    ("Open x", "ask"),
    ("/usr/bin/open x", "ask"),
    ("\"open\" x", "ask"),
    ("o''pen x", "ask"),
    ("\\open x", "ask"),
    ("timeout 5 open x", "ask"),
    ("nice open x", "ask"),
    ("shortcuts run x", "ask"),
    ("shortcuts list", "ask"),
    ("SHORTCUTS run x", "ask"),
    ("/usr/bin/shortcuts run x", "ask"),
    ("timeout 5 shortcuts run x", "ask"),
    ("nice shortcuts run x", "ask"),
    ("automator x.workflow", "ask"),
    ("AUTOMATOR x.workflow", "ask"),
    ("/usr/bin/automator x", "ask"),
    ("timeout 5 automator x", "ask"),
    ("nice automator x", "ask"),
    ("openssl version", "ask"),
    ("opencode", "ask"),
    ("make open", "ask"),
    ("make OPEN", "ask"),
    ("make shortcuts", "ask"),
    ("make automator", "ask"),
    ("openapi-generator generate", "ask"),
    ("openai", "ask"),
    ("openstack server list", "ask"),
    ("open-x", "ask"),
    ("pnpm open", "ask"),
    ("npx cypress open", "ask"),
    ("pnpm test && rg open src", "ask"),
    ("./script.sh", "ask"),
    ("node tools/watch", "ask"),
    ("make watch", "ask"),
    ("pnpm watch", "ask"),
    ("npm run watch", "ask"),
    ("eslint .", "ask"),
    ("pnpm exec tsc", "ask"),
    ("shellcheck x.sh", "ask"),
    ("atuin search", "ask"),
    ("atop", "ask"),
    ("watchexec ls", "ask"),
    ("watchman", "ask"),
    ("rm -rf -- ~", "deny"),
    ("echo $(id)", "ask"),
    ("ls", "allow"),
    ("git status", "allow"),
];

#[test]
fn relaxed_mode_allows_only_what_the_default_asks_and_nothing_strict() {
    let plain = load(DEFAULT);
    let relaxed = load(SANDBOX);
    for cmd in RELAXED_ALLOW {
        assert_eq!(word(&plain, cmd, None), "ask", "default `{cmd}`");
        assert_eq!(word(&relaxed, cmd, None), "allow", "sandbox `{cmd}`");
    }
    let mut wrong = Vec::new();
    for (cmd, want) in SAME {
        let got = (word(&plain, cmd, None), word(&relaxed, cmd, None));
        if got.0 != *want || got.1 != *want {
            wrong.push(format!(
                "`{cmd}`: want {want}, default {}, sandbox {}",
                got.0, got.1
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn opting_out_of_the_sandbox_turns_the_relaxation_off() {
    let plain = load(DEFAULT);
    let relaxed = load(SANDBOX);
    for cmd in RELAXED_ALLOW {
        assert_eq!(word(&relaxed, cmd, Some(true)), "ask", "`{cmd}`");
        assert_eq!(word(&relaxed, cmd, Some(false)), "allow", "`{cmd}`");
        assert_eq!(word(&plain, cmd, Some(true)), "ask", "`{cmd}`");
    }
    assert_eq!(word(&relaxed, "ls", Some(true)), "allow");
}

#[test]
fn a_non_boolean_opt_out_is_an_ask() {
    let relaxed = load(SANDBOX);
    let bad = json!({
        "tool_name": "Bash",
        "tool_input": { "command": "pnpm install", "dangerouslyDisableSandbox": "true" },
    })
    .to_string()
    .into_bytes();
    let answered = answer(parse_request(&bad), Ok(&relaxed), at_root);
    assert_eq!(
        wire_word(&render(answered.response()), "pnpm install"),
        "ask"
    );
}

#[test]
fn a_relaxed_allow_has_its_own_class() {
    let relaxed = load(SANDBOX);
    let class = |cmd: &str| {
        answer(parse_request(&input(cmd, None)), Ok(&relaxed), at_root)
            .decision
            .map(|d| d.class.as_str())
    };
    assert_eq!(class("pnpm install"), Some("allow_relaxed"));
    assert_eq!(class("ls"), Some("allow"));
    assert_eq!(class("ls && pnpm i"), Some("allow_relaxed"));
    assert_eq!(class("ghq get x"), Some("unknown:no_row"));
}

fn elsewhere(_cwd: Option<&str>) -> StartDir {
    StartDir::Elsewhere
}

fn word_from(s: &Settings, cmd: &str, start_of: fn(Option<&str>) -> StartDir) -> String {
    let answered = answer(parse_request(&input(cmd, None)), Ok(s), start_of);
    wire_word(&render(answered.response()), cmd)
}

#[test]
fn a_relative_path_beside_a_relaxed_command_asks_away_from_the_project_root() {
    let relaxed = load(SANDBOX);
    let beside = "pnpm i ; cat rel.txt";
    assert_eq!(word_from(&relaxed, beside, elsewhere), "ask");
    assert_eq!(word_from(&relaxed, beside, at_root), "allow");
    assert_eq!(
        word_from(&relaxed, "pnpm i ; cat /etc/hosts", elsewhere),
        "allow"
    );
}

#[test]
fn a_pipe_into_ask_rule_asks_only_for_the_command_a_pipe_feeds() {
    let relaxed = load(&format!(
        "{SANDBOX}[[rule]]\nid = \"piped-cat\"\nscope = \"pipe_into\"\nkey = [\"cat\"]\noutcome = \"ask\"\n"
    ));
    assert_eq!(word(&relaxed, "pnpm run x | cat f", None), "ask");
    assert_eq!(
        word(&relaxed, "pnpm run x | pnpm run y | cat f", None),
        "ask"
    );
    assert_eq!(word(&relaxed, "cat f | pnpm i", None), "allow");
    assert_eq!(word(&relaxed, "pnpm run x && cat f", None), "allow");
}

#[test]
fn a_relative_path_after_a_user_row_that_changes_directory_asks() {
    let relaxed = load(&format!(
        "{SANDBOX}[[row]]\nkey = [\"jump\"]\nsource = \"https://example.com\"\n\
         order = \"strict\"\ndashdash = \"ends\"\npositionals = [\"path\"]\nchanges_cwd = true\n"
    ));
    assert_eq!(
        word(&relaxed, "jump /x && pnpm i && cat rel.txt", None),
        "ask"
    );
    assert_eq!(
        word(&relaxed, "jump /x && pnpm i && cat /etc/hosts", None),
        "allow"
    );
    assert_eq!(word(&relaxed, "pnpm i && cat rel.txt", None), "allow");
}

fn first_error(text: &str) -> LoadError {
    match settings(
        EMBEDDED,
        Some(config::File {
            name: "c.toml",
            text,
        }),
    ) {
        Ok(_) => panic!("`{text}` loads"),
        Err(mut e) => e.errors.remove(0),
    }
}

#[test]
fn the_sandbox_table_is_checked() {
    for text in [
        "[sandbox]\nstrict_heads = []\n",
        "[sandbox]\nstrict_heads = [\"\"]\n",
        "[sandbox]\nstrict_heads = [\"/usr/bin/git\"]\n",
        "[sandbox]\nstrict_heads = [\"git/\"]\n",
        "[sandbox]\nstrict_heads = [\"-git\"]\n",
        "[sandbox]\nstrict_heads = [\"+git\"]\n",
        "[sandbox]\nstrict_heads = [\"git\", \"\"]\n",
        "[sandbox]\nstrict_heads = [\"go get\"]\n",
        "[sandbox]\nstrict_heads = [\" go\"]\n",
        "[sandbox]\nstrict_heads = [\"go \"]\n",
        "[sandbox]\nstrict_heads = [\"gh:*\"]\n",
        "[sandbox]\nstrict_heads = [\"a\\nb\"]\n",
        "[sandbox]\nstrict_heads = [\"caf\u{e9}\"]\n",
    ] {
        assert!(
            matches!(
                first_error(text),
                LoadError::EmptySandboxHeads { .. } | LoadError::BadSandboxHead { .. }
            ),
            "{text}"
        );
    }
    for text in [
        "[sandbox]\n",
        "[sandbox]\nstrict_heads = \"git\"\n",
        "[sandbox]\nstrict_heads = [\"git\"]\nbogus = 1\n",
        "[sandbox]\nstrict_heads = [1]\n",
    ] {
        assert!(
            matches!(first_error(text), LoadError::Toml { .. }),
            "{text}"
        );
    }
}

#[test]
fn strict_heads_in_effect_are_the_config_the_never_relaxed_and_the_block_heads() {
    let s = load("[sandbox]\nstrict_heads = [\"GH\", \"go\"]\n");
    let Some(strict) = &s.sandbox else {
        panic!("the mode is on");
    };
    let heads: Vec<String> = strict
        .heads()
        .iter()
        .map(|h| String::from_utf8_lossy(h).into_owned())
        .collect();
    for h in [
        "gh",
        "go",
        "bash",
        "find",
        "pushd",
        "rm",
        "cp",
        "git",
        "sudo",
        "doas",
        "launchctl",
        "crontab",
        "at",
        "batch",
        "systemd-run",
        "systemctl",
        "run0",
        "pkexec",
        "watch",
        "flock",
        "parallel",
        "script",
        "expect",
        "sem",
        "sg",
        "hyperfine",
        "entr",
        "osascript",
        "open",
        "shortcuts",
        "automator",
        "genv",
        "trap",
        "pwsh-lts",
        "pwsh-preview",
        "nix-shell",
    ] {
        assert!(heads.iter().any(|x| x == h), "{h} in {heads:?}");
    }
    assert!(!heads.iter().any(|x| x == "GH"), "heads are lowercased");
    assert!(load(DEFAULT).sandbox.is_none());
}

#[test]
fn a_user_block_rule_head_becomes_strict() {
    let cfg = "ask_outcome = \"ask\"\n[sandbox]\nstrict_heads = [\"go\"]\n\
               [[row]]\nkey = [\"deploy\"]\nsource = \"https://example.com\"\n\
               order = \"permute\"\ndashdash = \"ends\"\nrest = \"path\"\n\
               [[rule]]\nid = \"no-deploy\"\nkey = [\"deploy\"]\noutcome = \"block\"\n";
    let s = load(cfg);
    assert_eq!(word(&s, "pnpm deploy", None), "ask");
    assert_eq!(word(&s, "pnpm install", None), "allow");
    assert_eq!(word(&s, "deploy x", None), "deny");
}

#[test]
fn a_user_row_for_a_never_relaxed_head_allows_it_but_relaxes_nothing_beside_it() {
    let with_row = |head: &str| {
        load(&format!(
            "{SANDBOX}[[row]]\nkey = [\"{head}\"]\nsource = \"https://example.com\"\n\
             order = \"permute\"\ndashdash = \"ends\"\n"
        ))
    };
    let strict = with_row("nix-shell");
    assert_eq!(word(&strict, "nix-shell", None), "allow");
    assert_eq!(word(&strict, "nix-shell && make test", None), "ask");
    let other = with_row("deploy");
    assert_eq!(word(&other, "deploy && make test", None), "allow");
}

#[test]
fn a_user_row_head_is_known_whatever_its_case() {
    let cfg = "ask_outcome = \"ask\"\n[sandbox]\nstrict_heads = [\"go\"]\n\
               [[row]]\nkey = [\"Deploy\"]\nsource = \"https://example.com\"\n\
               order = \"permute\"\ndashdash = \"ends\"\nrest = \"path\"\n";
    let s = load(cfg);
    assert_eq!(word(&s, "Deploy --unlisted x", None), "ask");
    assert_eq!(word(&s, "deploy --unlisted x", None), "ask");
}

fn rank(w: &str) -> u8 {
    match w {
        "allow" => 0,
        "ask" => 1,
        _ => 2,
    }
}

fn command() -> impl Strategy<Value = String> {
    let head = prop_oneof![
        Just("ls"),
        Just("cat"),
        Just("echo"),
        Just("rm"),
        Just("git"),
        Just("gh"),
        Just("ghq"),
        Just("go"),
        Just("pnpm"),
        Just("bun"),
        Just("env"),
        Just("timeout"),
        Just("find"),
        Just("cd"),
        Just("pushd"),
        Just("/usr/bin/GIT"),
        Just("./run.sh"),
        Just("\"$X\""),
    ];
    let arg = prop_oneof![
        Just("-l"),
        Just("-rf"),
        Just("-f"),
        Just("--bogus"),
        Just("x"),
        Just("."),
        Just(".git"),
        Just("/"),
        Just("~"),
        Just("push"),
        Just("status"),
        Just("install"),
        Just("rm"),
        Just("gh"),
        Just("\"$Y\""),
    ];
    let one = (head, proptest::collection::vec(arg, 0..4))
        .prop_map(|(h, args)| format!("{h} {}", args.join(" ")));
    let sep = prop_oneof![Just(" && "), Just(" || "), Just(" | "), Just("; ")];
    (one.clone(), proptest::collection::vec((sep, one), 0..3)).prop_map(|(first, rest)| {
        let mut line = first;
        for (s, c) in rest {
            line.push_str(s);
            line.push_str(&c);
        }
        line
    })
}

#[test]
fn relaxing_never_raises_a_decision_and_never_changes_a_block() {
    let plain = load(DEFAULT);
    let few = load("ask_outcome = \"ask\"\n[sandbox]\nstrict_heads = [\"git\"]\n");
    let many = load(
        "ask_outcome = \"ask\"\n[sandbox]\nstrict_heads = [\"git\", \"gh\", \"go\", \"pnpm\", \"bun\"]\n",
    );
    let mut runner = TestRunner::new(Config {
        cases: 2000,
        failure_persistence: None,
        ..Config::default()
    });
    let outcome = runner.run(&command(), |cmd| {
        let d = word(&plain, &cmd, None);
        let a = word(&few, &cmd, None);
        let b = word(&many, &cmd, None);
        if (d == "deny") != (a == "deny") || (d == "deny") != (b == "deny") {
            return Err(TestCaseError::fail(format!("block changed: {cmd}")));
        }
        if rank(&a) > rank(&d) || rank(&b) > rank(&d) {
            return Err(TestCaseError::fail(format!("raised: {cmd}")));
        }
        if rank(&a) > rank(&b) {
            return Err(TestCaseError::fail(format!("more heads, lower: {cmd}")));
        }
        Ok(())
    });
    if let Err(e) = outcome {
        panic!("{e}");
    }
}
