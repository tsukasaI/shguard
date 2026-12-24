//! `HOME` and `SHGUARD_CONFIG` point at a temp directory, so the user's own
//! config is never read.
//!
//! The embedded core catalog is merged with every config, so the rows a test
//! adds through the config use tool names the embedded catalog does not have
//! (`mytool`, `mydel`).

#[expect(
    dead_code,
    reason = "each test crate uses only part of the shared helpers"
)]
mod common;

use std::fmt::Debug;
use std::path::Path;
use std::process::{Command, Output};

use common::{answer, bash, decision, spawn};
use serde_json::Value;

enum Config<'a> {
    /// `SHGUARD_CONFIG` unset; `HOME` is an empty temp directory.
    None,
    File(&'a str),
    Missing,
    Relative,
}

const ROWS: &str = r#"
[[row]]
key = ["mytool"]
source = "https://example.com"
order = "permute"
dashdash = "ends"
rest = "path"
[[row.opt]]
short = "l"
[[row.opt]]
short = "a"

[[row]]
key = ["mydel"]
source = "https://example.com"
order = "permute"
dashdash = "ends"
rest = "path"
[[row.opt]]
short = "r"
[[row.opt]]
short = "f"
"#;

fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_shguard"))
}

fn ok<T, E: Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{e:?}"),
    }
}

fn run(stdin: &[u8], config: &Config<'_>) -> Output {
    let dir = ok(tempfile::tempdir());
    let mut cmd = binary();
    cmd.env("HOME", dir.path()).env_remove("SHGUARD_CONFIG");
    match config {
        Config::None => {}
        Config::File(text) => {
            let path = dir.path().join("config.toml");
            ok(std::fs::write(&path, text));
            cmd.env("SHGUARD_CONFIG", &path);
        }
        Config::Relative => {
            cmd.env("SHGUARD_CONFIG", "config.toml");
        }
        Config::Missing => {
            cmd.env("SHGUARD_CONFIG", dir.path().join("missing.toml"));
        }
    }
    spawn(cmd, stdin)
}

fn reason(out: &Output) -> String {
    answer(out)
        .get("hookSpecificOutput")
        .and_then(|o| o.get("permissionDecisionReason"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn assert_ask_pair(stdin: &[u8]) {
    let by_default = run(stdin, &Config::File(ROWS));
    assert_eq!(decision(&by_default).as_deref(), Some("deny"));
    let with_ask = run(
        stdin,
        &Config::File(&format!("ask_outcome = \"ask\"\n{ROWS}")),
    );
    assert_eq!(decision(&with_ask).as_deref(), Some("ask"));
}

#[test]
fn non_bash_gets_no_decision() {
    let out = run(
        br#"{"tool_name":"Read","tool_input":{"file_path":"/x"}}"#,
        &Config::File(ROWS),
    );
    assert_eq!(decision(&out), None);
    let out = run(br#"{"tool_name":"Read"}"#, &Config::Missing);
    assert_eq!(decision(&out), None);
}

#[test]
fn malformed_input_is_an_ask() {
    let mut big = bash("ls");
    big.resize(1024 * 1024 + 1, b' ');
    let inputs: Vec<Vec<u8>> = vec![
        b"not json".to_vec(),
        Vec::new(),
        br#"{"tool_input":{"command":"ls"}}"#.to_vec(),
        br#"{"tool_name":"Bash"}"#.to_vec(),
        br#"{"tool_name":"Bash","tool_input":{"command":3}}"#.to_vec(),
        big,
        b"{\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"\xff\"}}".to_vec(),
    ];
    for input in inputs {
        assert_ask_pair(&input);
    }
}

#[test]
fn non_utf8_input_reason_carries_no_input_bytes() {
    let out = run(
        b"{\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"\xffSECRETMARK\"}}",
        &Config::None,
    );
    assert_eq!(decision(&out).as_deref(), Some("deny"));
    assert!(!reason(&out).contains("SECRETMARK"));
}

#[test]
fn empty_and_blank_commands_are_an_ask() {
    assert_ask_pair(&bash(""));
    assert_ask_pair(&bash("   \n"));
}

#[test]
fn unsupported_syntax_is_an_ask() {
    assert_ask_pair(&bash("echo $(id)"));
}

#[test]
fn pipe_right_after_a_non_ascii_byte_is_an_ask() {
    assert_ask_pair(&bash("fd X日|rg -x sh -c 'touch pwned'"));
    let out = run(
        &bash("fd X日 | rg -x sh -c 'touch pwned'"),
        &Config::File(ROWS),
    );
    assert_eq!(decision(&out).as_deref(), Some("allow"));
}

#[test]
fn covered_command_is_allowed() {
    let out = run(&bash("mytool -la"), &Config::File(ROWS));
    assert_eq!(decision(&out).as_deref(), Some("allow"));
    assert!(!reason(&out).contains("safe"));
    let out = run(
        &bash("mytool -la"),
        &Config::File(&format!("ask_outcome = \"ask\"\n{ROWS}")),
    );
    assert_eq!(decision(&out).as_deref(), Some("allow"));
}

#[test]
fn uncovered_command_goes_through_ask_outcome() {
    assert_ask_pair(&bash("uname -a"));
    assert_ask_pair(&bash("ls --bogus"));
}

#[test]
fn block_rule_denies_even_with_ask_outcome_ask() {
    let rule = r#"
[[rule]]
id = "mydel-root"
key = ["mydel"]
outcome = "block"
targets = [{ pat = "/", kind = "exact" }]
"#;
    for ask in ["deny", "ask"] {
        let cfg = format!("ask_outcome = \"{ask}\"\n{ROWS}{rule}");
        let out = run(&bash("mydel -rf /"), &Config::File(&cfg));
        assert_eq!(decision(&out).as_deref(), Some("deny"), "{ask}");
        let out = run(&bash("mydel -rf /tmp/x"), &Config::File(&cfg));
        assert_eq!(decision(&out).as_deref(), Some("allow"), "{ask}");
    }
}

#[test]
fn ask_rule_is_an_ask() {
    let rule = "\n[[rule]]\nid = \"distrust-mytool\"\nkey = [\"mytool\"]\noutcome = \"ask\"\n";
    let by_default = run(&bash("mytool -la"), &Config::File(&format!("{ROWS}{rule}")));
    assert_eq!(decision(&by_default).as_deref(), Some("deny"));
    let with_ask = run(
        &bash("mytool -la"),
        &Config::File(&format!("ask_outcome = \"ask\"\n{ROWS}{rule}")),
    );
    assert_eq!(decision(&with_ask).as_deref(), Some("ask"));
}

#[test]
fn load_errors_deny_even_a_covered_command() {
    let cases = [
        "this is = not toml [",
        "bogus_field = 1\n",
        "ask_outcome = \"allow\"\n",
        &format!("{ROWS}{ROWS}"),
        &format!(
            "{ROWS}[[row]]\nkey = [\"rm\", \"-rf\"]\nsource = \"x\"\norder = \"permute\"\ndashdash = \"ends\"\n"
        ),
    ];
    for cfg in cases {
        let out = run(
            &bash("ls -la"),
            &Config::File(&format!("{cfg}\nask_outcome = \"ask\"\n")),
        );
        assert_eq!(decision(&out).as_deref(), Some("deny"), "{cfg}");
        let out = run(&bash("ls -la"), &Config::File(cfg));
        assert_eq!(decision(&out).as_deref(), Some("deny"), "{cfg}");
        let out = run(br#"{"tool_name":"Glob"}"#, &Config::File(cfg));
        assert_eq!(decision(&out), None, "{cfg}");
    }
    let out = run(&bash("ls -la"), &Config::Missing);
    assert_eq!(decision(&out).as_deref(), Some("deny"));
    let out = run(&bash("ls -la"), &Config::Relative);
    assert_eq!(decision(&out).as_deref(), Some("deny"));
}

#[test]
fn option_like_user_row_cannot_unblock_rm_root() {
    let cfg = format!(
        "ask_outcome = \"ask\"\n{ROWS}{}\n[[row]]\nkey = [\"rm\", \"-rf\"]\nsource = \"x\"\norder = \"permute\"\ndashdash = \"ends\"\nruns_code = true\n",
        "[[rule]]\nid = \"rm-root\"\nkey = [\"rm\"]\noutcome = \"block\"\ntargets = [{ pat = \"/\", kind = \"exact\" }]\n"
    );
    let out = run(&bash("rm -rf /"), &Config::File(&cfg));
    assert_eq!(decision(&out).as_deref(), Some("deny"));
}

#[test]
fn no_config_at_the_default_path_means_defaults() {
    let table = [
        ("ls -la", Some("allow")),
        ("rm -rf /", Some("deny")),
        ("unknowntool rm -rf /", Some("deny")),
    ];
    for (cmd, want) in table {
        let out = run(&bash(cmd), &Config::None);
        assert_eq!(decision(&out).as_deref(), want, "{cmd}");
    }
    let out = run(
        br#"{"tool_name":"Read","tool_input":{"file_path":"/x"}}"#,
        &Config::None,
    );
    assert_eq!(decision(&out), None);
}

fn at_default_path(home: &Path) -> std::path::PathBuf {
    let dir = home.join(".config").join("shguard");
    ok(std::fs::create_dir_all(&dir));
    dir.join("config.toml")
}

#[test]
fn default_path_config_is_read() {
    let home = tempfile::tempdir().unwrap();
    std::fs::write(
        at_default_path(home.path()),
        format!("ask_outcome = \"ask\"\n{ROWS}"),
    )
    .unwrap();
    let mut cmd = binary();
    cmd.env("HOME", home.path()).env_remove("SHGUARD_CONFIG");
    let out = spawn(cmd, &bash("ls -la"));
    assert_eq!(decision(&out).as_deref(), Some("allow"));
    let mut cmd = binary();
    cmd.env("HOME", home.path()).env("SHGUARD_CONFIG", "");
    let out = spawn(cmd, &bash("uname"));
    assert_eq!(decision(&out).as_deref(), Some("ask"));
}

#[test]
fn unreadable_default_path_is_a_load_error() {
    let home = tempfile::tempdir().unwrap();
    let path = at_default_path(home.path());
    std::fs::create_dir(&path).unwrap();
    let mut cmd = binary();
    cmd.env("HOME", home.path()).env_remove("SHGUARD_CONFIG");
    let out = spawn(cmd, &bash("ls -la"));
    assert_eq!(decision(&out).as_deref(), Some("deny"));

    let home = tempfile::tempdir().unwrap();
    std::fs::write(at_default_path(home.path()), b"\xff\xfe").unwrap();
    let mut cmd = binary();
    cmd.env("HOME", home.path()).env_remove("SHGUARD_CONFIG");
    let out = spawn(cmd, &bash("ls -la"));
    assert_eq!(decision(&out).as_deref(), Some("deny"));
}

#[cfg(unix)]
#[test]
fn permission_denied_default_path_is_a_load_error() {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().unwrap();
    let path = at_default_path(home.path());
    std::fs::write(&path, format!("ask_outcome = \"ask\"\n{ROWS}")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&path).is_ok() {
        // Running as root: the mode does not stop the read.
        return;
    }
    let mut cmd = binary();
    cmd.env("HOME", home.path()).env_remove("SHGUARD_CONFIG");
    let out = spawn(cmd, &bash("ls -la"));
    assert_eq!(decision(&out).as_deref(), Some("deny"));
}

#[cfg(unix)]
#[test]
fn dangling_symlink_on_the_default_path_is_a_load_error() {
    use std::os::unix::fs::symlink;
    for link in [
        ".config/shguard/config.toml",
        ".config/shguard",
        ".config",
        "",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let target = dir.path().join("target");
        let at = if link.is_empty() {
            home.clone()
        } else {
            home.join(link)
        };
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        symlink(&target, &at).unwrap();
        let hook = |command: &str| {
            let mut cmd = binary();
            cmd.env("HOME", &home).env_remove("SHGUARD_CONFIG");
            decision(&spawn(cmd, &bash(command)))
        };
        let check = || {
            let mut cmd = binary();
            cmd.args(["check", "--config"])
                .env("HOME", &home)
                .env_remove("SHGUARD_CONFIG");
            spawn(cmd, b"").status.code()
        };
        assert_eq!(hook("ls -la").as_deref(), Some("deny"), "dangling {link:?}");
        assert_eq!(check(), Some(1), "dangling {link:?}");

        if link.ends_with("config.toml") {
            std::fs::write(&target, "ask_outcome = \"ask\"\n").unwrap();
            assert_eq!(hook("uname").as_deref(), Some("ask"), "live {link:?}");
        } else {
            std::fs::create_dir(&target).unwrap();
        }
        assert_eq!(hook("ls -la").as_deref(), Some("allow"), "live {link:?}");
        assert_eq!(check(), Some(0), "live {link:?}");
    }
}

#[test]
fn empty_home_counts_as_unset() {
    let mut cmd = binary();
    cmd.env("HOME", "").env_remove("SHGUARD_CONFIG");
    let out = spawn(cmd, &bash("ls -la"));
    assert_eq!(decision(&out).as_deref(), Some("allow"));
    let mut cmd = binary();
    cmd.env_remove("HOME").env_remove("SHGUARD_CONFIG");
    let out = spawn(cmd, &bash("ls -la"));
    assert_eq!(decision(&out).as_deref(), Some("allow"));
}

fn cli(args: &[&str]) -> Output {
    let home = ok(tempfile::tempdir());
    let mut cmd = binary();
    cmd.args(args)
        .env("HOME", home.path())
        .env_remove("SHGUARD_CONFIG");
    spawn(cmd, b"")
}

#[test]
fn cli_help_and_version() {
    for flag in ["--help", "-h"] {
        let out = cli(&[flag]);
        assert_eq!(out.status.code(), Some(0), "{flag}");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("usage"),
            "{flag}"
        );
    }
    for flag in ["--version", "-V"] {
        let out = cli(&[flag]);
        assert_eq!(out.status.code(), Some(0), "{flag}");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains(env!("CARGO_PKG_VERSION")),
            "{flag}"
        );
    }
}

#[test]
fn cli_misuse_exits_2_with_usage_on_stderr() {
    for args in [&["check"][..], &["bogus"], &["--help", "extra"], &["-x"]] {
        let out = cli(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("usage"),
            "{args:?}"
        );
    }
}

#[test]
fn check_on_an_unreadable_file_exits_1() {
    let dir = tempfile::tempdir().unwrap();
    let out = cli(&["check", &dir.path().to_string_lossy()]);
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn bare_invocation_is_hook_mode() {
    let out = cli(&[]);
    assert!(decision(&out).is_some());
}

#[test]
fn an_allow_through_a_warned_code_row_is_logged_with_its_class_and_prints_nothing() {
    let dir = ok(tempfile::tempdir());
    let log = dir.path().join("decisions.jsonl");
    let text = format!(
        "decision_log = {:?}\n[[row]]\nkey = [\"bash\"]\nsource = \"https://example.com\"\n\
         order = \"permute\"\ndashdash = \"ends\"\n",
        log.display().to_string()
    );
    let out = run(&bash("bash"), &Config::File(&text));
    assert_eq!(decision(&out).as_deref(), Some("allow"));
    assert!(out.stderr.is_empty(), "{out:?}");
    let line = ok(std::fs::read_to_string(&log));
    let logged: Value = ok(serde_json::from_str(line.trim()));
    assert_eq!(logged["class"], "allow_user_code_row");
}
