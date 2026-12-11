//! A call that does not start at the project root is decided as if a `cd` had
//! already run on the line. These tests run the real binary against fixture
//! directories built by writing files, not by running git.

#[expect(
    dead_code,
    reason = "each test crate uses only part of the shared helpers"
)]
mod common;

use std::fmt::Debug;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use common::{decision, spawn};
use serde_json::{Value, json};
use tempfile::TempDir;

const ASK: &str = "ask_outcome = \"ask\"\n";
const SANDBOX: &str =
    "ask_outcome = \"ask\"\n[sandbox]\nstrict_heads = [\"git\", \"gh\", \"go\"]\n";

const COMMANDS: &[&str] = &["rm -rf objects refs", "git status", "cargo build", "ls"];

fn ok<T, E: Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{e:?}"),
    }
}

fn dir(path: &Path) {
    ok(fs::create_dir_all(path));
}

fn gitdir_file(at: &Path, target: &Path) {
    dir(at);
    ok(fs::write(
        at.join(".git"),
        format!("gitdir: {}\n", target.display()),
    ));
}

struct Env {
    tmp: TempDir,
}

impl Env {
    fn new() -> Env {
        Env {
            tmp: ok(tempfile::tempdir()),
        }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.tmp.path().join(rel)
    }
}

fn input(command: &str, cwd: Option<&Value>) -> Vec<u8> {
    let mut v = json!({ "tool_name": "Bash", "tool_input": { "command": command } });
    if let (Some(cwd), Some(map)) = (cwd, v.as_object_mut()) {
        map.insert("cwd".to_owned(), cwd.clone());
    }
    v.to_string().into_bytes()
}

fn word(project: Option<&Path>, stdin: &[u8], config: &str) -> String {
    let home = ok(tempfile::tempdir());
    let file = home.path().join("config.toml");
    ok(fs::write(&file, config));
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_shguard"));
    cmd.env("HOME", home.path()).env("SHGUARD_CONFIG", &file);
    match project {
        Some(p) => cmd.env("CLAUDE_PROJECT_DIR", p),
        None => cmd.env_remove("CLAUDE_PROJECT_DIR"),
    };
    let out = spawn(cmd, stdin);
    decision(&out).unwrap_or_default()
}

fn at(project: &Path, cwd: &Path, command: &str, config: &str) -> String {
    let cwd = Value::String(cwd.to_string_lossy().into_owned());
    word(Some(project), &input(command, Some(&cwd)), config)
}

fn assert_each(project: &Path, cwd: &Path, want: &str, config: &str) {
    for command in COMMANDS {
        assert_eq!(
            at(project, cwd, command, config),
            want,
            "`{command}` in {}",
            cwd.display()
        );
    }
}

struct Repo {
    env: Env,
    project: PathBuf,
}

fn repo() -> Repo {
    let env = Env::new();
    let project = env.path("proj");
    dir(&project.join(".git/worktrees/wt"));
    dir(&project.join(".git/modules/submod"));
    dir(&project.join(".claude"));
    dir(&project.join("sub"));
    dir(&project.join("nested/.git"));
    dir(&env.path("other"));
    gitdir_file(&env.path("wt"), &project.join(".git/worktrees/wt"));
    gitdir_file(
        &project.join("submod"),
        &project.join(".git/modules/submod"),
    );
    Repo { env, project }
}

#[test]
fn the_project_root_and_a_worktree_of_its_repository_start_at_the_project() {
    let r = repo();
    for config in [ASK, SANDBOX] {
        assert_each(&r.project, &r.project, "allow", config);
        assert_each(&r.project, &r.env.path("wt"), "allow", config);
    }
}

#[test]
fn any_other_directory_starts_elsewhere() {
    let r = repo();
    for config in [ASK, SANDBOX] {
        for cwd in [
            r.project.join(".git"),
            r.project.join(".claude"),
            r.project.join("sub"),
            r.project.join("submod"),
            r.project.join("nested"),
            r.env.path("other"),
        ] {
            assert_each(&r.project, &cwd, "ask", config);
        }
    }
}

#[test]
fn a_submodule_is_not_a_worktree_of_the_repository() {
    let r = repo();
    let submodule = r.project.join("submod");
    assert_eq!(at(&r.project, &submodule, "ls", ASK), "ask");
    assert_eq!(at(&r.project, &r.env.path("wt"), "ls", ASK), "allow");
}

#[cfg(unix)]
#[test]
fn the_project_reached_through_a_symlink_starts_at_the_project() {
    let r = repo();
    let link = r.env.path("link");
    ok(std::os::unix::fs::symlink(&r.project, &link));
    assert_each(&r.project, &link, "allow", ASK);
    assert_each(&link, &r.project, "allow", ASK);
}

#[test]
fn a_worktree_project_and_another_worktree_of_the_same_repository() {
    let env = Env::new();
    let main = env.path("main");
    dir(&main.join(".git/worktrees/a"));
    dir(&main.join(".git/worktrees/b"));
    gitdir_file(&env.path("a"), &main.join(".git/worktrees/a"));
    gitdir_file(&env.path("b"), &main.join(".git/worktrees/b"));
    assert_each(&env.path("a"), &env.path("b"), "allow", ASK);
    assert_each(&env.path("a"), &env.path("a"), "allow", ASK);
    assert_each(&env.path("a"), &main, "ask", ASK);
    dir(&env.path("sub-of-a"));
    assert_each(&env.path("a"), &env.path("sub-of-a"), "ask", ASK);
}

#[test]
fn a_worktree_of_another_repository_starts_elsewhere() {
    let r = repo();
    let env = Env::new();
    let main = env.path("main");
    dir(&main.join(".git/worktrees/x"));
    gitdir_file(&env.path("x"), &main.join(".git/worktrees/x"));
    assert_each(&r.project, &env.path("x"), "ask", ASK);
}

#[test]
fn a_git_file_that_is_not_one_plain_gitdir_line_starts_elsewhere() {
    let r = repo();
    let target = r.project.join(".git/worktrees/wt");
    let line = format!("gitdir: {}\n", target.display());
    let write = |name: &str, text: String| {
        let at = r.env.path(name);
        dir(&at);
        ok(fs::write(at.join(".git"), text));
        at
    };
    let good = write("good", line.clone());
    assert_eq!(at(&r.project, &good, "ls", ASK), "allow");
    let cases = [
        ("two-lines", format!("{line}gitdir: {}\n", target.display())),
        ("trailing", format!("{line}x")),
        ("no-prefix", target.display().to_string()),
        ("empty", String::new()),
        ("too-big", format!("{line}{}", " ".repeat(5000))),
        (
            "dotdot",
            format!("gitdir: {}\n", target.join("..").join("..").display()),
        ),
        (
            "not-worktrees",
            format!("gitdir: {}\n", r.project.join(".git/other/wt").display()),
        ),
    ];
    for (name, text) in cases {
        let cwd = write(name, text);
        assert_eq!(at(&r.project, &cwd, "ls", ASK), "ask", "{name}");
    }
}

#[cfg(unix)]
#[test]
fn a_git_file_that_is_a_symlink_or_a_directory_starts_elsewhere() {
    let r = repo();
    let linked = r.env.path("linked");
    dir(&linked);
    ok(std::os::unix::fs::symlink(
        r.env.path("wt").join(".git"),
        linked.join(".git"),
    ));
    assert_eq!(at(&r.project, &linked, "ls", ASK), "ask");
}

#[test]
fn a_missing_cwd_or_project_directory_asks_for_relative_paths() {
    let r = repo();
    let cwd = Value::String(r.project.to_string_lossy().into_owned());
    for command in COMMANDS {
        assert_eq!(
            word(Some(&r.project), &input(command, None), ASK),
            "ask",
            "no cwd: `{command}`"
        );
        assert_eq!(
            word(None, &input(command, Some(&cwd)), ASK),
            "ask",
            "no project: `{command}`"
        );
        assert_eq!(at(&r.project, &r.project, command, ASK), "allow");
    }
}

#[test]
fn an_empty_project_directory_counts_as_unset() {
    let r = repo();
    let cwd = Value::String(r.project.to_string_lossy().into_owned());
    let home = ok(tempfile::tempdir());
    let file = home.path().join("config.toml");
    ok(fs::write(&file, ASK));
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_shguard"));
    cmd.env("HOME", home.path())
        .env("SHGUARD_CONFIG", &file)
        .env("CLAUDE_PROJECT_DIR", "");
    let out = spawn(cmd, &input("ls", Some(&cwd)));
    assert_eq!(decision(&out).as_deref(), Some("ask"));
}

#[test]
fn a_relative_cwd_or_project_directory_starts_elsewhere() {
    let r = repo();
    for cwd in ["", ".", "proj", "../proj"] {
        let cwd = Value::String(cwd.to_owned());
        assert_eq!(
            word(Some(&r.project), &input("ls", Some(&cwd)), ASK),
            "ask",
            "{cwd}"
        );
    }
    let abs = Value::String(r.project.to_string_lossy().into_owned());
    assert_eq!(
        word(Some(Path::new("proj")), &input("ls", Some(&abs)), ASK),
        "ask"
    );
    let gone = Value::String(r.env.path("gone").to_string_lossy().into_owned());
    assert_eq!(
        word(Some(&r.project), &input("ls", Some(&gone)), ASK),
        "ask"
    );
}

#[test]
fn a_cwd_that_is_not_a_string_is_malformed() {
    let r = repo();
    for cwd in [json!(null), json!(1), json!(true), json!([]), json!({})] {
        assert_eq!(
            word(Some(&r.project), &input("ls", Some(&cwd)), ASK),
            "ask",
            "{cwd}"
        );
    }
    let read = br#"{"tool_name":"Read","tool_input":{},"cwd":null}"#;
    let home = ok(tempfile::tempdir());
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_shguard"));
    cmd.env("HOME", home.path()).env_remove("SHGUARD_CONFIG");
    assert_eq!(decision(&spawn(cmd, read)), None);
}

#[test]
fn block_does_not_depend_on_where_the_call_starts() {
    let r = repo();
    for config in [ASK, SANDBOX] {
        for cwd in [
            r.project.clone(),
            r.project.join(".git"),
            r.env.path("other"),
        ] {
            assert_eq!(at(&r.project, &cwd, "rm -rf /", config), "deny");
        }
        assert_eq!(word(None, &input("rm -rf /", None), config), "deny");
    }
}

#[test]
fn cd_to_the_absolute_project_path_is_allowed_from_elsewhere() {
    let r = repo();
    let go = format!("cd '{}'", r.project.display());
    for config in [ASK, SANDBOX] {
        assert_eq!(
            at(&r.project, &r.project.join(".git"), &go, config),
            "allow"
        );
        assert_eq!(at(&r.project, &r.env.path("other"), &go, config), "allow");
    }
}
