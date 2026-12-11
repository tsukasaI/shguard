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

type GitText = dyn Fn(&Path) -> String;

/// A linked worktree as git writes it: `at/.git` points at `admin`, and
/// `admin/gitdir` points back at `at/.git`.
fn linked(at: &Path, admin: &Path) {
    gitdir_file(at, admin);
    dir(admin);
    ok(fs::write(
        admin.join("gitdir"),
        format!("{}\n", at.join(".git").display()),
    ));
}

struct Env {
    _tmp: TempDir,
    root: PathBuf,
}

impl Env {
    fn new() -> Env {
        let tmp = ok(tempfile::tempdir());
        let root = ok(fs::canonicalize(tmp.path()));
        Env { _tmp: tmp, root }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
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
    word_in(project, stdin, config, None)
}

fn word_in(
    project: Option<&Path>,
    stdin: &[u8],
    config: &str,
    current_dir: Option<&Path>,
) -> String {
    let home = ok(tempfile::tempdir());
    let file = home.path().join("config.toml");
    ok(fs::write(&file, config));
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_shguard"));
    cmd.env("HOME", home.path()).env("SHGUARD_CONFIG", &file);
    if let Some(dir) = current_dir {
        cmd.current_dir(dir);
    }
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
    linked(&env.path("wt"), &project.join(".git/worktrees/wt"));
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
    let in_worktree = r.env.path("wt/src");
    dir(&in_worktree);
    let fake_common = r.project.join("fake");
    linked(&fake_common, &r.project.join("bare/worktrees/x"));
    for config in [ASK, SANDBOX] {
        for cwd in [
            r.project.join(".git"),
            r.project.join(".git/worktrees/wt"),
            r.project.join(".claude"),
            r.project.join("sub"),
            r.project.join("submod"),
            r.project.join("nested"),
            r.env.path("other"),
            r.env.path(""),
            PathBuf::from("/"),
            in_worktree.clone(),
            fake_common.clone(),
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
    linked(&env.path("a"), &main.join(".git/worktrees/a"));
    linked(&env.path("b"), &main.join(".git/worktrees/b"));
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
    linked(&env.path("x"), &main.join(".git/worktrees/x"));
    assert_each(&r.project, &env.path("x"), "ask", ASK);
}

#[test]
fn a_git_file_that_is_not_one_plain_gitdir_line_starts_elsewhere() {
    let r = repo();
    let admin_of = |name: &str, group: &str| r.project.join(".git").join(group).join(name);
    // Each case has its own admin directory whose `gitdir` names the case's
    // `.git`, so only the `.git` text is wrong.
    let write = |name: &str, group: &str, text: &dyn Fn(&Path) -> String| {
        let cwd = r.env.path(name);
        let admin = admin_of(name, group);
        dir(&cwd);
        dir(&admin);
        ok(fs::write(
            admin.join("gitdir"),
            format!("{}\n", cwd.join(".git").display()),
        ));
        ok(fs::write(cwd.join(".git"), text(&admin)));
        cwd
    };
    fn line(a: &Path) -> String {
        format!("gitdir: {}\n", a.display())
    }
    let good = write("good", "worktrees", &line);
    assert_eq!(at(&r.project, &good, "ls", ASK), "allow");
    let cases: [(&str, &str, &GitText); 5] = [
        ("two-lines", "worktrees", &|a| {
            format!("{}{}", line(a), line(a))
        }),
        ("trailing", "worktrees", &|a| format!("{}x", line(a))),
        ("no-prefix", "worktrees", &|a| a.display().to_string()),
        ("empty", "worktrees", &|_| String::new()),
        ("not-worktrees", "other", &line),
    ];
    for (name, group, text) in cases {
        let cwd = write(name, group, text);
        assert_eq!(at(&r.project, &cwd, "ls", ASK), "ask", "{name}");
    }
    let big = write("too-big", "worktrees", &line);
    let padded = format!("{}/.git{}\n", big.display(), "/".repeat(5000));
    ok(fs::write(
        admin_of("too-big", "worktrees").join("gitdir"),
        padded,
    ));
    assert_eq!(at(&r.project, &big, "ls", ASK), "ask", "too-big");
    let dotdot = r.env.path("dotdot");
    let common = r.project.join(".git");
    dir(&dotdot);
    ok(fs::write(
        common.join("gitdir"),
        format!("{}\n", dotdot.join(".git").display()),
    ));
    ok(fs::write(
        dotdot.join(".git"),
        format!("gitdir: {}/worktrees/..\n", common.display()),
    ));
    assert_eq!(at(&r.project, &dotdot, "ls", ASK), "ask", "dotdot");
}

#[test]
fn a_worktree_needs_git_back_link() {
    let r = repo();
    let copy = r.env.path("copy");
    dir(&copy);
    ok(fs::copy(r.env.path("wt").join(".git"), copy.join(".git")));
    assert_each(&r.project, &copy, "ask", ASK);
    assert_each(&r.project, &r.env.path("wt"), "allow", ASK);

    let bare = r.env.path("bare");
    gitdir_file(&bare, &r.project.join(".git/worktrees/bare"));
    dir(&r.project.join(".git/worktrees/bare"));
    assert_each(&r.project, &bare, "ask", ASK);

    let elsewhere = r.env.path("elsewhere");
    let admin_e = r.project.join(".git/worktrees/elsewhere");
    linked(&elsewhere, &admin_e);
    ok(fs::write(
        admin_e.join("gitdir"),
        format!("{}\n", r.env.path("other").join(".git").display()),
    ));
    assert_each(&r.project, &elsewhere, "ask", ASK);

    let wrong_name = r.env.path("wrong-name");
    let admin_w = r.project.join(".git/worktrees/wrong-name");
    linked(&wrong_name, &admin_w);
    ok(fs::write(
        admin_w.join("gitdir"),
        format!("{}\n", wrong_name.join("HEAD").display()),
    ));
    assert_each(&r.project, &wrong_name, "ask", ASK);

    let two = r.env.path("two");
    let admin_t = r.project.join(".git/worktrees/two");
    linked(&two, &admin_t);
    ok(fs::write(
        admin_t.join("gitdir"),
        format!("{0}\n{0}\n", two.join(".git").display()),
    ));
    assert_each(&r.project, &two, "ask", ASK);
}

#[cfg(unix)]
#[test]
fn a_back_link_that_is_a_symlink_does_not_count() {
    let r = repo();
    let cwd = r.env.path("sym");
    let admin = r.project.join(".git/worktrees/sym");
    linked(&cwd, &admin);
    let real = r.env.path("real-gitdir");
    ok(fs::rename(admin.join("gitdir"), &real));
    ok(std::os::unix::fs::symlink(&real, admin.join("gitdir")));
    assert_each(&r.project, &cwd, "ask", ASK);
}

#[cfg(unix)]
#[test]
fn a_symlink_at_the_path_of_a_removed_worktree_does_not_count() {
    let r = repo();
    let admin = r.project.join(".git/worktrees/wt");
    let old = r.env.path("wt");
    assert_each(&r.project, &old, "allow", ASK);
    ok(fs::remove_dir_all(&old));
    let target = r.env.path("target");
    gitdir_file(&target, &admin);
    ok(std::os::unix::fs::symlink(&target, &old));
    assert_each(&r.project, &target, "ask", ASK);
}

#[test]
fn relative_paths_in_both_files_start_at_the_project() {
    let r = repo();
    let cwd = r.env.path("rel");
    let admin = r.project.join(".git/worktrees/rel");
    dir(&cwd);
    dir(&admin);
    ok(fs::write(
        cwd.join(".git"),
        "gitdir: ../proj/.git/worktrees/rel\n",
    ));
    ok(fs::write(admin.join("gitdir"), "../../../../rel/.git\n"));
    assert_each(&r.project, &cwd, "allow", ASK);
}

#[test]
fn a_worktree_project_needs_its_own_back_link() {
    let env = Env::new();
    let main = env.path("main");
    dir(&main.join(".git/worktrees/b"));
    linked(&env.path("a"), &main.join(".git/worktrees/a"));
    linked(&env.path("b"), &main.join(".git/worktrees/b"));
    assert_each(&env.path("a"), &env.path("b"), "allow", ASK);
    ok(fs::remove_file(main.join(".git/worktrees/a/gitdir")));
    assert_each(&env.path("a"), &env.path("b"), "ask", ASK);
}

#[cfg(unix)]
#[test]
fn a_git_file_that_is_a_symlink_or_a_directory_starts_elsewhere() {
    let r = repo();
    let cwd = r.env.path("linked");
    let admin = r.project.join(".git/worktrees/linked");
    dir(&cwd);
    dir(&admin);
    ok(fs::write(
        admin.join("gitdir"),
        format!("{}\n", cwd.join(".git").display()),
    ));
    let real = r.env.path("real-git-file");
    ok(fs::write(&real, format!("gitdir: {}\n", admin.display())));

    ok(fs::copy(&real, cwd.join(".git")));
    assert_eq!(at(&r.project, &cwd, "ls", ASK), "allow");

    ok(fs::remove_file(cwd.join(".git")));
    ok(std::os::unix::fs::symlink(&real, cwd.join(".git")));
    assert_eq!(at(&r.project, &cwd, "ls", ASK), "ask", "symlink");

    let plain = r.env.path("plain-dir");
    dir(&plain.join(".git"));
    assert_eq!(at(&r.project, &plain, "ls", ASK), "ask", "directory");
}

#[test]
fn a_subdirectory_project_gets_no_worktree_route() {
    let r = repo();
    let sub = r.project.join("sub");
    assert_each(&sub, &sub, "allow", ASK);
    assert_each(&sub, &r.env.path("wt"), "ask", ASK);
    assert_each(&r.project, &r.env.path("wt"), "allow", ASK);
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
fn a_relative_cwd_or_project_directory_starts_elsewhere() {
    let r = repo();
    let abs = Value::String(r.project.to_string_lossy().into_owned());
    assert_eq!(
        word_in(
            Some(&r.project),
            &input("ls", Some(&abs)),
            ASK,
            Some(&r.project)
        ),
        "allow"
    );
    for cwd in ["", ".", "./", "../proj"] {
        let cwd = Value::String(cwd.to_owned());
        assert_eq!(
            word_in(
                Some(&r.project),
                &input("ls", Some(&cwd)),
                ASK,
                Some(&r.project)
            ),
            "ask",
            "{cwd}"
        );
    }
    assert_eq!(
        word_in(
            Some(Path::new("proj")),
            &input("ls", Some(&abs)),
            ASK,
            Some(&r.env.root)
        ),
        "ask"
    );
    assert_eq!(
        word_in(
            Some(Path::new("../proj")),
            &input("ls", Some(&abs)),
            ASK,
            Some(&r.project)
        ),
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
    assert_eq!(
        word(Some(&r.project), &input("echo hi", None), ASK),
        "allow"
    );
    for cwd in [json!(null), json!(1), json!(true), json!([]), json!({})] {
        assert_eq!(
            word(Some(&r.project), &input("echo hi", Some(&cwd)), ASK),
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
fn commands_that_could_forge_a_worktree_are_not_allowed_at_the_project() {
    let r = repo();
    for (command, want) in [
        ("mkdir -p .git/worktrees/evil", "deny"),
        ("cp a .git/worktrees/evil/gitdir", "deny"),
        ("cp a .git/worktrees/wt/gitdir", "deny"),
        ("cp -- a .GIT/worktrees/wt/gitdir", "deny"),
        ("cp a ./.git//worktrees/wt/gitdir", "deny"),
        ("uniq a .git/worktrees/wt/gitdir", "deny"),
        ("cp -r x .git/worktrees", "ask"),
        ("cp copied/.git src/.git", "ask"),
        ("cp -r copied src", "ask"),
        ("sort -o .git/worktrees/wt/gitdir a", "ask"),
        ("git worktree add ../x", "ask"),
        ("git worktree repair src", "ask"),
        ("git worktree move wt src", "ask"),
        ("git init src", "ask"),
        ("git clone . src", "ask"),
        ("git submodule add ./x src", "ask"),
    ] {
        for config in [ASK, SANDBOX] {
            assert_eq!(
                at(&r.project, &r.project, command, config),
                want,
                "`{command}`"
            );
        }
    }
    for command in [
        "ln -s .git/worktrees/wt src/.git",
        "touch .git/worktrees/wt/gitdir",
        "tee .git/worktrees/wt/gitdir",
    ] {
        assert_eq!(
            at(&r.project, &r.project, command, ASK),
            "ask",
            "`{command}`"
        );
    }
}

#[test]
fn commands_from_elsewhere_that_stay_relative_ask() {
    let r = repo();
    let back = format!("cd '{}' && git status", r.project.display());
    for command in [
        "git push origin main",
        "gh pr list",
        "rg -e x",
        "cp a b",
        "cat x",
        "cat ./x",
        "ls; git status",
        "cd ..",
        "cd -",
        "cd ~",
        &back,
    ] {
        for config in [ASK, SANDBOX] {
            assert_eq!(
                at(&r.project, &r.project.join(".git"), command, config),
                "ask",
                "`{command}`"
            );
        }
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
