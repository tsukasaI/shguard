//! Where a Bash call starts, from the hook's `cwd` and `CLAUDE_PROJECT_DIR`.
//! It only reads files, and every failure is `Elsewhere`.

use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use shguard_kernel::decide::StartDir;

const GIT_FILE_CAP: usize = 4096;
const GITDIR_PREFIX: &str = "gitdir: ";

/// `Project` only when `cwd` is the project directory, or a linked worktree
/// of the repository that holds it. The `.git` file of a worktree is not
/// authenticated: a forged one makes any directory look like a worktree.
#[must_use]
pub fn resolve(cwd: Option<&str>, project: Option<&Path>) -> StartDir {
    let (Some(cwd), Some(project)) = (cwd, project) else {
        return StartDir::Elsewhere;
    };
    if at_project(Path::new(cwd), project) {
        StartDir::Project
    } else {
        StartDir::Elsewhere
    }
}

fn at_project(cwd: &Path, project: &Path) -> bool {
    if !cwd.is_absolute() || !project.is_absolute() {
        return false;
    }
    let (Ok(cwd), Ok(project)) = (fs::canonicalize(cwd), fs::canonicalize(project)) else {
        return false;
    };
    if cwd == project {
        return true;
    }
    let (Some(theirs), Some(ours)) = (worktree_common(&cwd), project_common(&project)) else {
        return false;
    };
    theirs == ours
}

/// The common git directory of the repository whose linked worktree `dir` is,
/// from `dir/.git`: one `gitdir: <common>/worktrees/<name>` line. A submodule's
/// `gitdir: ../.git/modules/<name>` does not have that form.
fn worktree_common(dir: &Path) -> Option<PathBuf> {
    let text = read_git_file(&dir.join(".git"))?;
    let target = text.strip_prefix(GITDIR_PREFIX)?;
    let target = target.strip_suffix('\n').unwrap_or(target);
    if target.is_empty() || target.contains('\n') {
        return None;
    }
    let target = dir.join(target);
    target.file_name()?;
    let worktrees = target.parent()?;
    if worktrees.file_name()? != "worktrees" {
        return None;
    }
    fs::canonicalize(worktrees.parent()?).ok()
}

/// The common git directory of the repository that holds `project`: the first
/// `.git` found walking up, itself when a directory, or through its `gitdir:`
/// line when a file.
fn project_common(project: &Path) -> Option<PathBuf> {
    for dir in project.ancestors() {
        let git = dir.join(".git");
        match fs::symlink_metadata(&git) {
            Ok(meta) if meta.is_dir() => return fs::canonicalize(&git).ok(),
            Ok(meta) if meta.is_file() => return worktree_common(dir),
            Ok(_) => return None,
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }
    None
}

/// The text of a regular file of at most `GIT_FILE_CAP` bytes. The type is
/// checked before the open so that a FIFO does not block the hook.
fn read_git_file(path: &Path) -> Option<String> {
    if !fs::symlink_metadata(path).ok()?.is_file() {
        return None;
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    let mut limited = file.take(u64::try_from(GIT_FILE_CAP + 1).ok()?);
    limited.read_to_end(&mut bytes).ok()?;
    if bytes.len() > GIT_FILE_CAP {
        return None;
    }
    String::from_utf8(bytes).ok()
}
