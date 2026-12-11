//! Where a Bash call starts, from the hook's `cwd` and `CLAUDE_PROJECT_DIR`.
//! It only reads files, and every failure is `Elsewhere`.

use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use shguard_kernel::decide::StartDir;

const GIT_FILE_CAP: usize = 4096;
const GITDIR_PREFIX: &str = "gitdir: ";

/// `Project` only when `cwd` is the project directory, or a linked worktree
/// of the repository whose `.git` is directly in the project directory. A
/// worktree needs both its `.git` file and git's back-link in
/// `<common>/worktrees/<name>/gitdir`, whose recorded path is compared as
/// written: a worktree whose recorded path crosses a symlink asks. Someone who
/// can write inside the project's own `.git/worktrees/` can still forge one.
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
/// from `dir/.git`: one `gitdir: <common>/worktrees/<name>` line that the
/// admin directory confirms (`names_back`). A submodule's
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
    if !names_back(&target, dir) {
        return None;
    }
    fs::canonicalize(worktrees.parent()?).ok()
}

// The recorded path is compared with `dir`, never resolved: a symlink put at
// the path of a removed worktree would otherwise pass its target as `dir`.
fn names_back(admin: &Path, dir: &Path) -> bool {
    let Some(text) = read_git_file(&admin.join("gitdir")) else {
        return false;
    };
    let line = text.strip_suffix('\n').unwrap_or(&text);
    if line.is_empty() || line.contains('\n') {
        return false;
    }
    let recorded = if Path::new(line).is_absolute() {
        PathBuf::from(line)
    } else {
        let Ok(admin) = fs::canonicalize(admin) else {
            return false;
        };
        lexically_normal(&admin.join(line))
    };
    recorded.file_name() == Some(OsStr::new(".git")) && recorded.parent() == Some(dir)
}

fn lexically_normal(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Prefix(_) | Component::RootDir | Component::Normal(_) => out.push(part),
        }
    }
    out
}

fn project_common(project: &Path) -> Option<PathBuf> {
    let git = project.join(".git");
    let meta = fs::symlink_metadata(&git).ok()?;
    if meta.is_dir() {
        fs::canonicalize(&git).ok()
    } else if meta.is_file() {
        worktree_common(project)
    } else {
        None
    }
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
