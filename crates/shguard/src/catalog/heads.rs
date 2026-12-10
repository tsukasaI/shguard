use shguard_kernel::catalog::OptName;

use super::spelling::{names_of, overlaps, spelling};

/// Command heads that the embedded catalog never gives a coverable row.
/// Each head is here for one of these reasons:
///
/// - its option syntax is outside the grammar: dash-less bundles (`tar xf`)
///   or single-dash long options (`find -exec`, `ps -ef`, #1039);
/// - it runs, compiles or evaluates the program or script it is given
///   (wrappers, shell builtins that run text, interpreters, compilers);
/// - it opens a connection or a session to another system or a multiplexer
///   (`ssh`, `docker`, `podman`, `kubectl`, `tmux`, `screen`, `socat`);
/// - it changes what later commands do or schedules code (`trap`, `crontab`,
///   `at`, `batch`, `systemd-run`, `systemctl`, `launchctl`);
/// - it runs another command as another user (`sudo`, `doas`, `run0`,
///   `pkexec`).
///
/// The `g`-prefixed names are the Homebrew GNU builds of the same tools.
const INEXPRESSIBLE_HEADS: &[&[u8]] = &[
    b"tar",
    b"ps",
    b"ar",
    b"find",
    b"gtar",
    b"gfind",
    b"eval",
    b"source",
    b".",
    b"exec",
    b"command",
    b"builtin",
    b"trap",
    b"xargs",
    b"gxargs",
    b"env",
    b"nohup",
    b"timeout",
    b"nice",
    b"sudo",
    b"doas",
    b"watch",
    b"script",
    b"parallel",
    b"flock",
    b"strace",
    b"ssh",
    b"docker",
    b"kubectl",
    b"socat",
    b"tmux",
    b"crontab",
    b"launchctl",
    b"at",
    b"batch",
    b"systemd-run",
    b"systemctl",
    b"run0",
    b"pkexec",
    b"sed",
    b"gsed",
    b"awk",
    b"gawk",
    b"perl",
    b"node",
    b"python",
    b"python3",
    b"ruby",
    b"bash",
    b"sh",
    b"zsh",
    b"su",
    b"dash",
    b"ksh",
    b"fish",
    b"csh",
    b"tcsh",
    b"deno",
    b"bun",
    b"php",
    b"lua",
    b"pypy",
    b"pypy3",
    b"ipython",
    b"luajit",
    b"tclsh",
    b"expect",
    b"pwsh",
    b"pwsh-preview",
    b"pwsh-lts",
    b"osascript",
    b"python2",
    b"gtimeout",
    b"genv",
    b"gnohup",
    b"gnice",
    b"jruby",
    b"truffleruby",
    b"irb",
    b"erb",
    b"wish",
    b"elixir",
    b"iex",
    b"groovy",
    b"julia",
    b"rscript",
    b"r",
    b"jirb",
    b"jrubyc",
    b"escript",
    b"erl",
    b"elixirc",
    b"mix",
    b"groovysh",
    b"groovyconsole",
    b"tkcon",
    b"nodejs",
    b"mawk",
    b"nawk",
    b"mksh",
    b"ash",
    b"yash",
    b"nu",
    b"elvish",
    b"xonsh",
    b"busybox",
    b"stdbuf",
    b"setsid",
    b"chroot",
    b"podman",
    b"screen",
    b"sem",
    b"sg",
    b"hyperfine",
    b"entr",
    b"open",
    b"shortcuts",
    b"automator",
];

/// Heads the `[sandbox]` mode never relaxes, whatever the config says: the
/// effect of the command is not visible in its words.
///
/// - Shell builtins and shells that evaluate a string or replace the shell
///   (`eval`, `source`, `exec`, `bash -c`, `su`): the program is a word that
///   names no head.
/// - `find` and `gfind`: `-delete` and `-exec` show no `rm` word.
/// - `cd`, `pushd`, `popd` and `chdir` change the working directory, which
///   would defeat `SensitiveAfterCd` and `PathAfterCd` for the commands after
///   them.
/// - `ssh`, `docker`, `podman`, `kubectl`, `socat`, `tmux` and `screen` reach
///   a host, a daemon or an existing session outside the sandbox.
/// - More shells (`mksh`, `ash`, `yash`, `nu`, `elvish`, `xonsh`, `pwsh`) and
///   `env`, which runs its operand or a `-S` string.
/// - `sudo` and `doas` run their operand as another user, and `launchctl`
///   hands a job to launchd, which runs it outside the sandbox. `sudo` is
///   listed although a command name starting with `su` is already strict:
///   the prefix test reads only the command name, so `nice sudo ls` needs
///   the entry.
/// - `crontab`, `at`, `batch`, `systemd-run` and `systemctl` hand a job to a
///   daemon (cron, atd, systemd) that runs it outside the sandbox, and `run0`
///   and `pkexec` run their operand as another user.
/// - `open` hands a file or an app to Launch Services, which starts it outside
///   the sandbox (`open x.command` runs in Terminal); `shortcuts run` and
///   `automator` run a workflow there too. `shortcuts` is listed although a
///   command name starting with `sh` is already strict: the prefix test reads
///   only the command name, so `timeout 5 shortcuts run x` needs the entry.
/// - `watch`, `flock`, `parallel`, `script` and `expect` run a command string
///   (`watch 'doas ls'`, `flock x -c 'sudo ls'`) whose words the strict test
///   never sees.
/// - `sem` (GNU parallel's semaphore alias), `sg -c`, `hyperfine`, `entr -s`
///   and `osascript -e` run a command or script string the strict test never
///   reads (`hyperfine 'doas ls'`).
pub(crate) const NEVER_RELAXED_HEADS: &[&[u8]] = &[
    b"eval",
    b"source",
    b".",
    b"exec",
    b"command",
    b"builtin",
    b"bash",
    b"sh",
    b"zsh",
    b"dash",
    b"ksh",
    b"fish",
    b"csh",
    b"tcsh",
    b"su",
    b"find",
    b"gfind",
    b"cd",
    b"pushd",
    b"popd",
    b"chdir",
    b"ssh",
    b"docker",
    b"podman",
    b"kubectl",
    b"socat",
    b"tmux",
    b"screen",
    b"mksh",
    b"ash",
    b"yash",
    b"nu",
    b"elvish",
    b"xonsh",
    b"pwsh",
    b"env",
    b"sudo",
    b"doas",
    b"launchctl",
    b"crontab",
    b"at",
    b"batch",
    b"systemd-run",
    b"systemctl",
    b"run0",
    b"pkexec",
    b"watch",
    b"flock",
    b"parallel",
    b"script",
    b"expect",
    b"sem",
    b"sg",
    b"hyperfine",
    b"entr",
    b"osascript",
    b"open",
    b"shortcuts",
    b"automator",
];

const VERSIONED_INTERPRETERS: &[&[u8]] = &[
    b"python", b"perl", b"ruby", b"php", b"lua", b"luajit", b"pwsh", b"pypy", b"ipython", b"tclsh",
    b"wish",
];

/// Not an exact byte match: the default macOS filesystem is case-insensitive,
/// so `ENV` and `Python3` reach the same binary, and the version suffix is
/// open-ended (`python3.13t`, `python3.13-intel64`). Because only `head` is
/// lowercased, every list entry must already be lowercase.
pub(super) fn is_inexpressible(head: &[u8]) -> bool {
    let lower = head.to_ascii_lowercase();
    let versioned = VERSIONED_INTERPRETERS.iter().any(|name| {
        lower
            .strip_prefix(*name)
            .is_some_and(|suffix| matches!(suffix, [b'0'..=b'9', ..] | [b'-', b'0'..=b'9', ..]))
    });
    let versioned_pythonw = lower
        .strip_prefix(b"pythonw")
        .is_some_and(|suffix| matches!(suffix, [] | [b'0'..=b'9', ..] | [b'-', b'0'..=b'9', ..]));
    versioned || versioned_pythonw || INEXPRESSIBLE_HEADS.contains(&lower.as_slice())
}

/// Command heads that run code only through a known set of options (#1111).
/// A row under one that can cover commands (not `runs_code = true`) may list
/// such an option only with a `takes = "code"` value. An `optional` code
/// value is refused: it is read only inline (`--exec=x`), so `fd --exec rm`
/// would read `rm` as an operand. A flag that runs a program (`fd -l` runs
/// `ls`) can only be left out, or listed as taking code.
/// `abbrev`: the tool accepts a unique prefix of a long name (GNU
/// `getopt_long`), so a listed long name that is a prefix of a code
/// option's is refused too.
pub(super) struct CodeOptions {
    head: &'static [u8],
    opts: &'static [&'static str],
    abbrev: bool,
}

const FD_CODE: &[&str] = &["-x", "--exec", "-X", "--exec-batch", "-l", "--list-details"];

const CODE_OPTION_HEADS: &[CodeOptions] = &[
    // clap in fd does not infer abbreviated long options. Debian and Ubuntu
    // install it as `fdfind`.
    CodeOptions {
        head: b"fd",
        opts: FD_CODE,
        abbrev: false,
    },
    CodeOptions {
        head: b"fdfind",
        opts: FD_CODE,
        abbrev: false,
    },
    // `split --filter` runs a shell command per chunk.
    CodeOptions {
        head: b"split",
        opts: &["--filter"],
        abbrev: true,
    },
    CodeOptions {
        head: b"gsplit",
        opts: &["--filter"],
        abbrev: true,
    },
];

/// Compared ASCII case-insensitively for the reason given on
/// [`is_inexpressible`].
pub(super) fn code_options(head: &[u8]) -> Option<&'static CodeOptions> {
    CODE_OPTION_HEADS
        .iter()
        .find(|c| c.head.eq_ignore_ascii_case(head))
}

pub(super) fn code_option_hit(c: &CodeOptions, name: &OptName) -> Option<&'static str> {
    let (_, long) = names_of(name);
    c.opts.iter().copied().find(|s| {
        let exact = spelling(s.as_bytes()).is_some_and(|code| overlaps(name, &code));
        let abbrev = c.abbrev
            && long.is_some_and(|l| {
                s.strip_prefix("--")
                    .is_some_and(|code| code.as_bytes().starts_with(l.bytes()))
            });
        exact || abbrev
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_relaxed_heads_are_lowercase_inexpressible_heads_or_cwd_builtins() {
        let cwd_builtins: &[&[u8]] = &[b"cd", b"pushd", b"popd", b"chdir"];
        for h in NEVER_RELAXED_HEADS {
            assert!(h.is_ascii() && h.to_ascii_lowercase() == *h);
            assert!(
                INEXPRESSIBLE_HEADS.contains(h) || cwd_builtins.contains(h),
                "{}",
                String::from_utf8_lossy(h)
            );
        }
    }

    #[test]
    fn denylist_entries_are_ascii_lowercase() {
        for h in INEXPRESSIBLE_HEADS.iter().chain(VERSIONED_INTERPRETERS) {
            assert!(
                h.is_ascii() && h.to_ascii_lowercase() == *h,
                "{}",
                String::from_utf8_lossy(h)
            );
        }
    }
}
