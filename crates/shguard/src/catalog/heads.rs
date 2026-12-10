use shguard_kernel::catalog::OptName;

use super::spelling::{names_of, overlaps, spelling};

// `env`, `genv`, `pwsh`, `pwsh-lts` and `pwsh-preview` stay here, not in
// `WRAPPERS` or `INTERPRETERS`: the `[sandbox]` mode relaxes those two groups,
// and the strict test never sees the words in the string `env -S` or
// `pwsh -c` runs.
const EVALUATORS_AND_SHELLS: &[&[u8]] = &[
    b"eval",
    b"source",
    b".",
    b"exec",
    b"command",
    b"builtin",
    b"bash",
    b"sh",
    b"zsh",
    b"su",
    b"dash",
    b"ksh",
    b"fish",
    b"csh",
    b"tcsh",
    b"mksh",
    b"ash",
    b"yash",
    b"nu",
    b"elvish",
    b"xonsh",
    b"pwsh",
    b"pwsh-lts",
    b"pwsh-preview",
    b"env",
    b"genv",
];

// Single-dash long options (`-exec`, #1039). Never relaxed: `-delete` and
// `-exec` show no `rm` word.
const FIND: &[&[u8]] = &[b"find", b"gfind"];

const REMOTE_OR_SESSION: &[&[u8]] = &[
    b"ssh", b"docker", b"podman", b"kubectl", b"socat", b"tmux", b"screen",
];

// `sudo` is listed although the prefix `su` already makes a command name
// strict: the prefix test reads only the command name, so `nice sudo ls`
// needs the entry.
const OTHER_USER_OR_DAEMON: &[&[u8]] = &[
    b"sudo",
    b"doas",
    b"run0",
    b"pkexec",
    b"launchctl",
    b"crontab",
    b"at",
    b"batch",
    b"systemd-run",
    b"systemctl",
];

// Never relaxed: what they start runs outside the sandbox. `shortcuts` is
// listed although the prefix `sh` already makes a command name strict, for
// the reason given at `OTHER_USER_OR_DAEMON` (`timeout 5 shortcuts run x`).
const LAUNCH_SERVICES: &[&[u8]] = &[b"open", b"shortcuts", b"automator"];

// Never relaxed: the strict test never sees the words in the string
// (`watch 'doas ls'`). Not `npx`, which takes a string only after `-c`: every
// `npx <tool>` would be Ask (#1391).
const COMMAND_STRING_RUNNERS: &[&[u8]] = &[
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
    b"nix-shell",
];

// Dash-less bundles (`tar xf`) and single-dash long options (`ps -ef`), #1039.
const UNSUPPORTED_OPTION_SYNTAX: &[&[u8]] = &[b"tar", b"gtar", b"ps", b"ar"];

const WRAPPERS: &[&[u8]] = &[
    b"xargs",
    b"gxargs",
    b"nohup",
    b"gnohup",
    b"timeout",
    b"gtimeout",
    b"nice",
    b"gnice",
    b"strace",
    b"stdbuf",
    b"setsid",
    b"chroot",
    b"busybox",
];

const INTERPRETERS: &[&[u8]] = &[
    b"sed",
    b"gsed",
    b"awk",
    b"gawk",
    b"perl",
    b"node",
    b"python",
    b"python3",
    b"ruby",
    b"deno",
    b"bun",
    b"php",
    b"lua",
    b"pypy",
    b"pypy3",
    b"ipython",
    b"luajit",
    b"tclsh",
    b"python2",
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
];

// Changes what later commands do. Never relaxed: the strict test never sees
// the words in its string (`trap 'doas ls' EXIT`).
const TRAP: &[&[u8]] = &[b"trap"];

// Never relaxed: they would defeat `SensitiveAfterCd` and `PathAfterCd` for
// the commands after them.
const CWD_BUILTINS: &[&[u8]] = &[b"cd", b"pushd", b"popd", b"chdir"];

/// Heads the embedded catalog never gives a coverable row.
const INEXPRESSIBLE_HEADS: &[&[&[u8]]] = &[
    EVALUATORS_AND_SHELLS,
    FIND,
    REMOTE_OR_SESSION,
    OTHER_USER_OR_DAEMON,
    LAUNCH_SERVICES,
    COMMAND_STRING_RUNNERS,
    UNSUPPORTED_OPTION_SYNTAX,
    WRAPPERS,
    INTERPRETERS,
    TRAP,
];

/// Heads the `[sandbox]` mode never relaxes, whatever the config says.
pub(crate) const NEVER_RELAXED_HEADS: &[&[&[u8]]] = &[
    EVALUATORS_AND_SHELLS,
    FIND,
    REMOTE_OR_SESSION,
    OTHER_USER_OR_DAEMON,
    LAUNCH_SERVICES,
    COMMAND_STRING_RUNNERS,
    CWD_BUILTINS,
    TRAP,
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
    versioned
        || versioned_pythonw
        || INEXPRESSIBLE_HEADS
            .iter()
            .any(|group| group.contains(&lower.as_slice()))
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
        for h in NEVER_RELAXED_HEADS.iter().flat_map(|group| group.iter()) {
            assert!(h.is_ascii() && h.to_ascii_lowercase() == *h);
            assert!(
                INEXPRESSIBLE_HEADS.iter().any(|group| group.contains(h))
                    || cwd_builtins.contains(h),
                "{}",
                String::from_utf8_lossy(h)
            );
        }
    }

    #[test]
    fn no_head_is_written_twice() {
        let mut names: Vec<&[u8]> = INEXPRESSIBLE_HEADS
            .iter()
            .flat_map(|group| group.iter().copied())
            .chain(CWD_BUILTINS.iter().copied())
            .collect();
        names.sort();
        for pair in names.windows(2) {
            assert!(
                pair[0] != pair[1],
                "{} is written twice",
                String::from_utf8_lossy(pair[0])
            );
        }
    }

    #[test]
    fn denylist_entries_are_ascii_lowercase() {
        for h in INEXPRESSIBLE_HEADS
            .iter()
            .flat_map(|group| group.iter())
            .chain(VERSIONED_INTERPRETERS)
        {
            assert!(
                h.is_ascii() && h.to_ascii_lowercase() == *h,
                "{}",
                String::from_utf8_lossy(h)
            );
        }
    }
}
