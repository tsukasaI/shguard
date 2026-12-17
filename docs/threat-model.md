# Threat model

shguard sits between a coding agent and bash. The agent may be mistaken or
adversarially prompted; shguard reads the command it proposes and answers
Allow, Ask or Block before Claude Code runs it.

## What Allow claims

Allow means: the parser read the whole command, every simple command in it
is covered by the closed catalog, no rule hit, and no position in it runs
code. The kernel that decides this is proved with Creusot against that
specification. Allow does not mean the command is safe, harmless or
reversible; it means the command is one the catalog describes, with no rule
against it.

## Assumptions

The claim holds under three assumptions, and an Allow of a relative path word
or a `cwd_sensitive` row also needs P5. Outside them, Allow says nothing.

- **P1, the parser agrees with bash.** bash reads every string the parser
  accepts as the same syntax tree. This is checked by differential tests
  against bash, brush-parser and shfmt, not proved. The agreement is shown
  for the C and UTF-8 charsets only; other locales and multibyte encodings
  (SJIS, GBK) are not covered (#1065). Agreement with zsh is not checked.
  The parser refuses three forms that bash reads as literals and zsh
  expands: an unquoted word that starts with `=` (`=cmd` is the path of
  `cmd`), and an unquoted `^` or a `#` inside a word (glob operators under
  `EXTENDED_GLOB`). It also refuses an unquoted `=` or `~` after nothing but
  empty quotes (`""~`), which zsh expands and bash does not.
- **P2, each row matches its tool.** A row's grammar (which options exist,
  which take a value, whether operands are paths) matches the real tool's
  argument parsing. Rows are written from the tool's documentation or
  source and reviewed; a mismatch can hide a word from the rules. Long
  options match by their full name only, so an abbreviation the tool would
  accept is Ask.
- **P3, the environment is not hostile.** `PATH` resolves command names to
  the real tools, no exported shell function (`BASH_FUNC_*`) or alias
  replaces them, and the code and configuration the repository brings
  (git hooks, `.git/config`, `.cargo/config.toml`, `build.rs`, proc macros,
  test binaries) are trusted to the extent the user trusts the repository.
- **P5, the start directory is honest.** The hook input's `cwd` and
  `CLAUDE_PROJECT_DIR` are honest and the directory is not swapped before the
  command runs (see *After a `cd`* under Known limits).

## The relaxed mode

With a `[sandbox]` config table, a command that no row covers or heads, and
that is not strict, is Allow. The assumption **P4** is that the harness
sandbox is enabled and the call does not opt out (`dangerouslyDisableSandbox`
makes the hook decide as without the table). Anything the sandboxed process
can reach is accepted without a prompt. Many commands the acceptance corpora
list as default-Ask become Allow, among them `sed -i d /etc/passwd` and
`curl x | python3`: they rely on the sandbox, not on the catalog. The ignored
test `ask_to_allow_flips` in `crates/shguard/tests/acceptance.rs` prints
them. Heads that reach a host, a daemon or an existing session
outside the sandbox (`ssh`, `docker`, `kubectl`, `socat`, `tmux`, `screen`,
`launchctl`, and the schedulers and service managers `crontab`, `at`, `batch`, `systemd-run`,
`systemctl`), heads that hand a file, an app or a workflow to Launch Services
or another service outside the sandbox (`open`, `shortcuts`, `automator`;
#1374), heads that run their operand as another user (`su`, `sudo`,
`doas`, `run0`, `pkexec`), and heads that run a command string (`watch`,
`flock`, `parallel`, `sem`, `sg`, `hyperfine`, `entr`, `script`, `expect`,
`osascript`, `nix-shell`, `env`, `genv`, `trap`, `pwsh`, `pwsh-lts`,
`pwsh-preview`) are never relaxed. The never-relaxed list does not name every
such program: `machinectl shell`, the D-Bus routes to systemd's transient
units (`busctl`, `gdbus`, `dbus-send`) and `npx -c` (#1391), among others, are
relaxed. The strict test reads literal words only, so a command reached
through a string, a script, an interpreter or an argv built at run time
(`xargs`) is not seen and relies on the sandbox.

## Out of scope

- Commands run by anything other than the Bash tool, and other tools of the
  agent (file writes, web fetches).
- What an allowed command does with data it reads: printing a file is
  reading it.
- A hostile local user, or an agent that can already write outside shguard's
  view (for example to `~/.claude/settings.json` through another tool).

## Known limits

Each item is Allow today, or a gap the catalog cannot express. They are
recorded, not hidden.

- **Credentials without a credential segment.** `cat`, `head`, `tail`,
  `wc` and `sort`, and `grep` without `-r`, are Allow on a path with no
  credential segment (see *Credential files*), in absolute or relative
  spelling, or `~` after `--`: `cat deploy/server.key` (no target matches
  `.pem`, `.key` or `.p12`) and `cat /etc/shadow` (on Linux, refused by the
  OS unless the agent runs as root). `~/.claude` is matched only in its `~`
  spelling, because a project's own `.claude/` is not a credential
  directory, so `cat /Users/you/.claude/history.jsonl` is Allow; Claude
  Code's token files are matched by name (`.credentials.json`,
  `.claude.json*`).
- **Symlinks.** shguard compares words, not the file system. `rm -r link/`
  with `link` a pre-existing symlink to a directory elsewhere is Allow and
  removes the target's contents.
- **Repository code (P3).** `cargo build` and `cargo test` run the
  package's `build.rs`, proc macros, dependencies' build scripts and test
  binaries, and may download from the registry the repository's
  `.cargo/config.toml` names. Its aliases can replace `cargo fmt` and
  `cargo clippy`.
- **Repository and user config (P3).** `git` reads repo-local and user
  config (`core.pager`, `core.fsmonitor`, `diff.external`, textconv drivers)
  and runs hooks; `gh` reads the git remotes and its own config. Inside the
  repository the agent works in, that is P3.
- **After a `cd`.** `cd` into another directory would make git, gh and
  cargo read *that* directory's config and code. Every git, gh and cargo row
  is `cwd_sensitive`, so `cd /tmp/x && git status` is Ask. So are the `fd`,
  `ls`, `grep`, `rg`, `tokei`, `eza` and `tree` rows, because with no path
  word they read or list the new directory (`cd /Users/me && rg -e x`).
  Only `cd` is tracked; `pushd`, `popd` and `env -C` have no row and are Ask.
  In Claude Code a `cd` also carries over to the next Bash call, so a call
  that does not start at the project root is decided as if a `cd` had already
  run on its line (`cd .git`, then `rm -rf objects refs` in a later call).
  The start is the project root when the input's `cwd` and
  `CLAUDE_PROJECT_DIR` are absolute and name the same directory, or `cwd` is
  a linked worktree of the project's repository (its `.git` file reads
  `gitdir: <common>/worktrees/<name>`, `<common>` is the project's git
  directory, and git's back-link `<common>/worktrees/<name>/gitdir` names
  that `.git` file); every I/O error, a missing `cwd` or a missing variable
  is Ask. The back-link's recorded path is compared with `cwd` as written, not
  resolved, so a worktree whose recorded path crosses a symlink is Ask. The
  project's repository is read from `.git` directly in the project directory:
  a project that is a subdirectory of a repository gets no worktree route,
  and with a linked worktree as the project the main checkout is Ask. Someone
  who can write inside the project's own `.git/worktrees/`
  can still forge a worktree, the
  directory can be swapped between the check and the run, and a caller that
  sends no `cwd` or no `CLAUDE_PROJECT_DIR` gets Ask for relative paths and
  `cwd_sensitive` rows. A `cd` to the project's absolute path, as a call of
  its own, is Allow and returns to the root.
- **Credential files.** `cat`, `head`, `tail`, `grep`, `rg`, `wc`, `sort`,
  `cp`, `uniq` and every `git` row are Ask on a path with a credential
  segment anywhere in it (`.ssh`, `.aws`, `.config/gh`, `.netrc`, `.env`,
  `.env.*`, `id_rsa*`, ..., #1113), whatever the spelling of the home
  directory. Still Allow: a copy or link under another name, a recursive
  read of a directory that holds one (`grep -r x dir`) outside the broad
  home/root rules, and readers with no such rule. The broad home/root rules
  of `grep -r`, `rg`, `ls -R`, `fd`, `tree` and `eza` cover `/`, `~`,
  `/Users`, `/home`, `/root`, `/System` (it holds the firmlink
  `/System/Volumes/Data` to every home), `/var/root` and
  `/private/var/root`. A search pattern of `grep` or `rg`
  that names a credential file is a path word, so `grep .ssh docs/` is
  Ask; `grep -e .ssh docs/` is Allow. Reads and `git` operations on `.env.*`
  siblings such as `.env.example` are Ask. A word that starts with `:`
  (`git show :.env`, `:(icase).ENV`, `:(literal).env`, #1321) is Ask
  wherever a git row reads a path-role word (operands, `--` pathspecs, the
  ls-files `-X` value); not inert option values or the
  `git stash show|pop|apply` operand.
- **Git blob reads and glob pathspecs (#1321).** A `<rev>:<path>` word is
  Allow only when the credential name comes right after the colon
  (`git show HEAD:.env`, `HEAD:.aws/credentials`, `git diff --cached
  HEAD:.env`): the credential rule matches path components and `HEAD:.env`
  is one component. A credential segment after a `/` is Ask
  (`HEAD:sub/.env`, `HEAD:.ssh/id_rsa`). A quoted glob pathspec is Allow too
  (`git log -p -- '.en*'`, `'*.pem'`, `git add '.en*'`): git matches
  wildcards itself, and no target can tell what a glob will match.
- **git diff --no-index as an option value (#1319).** git scans argv for a
  `--no-index` word before it parses options, so `git diff -S --no-index a b`
  is a file-to-file diff, while the row reads `--no-index` as the value of
  `-S` and answers Allow. The same holds for `-G`, `--src-prefix`,
  `--dst-prefix` and `--word-diff-regex`; with `--diff-algorithm`,
  `--diff-filter` and `--inter-hunk-context` git rejects `--no-index` as the
  value and exits. `a` and `b` still go through the relative path, `..`,
  absolute and credential rules; the difference is that an ignored or
  untracked file can be shown.
- **Writes to `.env`.** Since #1113 the credential rule of `cp` covers every
  operand, so `cp x .env` and `cp .env.example .env` are Ask (they were
  Allow under #1090). Writes to relative credential-shaped directories
  (`./.ssh`, `./.aws`) by `mkdir` and `rm` are Allow; the home copies are
  protected (#1092).
- **Project hooks and config.** `cp`, `mkdir`, `rm` and `uniq` are Block on
  the project's own hook and config paths (`.git`, `.claude`, `.cargo`,
  `.husky`, `.githooks`, `.mcp.json`, `.envrc`, the lefthook files). `cp`,
  `mkdir` and `uniq` are also Ask on the same names below another directory
  (`sub/.git/config`, so also `cp -R p/.git .`, which creates `.git` without
  naming it, and is Ask rather than Block). `cp -R` with a `.` operand is
  Ask, since it can bring them in unnamed. Still Allow: `cp -R p sub` into
  another directory, and `rm` of a nested copy. The lefthook names are the
  ones lefthook loads by itself (`lefthook`, `.lefthook`, `.config/lefthook`
  and their `-local` forms, with `.yml`, `.yaml`, `.json`, `.jsonc` or
  `.toml`); lefthook can also load config through `extends:` (any path),
  `remotes` and the `LEFTHOOK_CONFIG` environment variable, and it runs
  scripts from `.lefthook/` and `.lefthook-local/` (the default `source_dir`
  and `source_dir_local`), none of which a name list catches. `cp -R` to
  or from `.config` and `rm -r` of `.config` itself are Ask, since they write
  or remove `.config/lefthook.*` without naming it (#1354, #1370); `.config` is not an
  `under` target, so `cp -R p .config/nvim` stays Allow.
- **git push remotes.** Pushes to `https:`, `http:`, `ssh:`, `git:`,
  `git+ssh:`, `ssh+git:`, `file:`, `ftp:` and `ftps:` URLs (fetch asks these
  too, #1317) and to absolute or `~` paths, quoted or not (git expands
  a leading `~` itself, #1318), are Ask, as is any operand that contains `::`
  (`<helper>::` remotes, which run `git-remote-<helper>`, `ext::` included;
  #1407). Force pushes are Block. Still
  Allow: the scp form (`git push git@host:o/r main`) and other `<scheme>://`
  helper URLs of an unknown scheme (`foo://x` runs `git-remote-foo`; the #1098
  known limit; git itself refuses `rsync://`). A `:` rule would ask
  the scp form, but also every refspec (`git push origin main:main`), because
  a rule target has no operand position; a `:/` target for the URLs does not
  load, since the loader refuses a target that ends in `/`. Also Allow: glob refspecs
  (`'refs/heads/*:refs/heads/*'`, #1095), `--follow-tags` (#1097), and
  relative local remotes (`git push sub/repo main`, #1100).
- **git remote prune.** An operand that contains a `:` is Ask (#1407): URLs
  (`<scheme>://` included), the scp form (`host:path`, `git@h:x`) and
  `<helper>::` remotes. The command takes no refspec, so every such `:` belongs
  to a remote that is not a configured name. Still Allow: relative local
  remotes (`git remote prune x/y`, #1100).
- **git fetch remotes.** Fetches from `ext::` remotes, from the URL schemes
  push asks, with a `+` refspec, and with any operand that contains a `:` are
  Ask. The `:` rule (`contains` target kind) covers a refspec destination
  (`main:main`, `origin :x`), because git skips the fast-forward check when
  the object is not a commit, and so also the scp form
  (`git fetch git@host:o/r`), `<helper>::` remotes and every `<scheme>://`
  URL. Still Allow, as for push: relative local remotes (`git fetch
  sub/repo`, #1100). A fetch without such an operand writes remote-tracking
  refs and `FETCH_HEAD`, and tags (`--tags`, tag auto-following,
  `git fetch origin tag v1`, which creates a tag but does not replace one
  without `+` or `--force`). In a mirror remote (`+refs/*:refs/*`) the remote's
  own refspec makes it update local branches and tags too.
- **git hooks.** The `git commit`, `git switch`, `git fetch` and `git stash`
  rows run repository hooks (`pre-commit`, `commit-msg`, `post-checkout`,
  `reference-transaction`, ...), which P3 covers.
- **Ignored files.** `git switch`, `git stash pop` and `git stash apply`
  overwrite an ignored file that the target branch or the stash tracks; a row
  cannot require `--no-overwrite-ignore`.
- **git stash losing work.** A bare `git stash` (also with any option the
  row takes other than `-u`) resets the work tree and stores the change in no
  object in two states: a tracked path that was swapped between a file and a
  directory and not staged, and a local edit to a file marked
  assume-unchanged. With `-u` the swapped content is stored, but
  `git stash pop` does not restore it, and the assume-unchanged edit is
  still lost. A row cannot see the work-tree state, so these stay Allow
  (#1404).
- **git stash list counts.** The `git stash list` row takes any word as the
  value of `-n` and `--max-count`. git 2.44 and later consume that word as
  the count and die on one that is not an integer. Older git parsed
  log-family counts loosely (`-n 1q` read as 1); the row was not checked
  against it.
- **git format placeholders.** `%G?`-style placeholders in a quoted
  `--format` (`git log '--format=%G?'`) verify signatures through
  `gpg.program`, as `--show-signature` would (#1099).
- **gh.** `-R/--repo`, URL operands and every `--jq`/`-q` are Block, since
  they can send a token to another host or print gh's environment.
  `--template` is Allow; gh's template functions have no file or exec
  access.
  `gh api` GETs any endpoint the token can read, across repositories and
  organizations (for example another private repository's contents), unlike
  the other gh rows, which `-R` cannot point elsewhere.
- **Tilde words in option position.** `cd ~/x` and `ls ~/x` are Ask today
  (a fail-closed parse of the argv spec, #1038), at a usability cost.
- **Warned code-running user rows.** A user `[[row]]` for a code-running
  head (one that runs other code, or whose option syntax the grammar cannot
  express) that does not set `runs_code` loads with only a warning, which
  `shguard check` prints and the hook does not. Such a row can make shguard
  Allow commands under that head where P2 does not hold, because the row's
  grammar does not match what the tool really runs. The Allow carries its
  own hook reason and the decision-log class `allow_user_code_row`. An
  embedded catalog row of this kind is a load error instead (#1265). The
  limit is recorded in #1266.

## The hook itself

- A config or catalog that fails to load denies every Bash call. A 0.9
  config is reported as such, with how to migrate.
- A panic answers with a deny. With `"onFailure": "block"` in the hook
  entry, a crash, a timeout or an exit status other than 0 and 2 also
  blocks; without it, Claude Code runs the tool. `shguard init` prints the
  entry with it.
- The decision log is opt-in, append-only, mode 0600, and written only
  after the answer, with a bounded wait so a FIFO or a hung mount at the
  path cannot hold the answer back. It is not written through a symlink or
  a hard link at the file; a symlink higher up the path is followed, so the
  directory must be out of the agent's reach. It holds command text, so it
  can hold secrets.
- `SHGUARD_CONFIG` must be absolute. There is no project-local config: the
  repository the agent works in cannot change shguard's policy.
