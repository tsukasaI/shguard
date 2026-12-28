# Changelog

## Unreleased

### Added

- The bare `git` row lists `--version`, so `git --version` is Allow, and so
  are `git --version --version` and `git --version --`. `-v`, `git version`,
  `--build-options` and a subcommand after `--version` stay Ask. A user
  `runs_code` row keyed `["git", "--version"]` loaded on 0.16.0 and now fails
  to load, so the hook denies every Bash call until the row is removed.
- `gh release list` has a row, so it is Allow with `-L`, `-O`, `--json`,
  `-t/--template`, `--exclude-drafts` and `--exclude-pre-releases`; `-R` and
  `--jq` are Block as on the other `gh` rows. The row needs its parent, so
  bare `gh release` is Allow too. Every other `gh release` subcommand, and the
  `ls` alias, stays Ask.

### Changed

- The reason for an Unknown `grep`, `rg`, `head` or `tail` command now says
  the accepted spelling (the pattern with `-e`, the count as `-n <count>`).
  No decision changes.
- The embedded catalog now has rows keyed `gh release` and
  `gh release list`. A user config with its own row under one of those keys
  fails to load (duplicate key, every Bash call is denied) until that row is
  removed.

## 0.16.0 - 2026-12-17

### Changed

- A rule target has a new kind, `contains` (the pattern occurs anywhere in the
  word; the kernel proves it like `component`). `git fetch` now asks for any
  operand that contains a `:`: a refspec destination (`main:main`, `:x`), an
  scp-form remote and every `<scheme>://` URL, because git skips the
  fast-forward check for a non-commit object. `git fetch origin main` stays
  Allow.
- `git push` now asks for any operand that contains `::` (a `<helper>::` remote
  runs `git-remote-<helper>`), and `git remote prune` for any operand that
  contains a `:` (scp form, URL, helper). `git push origin main:main` stays
  Allow, and so do the scp-form and unknown-scheme `<scheme>://` push remotes
  (a target has no operand position, and a `:/` target does not load) (#1407).
  The rule `git-push-ext-remote` is now `git-push-helper-remote`.
- The `git log` and `git show` rows read the value of `-S`, `-G`,
  `--diff-filter`, `--diff-algorithm`, `--src-prefix`, `--dst-prefix`,
  `--word-diff-regex` and `--inter-hunk-context` inline only (`optional`); the
  `git log` row does the same for `--grep`, `--author`, `--committer`,
  `-n`/`--max-count`, `--skip`, `--since`, `--after`, `--until` and `--before`
  (#1405). A separate value word is now an operand or an option, so
  `--src-prefix --source --dst-prefix --output=F` is Ask, as are
  `--grep '~x'`, `--grep .env`, `--author /x` and `--author 井上`; the glued
  forms (`--grep='~x'`, `--author=井上`, `-S:x`) stay Allow. Some bare and
  cluster forms become Allow because git dies on them or cuts argv at `--`
  (`git log --author`, `-n`, `-pS`, `--grep -- --output=x`).
- A call that does not start at the project root is decided as if a `cd` had
  already run on its line: relative path words and `cwd_sensitive` rows are
  Ask. The `cd` of one Claude Code Bash call carries over to the next, so
  `rm -rf objects refs` after a separate `cd .git` was Allow. The hook reads
  the input's `cwd` (a `cwd` that is not a string is malformed) and
  `CLAUDE_PROJECT_DIR`; a call starts at the project root when both name the
  same directory, or `cwd` is a linked worktree of the project's repository
  (its `.git` file and git's back-link `<common>/worktrees/<name>/gitdir`
  must agree, so a copied `.git` file does not count). Without `cwd` or
  `CLAUDE_PROJECT_DIR` every relative path is Ask. Someone who can write
  inside the project's own `.git/worktrees/` can still forge a worktree, and
  the directory can be swapped between the check and the run. `cd` to the
  project's absolute path is Allow. Block decisions are unchanged. The
  kernel's `decide` and `decide_relaxed` take a `StartDir`.
- With a user `[[row]]` under an embedded one (`["ls", "x"]`), `ls x` is now
  logged as `allow_user_row` with the user-row reason; it was `allow`. The
  decision is unchanged.
- An unquoted word that starts with `=` (`cp x =cargo`), an unquoted `^`
  anywhere in a word (`git show HEAD^`) and an unquoted `#` after the first
  byte of a word (`echo a#b`) are outside the parsed subset, so the command
  is Ask (`parse_refusal:leading_equals`, `parse_refusal:extended_glob`).
  bash reads all three as literals, but zsh expands `=cmd` to the path of
  `cmd` and, with `EXTENDED_GLOB`, reads a word with `^` or `#` as a glob,
  so the word the rules saw was not the word the tool received
  (`rm -rf .gitt#` removed `.git`). Quote the word to keep the earlier
  decision (`git show 'HEAD^'`).
- An unquoted `~` or `=` after nothing but empty quotes (`rm -r ""~/x`,
  `cp x ''=cargo`) is outside the parsed subset, so the command is Ask
  (`parse_refusal:tilde_form`, `parse_refusal:leading_equals`). bash reads
  both as literals, but zsh drops the empty quotes and expands the word to
  the home directory or the path of the command, which no rule saw.
- An unquoted `|` right after a non-ASCII byte (`fd X日|rg ...`) is outside
  the parsed subset, so the command is Ask
  (`parse_refusal:pipe_after_non_ascii`). In SJIS, GBK, GB18030 and Big5 locales bash
  can read that `|` as part of a multibyte character, so the pipeline
  shguard saw was not the command bash ran. Put a blank before the `|` to
  keep the earlier decision.
- `cp`, `mkdir` and `uniq` are Ask on a path that names a project's hooks
  or config (`.git`, `.claude`, `.cargo`, `.husky`, `.githooks`,
  `.mcp.json`, `.envrc`, the lefthook files) below another directory:
  `cp x sub/.git/hooks/pre-commit` writes into a nested repository, and
  `cp -R p/.git .` writes `.git` into the working directory without naming
  it. They were Allow (a nested `.envrc` was already Ask for `cp` and
  `uniq`). The same paths at the top of the working directory stay Block.
- `cp -R` with `.` as any operand is Ask: `cp -R p/ .` copies the contents
  of `p`, hooks included. `cp -R src .` and `cp -R . backup` are Ask too,
  since the rule cannot tell a source from the destination.
- `sudo`, `doas` and `launchctl` are never-relaxed heads, so the
  `[sandbox]` mode no longer turns `doas ls`, `launchctl list` or a wrapped
  `nice sudo ls` into Allow. A user row for `launchctl` without
  `runs_code` now loads with the code-running-head warning, as one for
  `crontab` does.
- `crontab`, `at`, `batch`, `systemd-run`, `systemctl`, `run0`, `pkexec`,
  `watch`, `flock`, `parallel`, `script` and `expect` are never-relaxed
  heads, so the `[sandbox]` mode no longer turns `crontab jobs.txt`,
  `systemctl --user start x` or `watch 'doas ls'` into Allow. A word whose
  name after the last `/` equals one of them in any case (`pnpm watch`,
  `node tools/watch`), or a command name that starts with one (`atuin`,
  `watchexec`, `./script.sh`), turns the relaxation off for the whole line.
  A user row headed by `at`, `batch`, `systemd-run`, `systemctl`,
  `run0` or `pkexec` without `runs_code` now loads with the code-running-head
  warning.
- `cp`, `mkdir`, `rm` and `uniq` now treat every config file name lefthook
  looks for by itself like `lefthook.yml`: `lefthook`, `.lefthook` and
  `.config/lefthook`, each also as `-local`, with `.yml`, `.yaml`, `.json`,
  `.jsonc` or `.toml`. `cp x lefthook-local.yml` and
  `cp x .config/lefthook.toml` were Allow and are now Block (Ask below
  another directory), as the next git hook lefthook runs (a commit, say)
  runs what they write (#1354).
- `cp -R` with `.config` as any operand and `rm -r` of `.config` are Ask: a
  recursive copy into it or removal of it writes or removes
  `.config/lefthook.*` without naming it, and the rule cannot tell a source
  from the destination. They were Allow. `cp -R p .config/nvim` stays Allow
  (#1370).
- `sem`, `sg`, `hyperfine`, `entr` and `osascript` are never-relaxed heads,
  so the `[sandbox]` mode no longer turns `sem 'doas ls'`,
  `sg grp -c 'doas ls'`, `hyperfine 'doas ls'`, `entr -s 'doas ls'` or an
  `osascript -e` Terminal script into Allow. The same name rules apply as
  for the heads above (`semgrep` and `sgdisk` turn the relaxation off too).
  A user row headed by `sem`, `sg`, `hyperfine` or `entr` without `runs_code`
  now loads with the code-running-head warning.
- `open`, `shortcuts` and `automator` are never-relaxed heads, so the
  `[sandbox]` mode no longer turns `open -a Terminal x.sh`, `open x.command`,
  `timeout 5 shortcuts run x` or `automator x.workflow` into Allow (a bare
  `shortcuts` command was already strict through `sh`): each hands the
  file, app or workflow to a service outside the sandbox (#1374). The same
  name rules apply as for the heads above: a word whose basename equals one
  of them in any case (`make open`, `timeout 5 shortcuts run x`) or a command name that
  starts with `open` (`openssl`, `opencode`) turns the relaxation off for
  the whole line. A user row headed by `open`, `shortcuts` or `automator`
  without `runs_code` now loads with the code-running-head warning.
- `genv`, `trap`, `pwsh-lts` and `pwsh-preview` are never-relaxed heads, so
  the `[sandbox]` mode no longer turns `genv -S 'sudo ls'`,
  `trap 'sudo ls' EXIT` or `timeout 5 pwsh-lts -c 'doas ls'` into Allow, as
  it already did not for `env` and `pwsh`: each runs a command string whose
  words the strict test never sees. Plain uses such as `genv ls` or
  `trap - EXIT` are Ask in this mode too. The same name rules apply as for the
  heads above: a word whose basename equals one of them in any case
  (`make trap`) or a command name that starts with one turns the relaxation
  off for the whole line (#1388).
- `nix-shell` is a never-relaxed head, so the `[sandbox]` mode no longer turns
  `nix-shell --run 'doas ls'` into Allow. A plain `nix-shell` is Ask in this
  mode too, and the same name rules apply as for the heads above. A user row
  headed by `nix-shell` without `runs_code` now loads with the
  code-running-head warning. `npx -c` stays relaxed (#1391).

## 0.15.0 - 2026-12-04

### Added

- An opt-in `[sandbox]` mode with `strict_heads`. With it, a command whose
  head no catalog row names is Allow (logged as `allow_relaxed`) instead of
  Ask, unless one of its words is opaque, starts with `=`, has a non-ASCII
  byte in its last path component, or is a strict head, or its name starts
  with a strict head (`ghq` for `gh`, `cdk` for `cd`). The strict heads are
  the configured `strict_heads` names, the built-in never-relaxed heads
  (shells, string evaluators, `env`, `su`, `find`, cwd builtins, `ssh`,
  `docker`, `podman`, `kubectl`, ...) and the first word of every Block rule.
  One strict command anywhere in the line turns the relaxation off for the
  whole line. A call with `dangerouslyDisableSandbox: true` is decided
  without it. This Allow rests on a new assumption, P4: the harness sandbox
  is enabled. shguard does not check that; it only reads the call's
  `dangerouslyDisableSandbox`. Whatever a sandboxed process can reach then
  runs unprompted (`curl x | python3` is Allow in this mode); see
  docs/threat-model.md. Block and every command a row covers keep their
  decision, and without `[sandbox]` nothing is relaxed. `shguard check`
  prints the strict heads in effect (#1345).

### Changed

- A Bash call whose `dangerouslyDisableSandbox` is present but not a boolean
  is malformed input (Ask), with or without `[sandbox]` (#1345).

## 0.14.0 - 2026-11-18

### Added

- A rule target can set `literal_tilde = true` to match a leading `~` as
  the literal byte a quoted `'~'` word keeps, instead of the shell-expanded
  home directory. The pattern must start with `~` (#1318).

### Changed

- `rg`, `grep`, `ls`, `tree`, `eza` and `tokei` are `cwd_sensitive`, as `fd`
  is: after any `cd` they are Ask, so `cd / && ls -R` and
  `cd && rg --hidden -e x` no longer read a broad root without a path
  operand. `cd src && ls` is Ask too (#1320).
- An `rg` word that starts with `=` is Ask, since rg reads `-f=.env` as the
  file `.env` while shguard saw the path `=.env` (#1315).
- A `git` word that starts with `:` is Ask, so index blobs (`git show :.env`)
  and magic pathspecs (`:(icase).ENV`) no longer bypass the credential rules
  (#1321).
- `git stash list --format` takes an optional glued value, as on `git log`,
  so `git stash list --format --output=x` is Ask: git opens `--output` for
  writing (#1322).
- `git push` to an `ftp:` or `ftps:` URL is Ask, as `git fetch` already was
  (#1317).
- A quoted leading `~` in a `git` remote or path (`git push '~/x' main`) is
  Ask, since git expands it itself (#1318).
- The decision log classes `parse_refusal:empty_command` and
  `parse_refusal:malformed_input` are now `empty_command` and
  `malformed_input`, so the `parse_refusal:` prefix always carries a parser
  kind. Lines written by 0.13.0 keep the old names, and `shguard report`
  counts them as `invalid` (#1276, #1274).
- `shguard report` counts a line whose `class` is not a class name it knows
  as `invalid`, and never prints that text, so a forged or newer class value
  cannot reach the terminal, `--show-commands` included (#1274).
- `shguard report --show-commands` writes a command JSON-quoted with every
  control character and the bidi embedding, override and isolate controls
  (U+202A-U+202E, U+2066-U+2069) left raw by the quoting escaped as
  `\u{XXXX}`, so a logged command cannot drive the terminal or reorder its
  text. DEL, the C1 controls and the bidi controls used to pass through
  unescaped (#1275).
- A non-ASCII byte in a `[[rule]]` key segment, the head included
  (`["git", "Push\u{127}"]`), is now a load error (`NonAsciiRuleSegment`),
  as it is for row keys since 0.13.0 (#1207). Such a rule used to load and
  never fire. A 0.13.0 config with such a rule fails to load, so the hook
  denies every Bash call until the key is spelled in ASCII (#1249). Row
  load messages now print the key escaped to ASCII (#1247).

## 0.13.0 - 2026-11-15

### Added

- Each decision log line has a stable `class` field (`allow`,
  `allow_user_row`, `allow_user_code_row`, `rule_hit`, `unknown:<kind>`, `parse_refusal:<kind>`,
  `load_error`), and `shguard report [--show-commands] <log>` counts a log by
  class without printing command text unless asked (#1243).
- An Allow that needs a user row that does not set `runs_code` for a head that
  runs other code or has option syntax the grammar cannot express has its own
  hook reason and the class `allow_user_code_row`, so the risk shows in the
  hook and the log without running `shguard check` (#1270).
- `shguard check --deny-warnings` (for catalog files, and with `--config`)
  exits 1 when the load prints any warning, so CI or a pre-commit hook can
  fail on a warned row; without the flag the exit codes are unchanged (#1271).

### Changed

- A user row for a head that runs other code or has option syntax the
  grammar cannot express (an interpreter, shell, wrapper, remote session,
  `find`, `ps`, as the README lists) and that does not set `runs_code` is
  now a warning, not a load error. Such a config failed to load on 0.12.0
  and now loads, so the row can make shguard Allow commands under that head.
  `shguard check` and `shguard check --config` print each warning to stderr
  and exit 0; the hook prints none. Set `runs_code = true` to keep the head
  an Ask (#1242); when the load also has errors, they print the warnings
  after the errors and exit 1 (#1269). An embedded catalog row with such a
  head and no `runs_code` is still a load error (#1265).
- The hook reason of an Allow that only a user `[[row]]` gives, a row that
  loads without a warning, reads "covered by the catalog through a user
  [[row]]; no rule hit", and the decision log line carries it (#1242).
- More heads are treated as code-running, so a user row for one of them
  without `runs_code` loads with the warning above (#1242), and an embedded
  row for one is a load error (#1265): `pythonw-3.12` (`pythonw` followed by
  `-` and a digit), `pwsh-preview`, `pwsh-lts` and a versioned `wish`
  (`wish8.6`, `wish-8.6`) (#1211, #1212, #1217), and 25 more: `r`, `jirb`,
  `jrubyc`, `escript`, `erl`, `elixirc`, `mix`, `groovysh`, `groovyconsole`,
  `tkcon`, `nodejs`, `mawk`, `nawk`, `mksh`, `ash`, `yash`, `nu`, `elvish`,
  `xonsh`, `busybox`, `stdbuf`, `setsid`, `chroot`, `podman` and `screen`
  (#1218). Heads compare in ASCII lower case, as for the other heads.
- A non-ASCII byte in a row key segment after the head
  (`["git", "Clipp\u{17f}"]`) is now a load error (`NonAsciiSegment`), as it
  already was for the head. A 0.12.0 config with such a row fails to load, so
  the hook denies every Bash call until the key is spelled in ASCII (#1207).
- The duplicate-row check keeps a key segment that starts with `-` or `+`
  (an option spelling) case-sensitive, so rows keyed `["fd", "-x"]` and
  `["fd", "-X"]` are different rows and load together. Other segments still
  fold ASCII case, so `FD` still collides with `fd` (#1205).

## 0.12.0 - 2026-11-10

### Added

- `shguard check --config [<path>]` checks a config file as the hook loads
  it (#1124).

### Changed

- `cargo build|check|test|clippy|doc`: option values now go through the path
  checks (a variable, `..` or non-ASCII value is asked). Any `-` value is
  asked on build, check and doc; on test and clippy a word after
  `-p`/`--bin`/`--example`/`--test`/`--bench` is read as cargo does, so a
  hidden option (`-p --config=x -p y`, `-p -m/x/Cargo.toml`) is not allowed.
  A `--fix` anywhere in a `cargo clippy` command is asked (#1225).
- tree: `-L`, `-P` and `-I` are no longer listed, so they are asked (#1224).
- `shguard check` exits 2 (usage error) when its first catalog path starts
  with `-`, so write such a path `./-name`: `shguard check -foo.toml`, which
  0.11.1 read as a file, must now be `shguard check ./-foo.toml` (#1124).
- The loader refuses more user rows that 0.11.1 accepted. A head that can
  never get a covering row (an interpreter, shell, wrapper, remote session
  or tool whose options the grammar cannot express, as the README lists)
  under another ASCII case (`Python3`, `ENV`, `SSH`), or a versioned
  `python` spelling (`python3.10`, and any `python` followed by a digit), is
  now treated like `python3` and `env`: the row must set `runs_code`. A
  parent option that spells a `runs_code` child's key and whose value is
  `{ optional = "code" }` is also refused; it must be `{ takes = "code" }`,
  since only that makes the option run its value. Such a config fails to
  load, so the hook denies every Bash call until the row is fixed (#1125).
- A head that has code-running options (`fd` with `-x`, `split` with
  `--filter`) is now recognised under any ASCII case. A row headed `SPLIT`
  that lists `--filter` as a plain flag loaded on 0.11.1 and now fails to
  load with the same error as one headed `split`, so the hook denies every
  Bash call until the row is fixed (#1138).
- `pythonw` (the framework GUI build of `python`), and `pythonw` followed by
  a digit (`pythonw3.12`), are now treated like `python3`: the row must set
  `runs_code`. A config with such a row and no `runs_code` loaded on 0.11.1
  and now fails to load, so the hook denies every Bash call until the row is
  fixed (#1139).
- `perl`, `ruby`, `php` and `lua` followed by a digit (`ruby3.1`,
  `perl5.30`) are now treated like the bare name, and `pypy`, `pypy3`,
  `ipython`, `luajit`, `tclsh`, `expect` and `pwsh` are new interpreter
  heads: the row must set `runs_code`. A config with such a row and no
  `runs_code` loaded on 0.11.1 and now fails to load, so the hook denies
  every Bash call until the row is fixed (#1140).
- A row head with a non-ASCII byte (`baſh`) is now a load error, even when
  the row sets `runs_code`. A config that loaded on 0.11.1 with one now
  fails to load, so the hook denies every Bash call until the row is fixed
  (#1141).
- Row keys that differ only in ASCII case now count as duplicates, so a
  user row keyed `FD` or `Fd` next to the embedded `fd` row, or two user rows
  that differ only in case, is a load error. Such a config loaded on 0.11.1
  and now fails to load, so the hook denies every Bash call until the row is
  fixed (#1168).
- The version suffix of an interpreter head may also start with a hyphen
  and a digit (`python-3.10`, `ruby-3.1`, `luajit-2.1.0-beta3`), and
  `luajit` and `pwsh` followed by a digit are versioned spellings too
  (#1178). So are `pypy`, `ipython` and `tclsh` followed by a digit
  (`pypy3.10`, `ipython3`, `tclsh8.6`) (#1177). A row with such a head and
  no `runs_code` loaded on 0.11.1 and now fails to load, so the hook denies
  every Bash call until the row is fixed.
- The heads `jruby`, `truffleruby`, `irb`, `erb`, `wish`, `elixir`, `iex`,
  `groovy`, `julia` and `Rscript` are now treated like `ruby` and `python3`:
  the row must set `runs_code`. A config with such a row and no `runs_code`
  loaded on 0.11.1 and now fails to load, so the hook denies every Bash call
  until the row is fixed (#1179).

## 0.11.1 - 2026-11-02

### Added

- Embedded rows for `git remote` (lists the configured remotes, `-v`) and
  `git remote prune` (`-n`): it prunes the stale remote-tracking refs of a
  configured remote. URL and `ext::` operands are asked, because git falls
  back to a URL when the operand is not a configured remote. `git fetch
  --prune` stays Ask because a refspec argument can point it at local
  branches.

## 0.11.0 - 2026-11-01

### Added

- An embedded `fd` row: names only, without `-x`/`--exec`,
  `-X`/`--exec-batch`, `-l`/`--list-details`, `-C`/`--base-directory` or
  `--ignore-file`; `fd` from `/` or a home directory is Ask, and so is `fd`
  after a `cd` (#1111).
- Embedded rows for `git add`, `git commit`, `git fetch`, `git switch`,
  `git stash` (with `list`, `show`, `pop`, `apply`), a GET-only `gh api`,
  `eza` and `tree`; `git log` takes `-<number>` (`-5`). A bare `git commit`
  is Allowed and opens the editor (#1115).
- README recipes for user rows the catalog leaves out: `gh pr create`, `jq`,
  `nix build` (#1115).
- Rule targets of kind `component` and `component_prefix`: the pattern is
  one or more whole segments anywhere in the path (`.ssh` covers
  `/Users/me/.ssh/id_rsa` and `sub/.ssh`), or starts one (`.env.` covers
  `app/.env.local`). Proved in the kernel (#1113).
- Recursive reads (`grep -r`, `rg`, `ls -R`, `fd`, `tree`, `eza`) of
  `/System` (which holds the `/System/Volumes/Data` firmlink to every
  home), `/var/root` and `/private/var/root` are Ask, like
  the other spellings of the home and root directories (#1113).
- A search pattern of `grep` or `rg` that names a credential file is a path
  word, so `grep .ssh docs/` and `grep -rn .env src/` are Ask; pass it with
  `-e PATTERN` (`grep -e .ssh docs/`) to search for the text (#1113).
- Reads and `git` operations on `.env.*` siblings such as `.env.example`
  are Ask too (`git add .env.example`, `cat .env.example`) (#1113).
- A `component` or `component_prefix` target with a `..` segment is a load
  error (#1113).
- An optional `reason` on `[[rule]]` and a `[[hint]] key text` table, in the
  catalog and the user config. The text is appended to the hook's reason
  when the rule hits, or when a command under the hint's key is Unknown; no
  decision changes. Embedded rules carry reasons, and `find`,
  `git checkout` and `git restore` have hints (#1112).
- `packages.default` in the flake: the `shguard` binary built with
  nixpkgs' `rustPlatform.buildRustPackage` from `Cargo.lock`, so a Nix
  configuration can install it from a pinned rev (#1114).

### Changed

- The embedded catalog now has rows keyed `git add`, `git commit`,
  `git fetch`, `git switch`, `git stash`, `gh api`, `eza` and `tree`. A user
  config with its own row under one of those keys fails to load (duplicate
  key, every Bash call is denied) until that row is removed (#1115).
- `fd`, `split` and `gsplit` are no longer denylisted heads. A row for one of
  them, or for `fdfind` (embedded or user), loads when it leaves out the
  options that run code (`fd -x`/`-X`/`-l`, `split --filter` and its
  abbreviations) or declares that they take a `code` value; listing one any
  other way is a load error (#1111).
- A row whose head holds a `/` (`/bin/bash`, `/opt/homebrew/bin/fd`) is a
  load error: the kernel matches heads byte for byte, so a path head skipped
  the head checks (#1111).
- The credential rules of `cat`, `head`, `tail`, `grep`, `rg`, `wc` and
  `sort` match credential names at any depth and under any spelling of the
  home directory, so `cat /Users/me/.ssh/id_rsa` and `cat sub/.env` are Ask;
  `cp`, `uniq` and `git` get the same rule, which also makes `cp x .env`
  an Ask (#1113).

## 0.10.0 - 2026-10-31

A rebuild. The 0.9 engine is preserved at the tag `legacy-v0.9.5`.

### Breaking

- **Unknown input is Ask.** 0.9 allowed what no rule matched; now Allow
  needs every simple command covered by the closed catalog, with no rule hit
  (see the promise in the README).
- **New config schema.** The 0.9 keys (`[[deny]]`, `[[ask]]`, `[[allow]]`,
  `[[redirect]]`, `[[pipeline]]`, `escalation_floor`, `decision_log_path`)
  are gone. A 0.9 config fails to load, which denies every Bash call; the
  reason names it as a 0.9 config. Move it aside, run `shguard init`, and
  re-add your policy as `[[rule]]` or `[[row]]` entries.
- **Default `ask_outcome = "deny"`.** A 0.9 config of comments only loads
  without error and now refuses every Ask; add `ask_outcome = "ask"` to be
  asked.
- **`$XDG_CONFIG_HOME` is not read.** The config is at `SHGUARD_CONFIG`
  (absolute) or `~/.config/shguard/config.toml`.
- **`decision_log` replaces `decision_log_path`.** Its directory must
  exist; each line holds the command text.
- **Library API.** `parse_config` returns a `ConfigHead` (`ask_outcome`,
  `decision_log`), and `Settings` has a `decision_log` field.

### Added

- A kernel proved with Creusot, a bash-subset parser checked against bash,
  brush-parser and shfmt, and an embedded catalog for core tools, git, gh
  and cargo.
- `shguard init`, which prints the hook entry with `"onFailure": "block"`.
- `shguard check <catalog.toml>...`.
- The loader rejects an empty rule `id`, a `~user` target, and `.` as a
  `prefix` or `under` target, none of which could locate or match anything.
- `cwd_sensitive` rows: git, gh and cargo after a `cd` are Ask.
