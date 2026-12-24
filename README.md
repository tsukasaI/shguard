# shguard

shguard is a `PreToolUse` hook for Claude Code. It reads the Bash command the
agent wants to run and answers Allow, Ask or Block.

## The promise

Allow means exactly this: shguard's parser read the whole command, every
simple command in it is covered by a closed, sourced command catalog, no rule
hit, and no position in it runs code. That holds under three assumptions:

- **P1.** bash reads every string the parser accepts as the same syntax tree.
- **P2.** Each catalog row's grammar matches how the real tool parses its
  arguments.
- **P3.** The environment is not hostile: `PATH`, exported shell functions
  (`BASH_FUNC_*`), and the repository's own hooks, config and build scripts.

With a `[sandbox]` table in the config, a command no catalog row covers is
also Allow (logged as `allow_relaxed`) unless it has an opaque word, a word
starting with `=` or with a non-ASCII byte in its name, or a strict head: a
name in `strict_heads`, a built-in never-relaxed head, or the first word of a
Block rule. Every word counts, not only the first: a word whose name after
the last `/` equals a strict head in any case makes its command strict, so
`eslint .`, `pnpm exec tsc` and `npm run watch` stay Ask (`.`, `exec` and
`watch` are never-relaxed heads). A command name that starts with a strict
head is strict too (`ghq` for `gh`, `shellcheck` for `sh`, `atuin` for `at`),
a head some row names keeps its decision, and one strict command anywhere in
the line turns the relaxation off for the whole line. These matches err
toward Ask on purpose (#1346). This adds **P4**: the harness sandbox is enabled
and the call does not set `dangerouslyDisableSandbox`; a call that does is
decided without the relaxation. Block is unchanged. `shguard check` prints the
strict heads in effect.

```toml
[sandbox]
strict_heads = ["git", "gh", "go"]
```

An Allow of a relative path word or a `cwd_sensitive` row rests on **P5**: the
hook input's `cwd` and `CLAUDE_PROJECT_DIR` are honest and the directory is
not swapped before the command runs (see *After a `cd`*).

Anything shguard cannot fully read, or does not know, is Ask (outside the
relaxed mode above). Allow is not a
claim that a command is safe: it is a claim about what shguard read and
checked. [docs/threat-model.md](docs/threat-model.md) lists what lies outside
the promise.

The decision logic is a small kernel written in Rust and proved with
[Creusot](https://github.com/creusot-rs/creusot): the kernel's code is checked
against its specification of the promise above, for every input.

## Install

Download `shguard-<target>` for your platform from
[Releases](https://github.com/tsukasaI/shguard/releases), check it against
`SHA256SUMS`, make it executable (`chmod +x`), and put it on `PATH` as
`shguard`. Or, from a checkout:

```console
$ cargo install --locked --path crates/shguard
$ shguard init
```

`shguard init` writes a config to `~/.config/shguard/config.toml` (or to
`SHGUARD_CONFIG`, which must be an absolute path) with `ask_outcome = "ask"`,
and prints the hook entry to add to `~/.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "/path/to/shguard",
            "args": [],
            "onFailure": "block"
          }
        ]
      }
    ]
  }
}
```

Keep `"onFailure": "block"` (Claude Code 2.1.295 or later). Without it, a
crash, a timeout or an exit status other than 0 and 2 is a non-blocking error,
and Claude Code runs the tool. `"args": []` runs shguard directly, without a
shell. `shguard init` never writes over an existing file.

## How it decides

| Answer | When |
|---|---|
| Allow | The promise above holds for the whole command. |
| Ask | The command, or part of it, is outside the parsed subset, has no catalog row, uses an option or form the row does not list, or hits an Ask rule. |
| Block | A Block rule hit (for example `rm -rf /`, `git push --force`, `gh ... -R host/o/r`). |

The parser accepts a subset of bash: simple commands, pipelines, `&&`, `||`,
`;`, newlines, quoting, `"${NAME}"`, a leading `~`, and four redirects:
`2>&1`, `>&2`, `>/dev/null` and `2>/dev/null`. Anything else (`$(...)`,
unquoted `$X`, globs, other redirects such as `> file` or `<`, subshells,
braces, assignments, `&`) is Ask, whatever the command. So are three forms
bash reads as plain text and zsh may expand: an unquoted word that starts
with `=`, an unquoted `^`, and an unquoted `#` inside a word. Quoted, they
are plain text (`git show 'HEAD^'`). An unquoted `=` or `~` after nothing but
empty quotes (`""~`) is Ask too, since zsh drops the quotes and expands it.

The embedded catalog (`catalog/*.toml`) covers read-mostly shell tools, `fd`
(without `-x`, `-X` and `-l`), `eza`, `tree`, read commands of `git`, its
local writes `add`, `commit`, `switch`, `stash` and `remote` (list and
`prune`), `fetch` and `push`, read commands of `gh` and a GET-only `gh api`,
and `cargo` build, check, test, clippy, fmt and doc. Every row names its
upstream source.

### After a `cd`

The kernel tracks commands that change the working directory (`cd`). After
one, in the same command line:

- a relative path word is Ask (`cd / && rm -rf usr`);
- a row marked `cwd_sensitive` is Ask whatever its words. Every `git`, `gh`
  and `cargo` row is marked, because those tools read configuration or code
  from the directory they run in (`.git/config`, the git remotes,
  `.cargo/config.toml`, `build.rs`): `cd /tmp/x && git status` is Ask,
  `git status` alone is Allow. The `fd`, `ls`, `grep`, `rg`, `tokei`, `eza`
  and `tree` rows are marked too, because with no path operand they read or
  list the working directory (`fd`, `rg`, `tokei` and `tree` always
  recursively; `ls -R`, `grep -r` and `eza -R`/`-T` on request)
  (`cd /Users/me && fd -H`).

A `cd` later in the line does not reach back: `git status; cd /tmp/x` is
Allow.

In Claude Code the `cd` of one Bash call carries over to the next, so a call
that does not start at the project root is decided as if a `cd` had already
run on its line: relative path words and `cwd_sensitive` rows are Ask
(`rm -rf objects refs` or `git status` after an earlier `cd .git`). A call
starts at the project root when the hook input's `cwd` and the
`CLAUDE_PROJECT_DIR` environment variable are both absolute paths and either

- name the same directory once resolved (a symlink to the project counts), or
- `cwd` holds a `.git` file of one `gitdir: <common>/worktrees/<name>` line
  whose `<common>` is the project's own git directory, and git's back-link
  agrees: `<common>/worktrees/<name>/gitdir` is a regular file whose one line
  names `cwd`'s `.git`. The recorded path is compared with `cwd` as written,
  not resolved (a relative one is read from `<common>/worktrees/<name>`), so a
  worktree whose recorded path crosses a symlink asks. That is a worktree of
  the same repository; a copied `.git` file has no such link. A submodule
  (`gitdir` under `.git/modules/`) does not count. The project's repository
  is read from `.git` directly in the project directory (a directory, or the
  `.git` file of a linked worktree); a project that is a subdirectory of a
  repository gets no worktree route.

Every other start is decided as after a `cd`: a subdirectory, `.git`,
`.claude`, a nested repository, an unrelated directory, a missing or
unreadable `cwd`, a missing `CLAUDE_PROJECT_DIR`, and, when a linked worktree
is the project, the main checkout. Only relative path words and
`cwd_sensitive` rows ask there; a command with only absolute or no path words
keeps its decision, and the `[sandbox]` mode still relaxes a command no row
covers. A `cd` to the project's absolute path is Allow when it is a call of
its own, so the agent can return to the root (`cd '<project>' && git status`
still asks, since the `cd` comes first on that line). Block decisions do not
change.

Limits: someone who can write inside the project's own `.git/worktrees/` can
still forge a worktree; the directory can be swapped between the check and
the run; and a caller that sends no `cwd`, or runs the hook without
`CLAUDE_PROJECT_DIR`, gets Ask for every relative path and `cwd_sensitive`
row.

## Config

```toml
ask_outcome = "ask"      # "deny" (the default) refuses every Ask
decision_log = "/home/you/.local/state/shguard/decisions.jsonl"   # optional

[[row]]    # the catalog row schema; `source` is required
[[rule]]   # the catalog rule schema; outcome "block" or "ask"
[[hint]]   # key = ["make"], text = "..." for an Unknown command under key
```

A rule may carry `reason = "..."`, which the hook appends to its reason when
the rule hits; a `[[hint]]` appends its `text` when a command under its key
is Unknown (the longest matching key wins; a hint needs no row; a key has
at most one hint among your files, and yours replaces an embedded hint with
the same key). Neither changes a decision. Each
text is at most 300 bytes, on one line, with no control, line separator,
invisible or format character, so the agent reads what you
wrote.

User rows and rules are merged with the embedded catalog and go through the
same checks. A user `[[row]]` widens what can be Allowed, and the user owns
that. A `[[rule]]` only raises a decision: `[[rule]] key = ["rm"]
outcome = "ask"` makes every `rm` an Ask. Under `ask_outcome = "ask"`, an
embedded Block still holds for the commands the catalog covers.

The embedded catalog has no covering row for some heads: interpreters and
shells (`bash`, `python3`, `node`, `sed`, `awk`, ...), wrappers that run
another command (`env`, `xargs`, `sudo`, `timeout`, ...), remote sessions
(`ssh`, `docker`, ...) and tools whose option syntax the grammar cannot
express (`find`, `tar`, `ps`). A user row for one of them that does not set
`runs_code = true` still loads, and lets shguard Allow the commands it
covers. That can break P2 above: wherever the row gives a word that the tool
runs a role other than `code`, shguard does not treat it as code, so "no
position in it runs code" no longer holds there. It also blinds the embedded
Block rules to a command wrapped by `env`, `sudo` or `xargs` under such a
row, since the rules see the wrapper's words, not the wrapped command. The
loader warns about such a row: `shguard check` and `shguard check --config`
print each warning on its own line to stderr and still exit 0 (with
`--deny-warnings` right after `check`, they exit 1 when any warning is
printed, so CI or a pre-commit hook can fail on one), and the hook prints
none. `runs_code = true` keeps every command under the head an Ask.
An Allow where a user `[[row]]` covers at least one command says so in the
hook reason, "covered by the catalog through a user [[row]]; no rule hit",
and so does its decision log line, even if the embedded catalog alone would
Allow the line. An Allow where a row that loaded with this warning covers a
command has its own reason and the class `allow_user_code_row`.
`fd` (`fdfind`), `split` and `gsplit` run code only through known options
(`fd -x`/`-X`/`-l`, `split --filter`); a row for them loads only when it
leaves those options out or declares that they take a `code` value
(`value = { takes = "code" }`). The embedded `fd-ask-broad` rule (fd from
`/` or a home directory is Ask) is keyed `fd` only; a user `fdfind` row
needs its own rule with `key = ["fdfind"]`. `fd` already has an embedded
row, and a second row with the same key is a load error (the duplicate
check ignores ASCII case, so `FD` collides with `fd`), so user rows are
for `fdfind`, `split` and `gsplit`.

### Rows the catalog leaves out

Some commands are left out of the embedded catalog on purpose. Each recipe
below is a user `[[row]]`: adding it widens Allow, and the risk named next
to it is yours.

- `gh pr create` and `gh issue create` write to GitHub. A `--body-file`
  option would post any file the agent names, so the recipe takes the body
  inline.
- `jq`: `--arg name value` and `--argjson` take two values, which the grammar
  cannot express, so they stay Unknown. `jq -n env` and `$ENV` print the
  environment, tokens included, and `jq . <file>` reads any file; add a
  `[[rule]]` with the credential targets of the embedded `cat` rule.
- Credential rules read a search pattern as a path: `grep .ssh docs/` is
  Ask. Pass the pattern with `-e` (`grep -e .ssh docs/`) to search for the
  text.
- `nix build`: it runs the flake's code (derivation builders; on macOS the
  Nix sandbox is off by default), and an installable can name a remote flake
  (`github:o/r#x`), which is code from outside the repository.
- `bun` is an inexpressible head, so these rows load with a warning (see
  above; leave out `runs_code`, or every command stays an Ask). `bun test` runs
  the test files under the paths it is given (the working directory by
  default). An absolute or `~` path is Ask through the recipe's `[[rule]]`,
  and bun runs a file named with `./` even when it is not a `*.test.*` file. `bunfig.toml`
  can preload a script before them. `bun run <script>` runs a `package.json`
  script, which is arbitrary code, and also runs `pre<script>`/`post<script>`
  and any script it calls, so the recipe gives each script its own row: list
  only scripts you have read, together with their `pre<script>`/`post<script>`
  scripts and any script they call. A script name with no row,
  a file (`bun run x.ts`), `bun x.ts`, `bun -e` and `bunx` stay Ask, and so do
  extra arguments to a script (`bun run lint --fix`). `bun test` takes only
  file filters and `-t`/`--test-name-pattern`; `--preload`, `-u` and the rest
  are left out. The rows are `cwd_sensitive`, so they are Ask after a `cd`.
- `git checkout` and `git restore` have no recipe: a row cannot require an
  option, so a row that allows `git checkout -b x` also allows
  `git checkout f`, which throws away local changes. Use `git switch -c`.

```toml
[[row]]
key = ["gh", "pr", "create"]
source = "https://cli.github.com/manual/gh_pr_create"
cwd_sensitive = true      # required under the embedded `gh pr` row
order = "permute"
dashdash = "ends"
positionals = []
opt = [
  { short = "t", long = "title", value = { takes = "inert" } },
  { short = "b", long = "body", value = { takes = "inert" } },
  { short = "B", long = "base", value = { takes = "inert" } },
  { short = "d", long = "draft" },
]

[[row]]
key = ["jq"]
source = "https://jqlang.org/manual/"
order = "permute"
dashdash = "ends"
positionals = ["inert"]   # the filter
rest = "path"
opt = [
  { short = "r", long = "raw-output" },
  { short = "c", long = "compact-output" },
  { short = "n", long = "null-input" },
  { short = "s", long = "slurp" },
  { short = "e", long = "exit-status" },
]

# A child key needs a row for its parent key.
[[row]]
key = ["nix"]
source = "https://nix.dev/manual/nix/latest/command-ref/new-cli/nix"
cwd_sensitive = true
order = "strict"
dashdash = "ends"
positionals = []

[[row]]
key = ["nix", "build"]
source = "https://nix.dev/manual/nix/latest/command-ref/new-cli/nix3-build"
cwd_sensitive = true
order = "permute"
dashdash = "ends"
rest = "path"
opt = [{ short = "L", long = "print-build-logs" }, { long = "no-link" }]

[[row]]
key = ["bun"]
source = "https://bun.sh/docs/cli/run"
cwd_sensitive = true
order = "strict"
dashdash = "ends"
positionals = []

[[row]]
key = ["bun", "run"]
source = "https://bun.sh/docs/cli/run"
cwd_sensitive = true
order = "strict"
dashdash = "ends"
positionals = []

[[row]]
key = ["bun", "test"]
source = "https://bun.sh/docs/cli/test"
cwd_sensitive = true
order = "permute"
dashdash = "ends"
rest = "path"
opt = [{ short = "t", long = "test-name-pattern", value = { takes = "inert" } }]

# Asks for an absolute or `~` path (`bun test /` scans the whole filesystem).
[[rule]]
id = "bun-test-absolute-path"
key = ["bun", "test"]
targets = [{ pat = "/", kind = "prefix" }, { pat = "~", kind = "prefix" }]
outcome = "ask"
reason = "bun test is asked for absolute and `~` paths; use a path relative to the repository"

# One row per script you have read; each script is arbitrary code.
[[row]]
key = ["bun", "run", "lint"]
source = "https://bun.sh/docs/cli/run"
cwd_sensitive = true
order = "strict"
dashdash = "ends"
positionals = []

[[row]]
key = ["bun", "run", "typecheck"]
source = "https://bun.sh/docs/cli/run"
cwd_sensitive = true
order = "strict"
dashdash = "ends"
positionals = []
```

The grammar has no option with more than one value and cannot require an
option (`git commit` without `-m` opens the editor and waits).

A config or catalog that fails to load makes the hook deny every Bash call,
with the first error as the reason. `shguard check --config [<path>]` loads a
config the way the hook does (merged with the embedded catalog, with
`ask_outcome` and `decision_log`) and prints each error and warning; a relative `<path>`
is read from the current directory, while `SHGUARD_CONFIG` itself must be
absolute. Without a path it checks the file the hook would read with the same
`HOME` and `SHGUARD_CONFIG`, and a missing file there is fine (no config,
embedded catalog only; a line on stderr says so). A dangling symlink at that
file or at a directory above it is a load error. For `decision_log` it only
checks that the value parses and is an absolute path, so a path the hook
cannot write (see [Decision log](#decision-log)) passes `check --config`
and fails only when the hook writes the log.
`shguard check <file.toml>...` checks standalone catalog files; write a path
that starts with `-` as `./-name`. Both exit 0 when everything loads, 1 when
something does not, and 2 on a usage error. `shguard check --deny-warnings`
(in either form, written right after `check`) also exits 1 when the load
succeeds with a warning.

### Decision log

`decision_log` turns on an append-only JSON Lines file, one line per Bash
decision: `{"ts": <unix seconds>, "decision": "allow"|"ask"|"deny",
"reason": ..., "command": ..., "class": ...}`. It is off unless set. The path
must be absolute and its directory must exist; put it where the agent cannot
write.
The file is kept at mode 0600, and the log is not written when the path is a
symlink, a hard link, or anything but a regular file. **Each line holds the
command text**, so the file can hold secrets that were typed on a command
line. The log is written after the answer, with a 500 ms bound; a log that
cannot be written is reported on stderr and never changes the answer.

`class` names the path that produced the answer, from the type of the reason
and never from its text. It is not a safety grade. The names are stable from
the release after 0.13.0 (see the note after `malformed_input`):

- `allow`: embedded rows cover every command.
- `allow_user_row`: a user `[[row]]` covers at least one command, even if the
  embedded catalog alone would Allow the line.
- `allow_user_code_row`: a user `[[row]]` that does not set `runs_code` for a
  head that runs other code or has option syntax the grammar cannot express
  (the row that loads with a warning) covers at least one command. It wins
  over `allow_user_row`.
- `rule_hit`: a rule hit (an Ask or a deny).
- `unknown:<kind>`: the catalog does not cover the command. `<kind>` is one of
  `no_row`, `opaque_command_name`, `unknown_option`, `opaque_option`,
  `missing_value`, `flag_given_value`, `dash_dash_not_allowed`,
  `extra_operand`, `option_after_operand`, `plus_word`, `code_role`,
  `runs_code`, `unknown_subcommand`, `path_opaque`, `path_dot_dot`,
  `path_non_ascii`, `path_after_cd`, `sensitive_after_cd`. The last two also
  cover a call that started away from the project root.
- `parse_refusal:<kind>`: the command is outside the parsed subset.
  `<kind>` is the construct, such as `unquoted_dollar`, `backquote`, `glob`,
  `input_redirect` or `redirect_target` (the full list is `UnsupportedKind`
  in `shguard-syntax`, in snake case).
- `empty_command`: the command is empty.
- `malformed_input`: hook input that is not the hook contract. 0.13.0 wrote
  these two as `parse_refusal:empty_command` and
  `parse_refusal:malformed_input`; `report` no longer knows those names and
  counts such lines as `invalid`.
- `load_error`: the config or catalog failed to load. The hook denies, and
  since the log path comes from that config, such a line is not written in
  practice.

`shguard report [--show-commands] <log>` counts a log by class. It reads the
file line by line and prints one `<count>\t<class>` line per class, most
frequent first and by name among equals, the top 20 classes, then
`<total>\ttotal`, which counts every non-empty line, listed or not. A line
without `class` (written by an earlier version) counts as `unclassified`. A
line that is not UTF-8, is not a JSON object, is longer than 2 MiB, or whose
`class` is not a class name of this version counts as `invalid`; a class name
from a newer shguard counts as `invalid` too, and its text is never printed.
**The default output has no command text.** `--show-commands` also prints,
under each listed class, its five most frequent distinct commands as
`\t<count>\t<command>`. The command is JSON-quoted, and every control
character and the bidi embedding, override and isolate controls
(U+202A-U+202E, U+2066-U+2069) that the quoting leaves raw is written as
`\u{XXXX}`, so a logged command cannot drive the terminal; that output can
hold secrets, like the log. `report` exits 0, 1 for a log it cannot read or a
report it cannot write, and 2 on a usage error.

## Migrating from 0.9

The 0.9 config schema (`[[deny]]`, `[[ask]]`, `[[allow]]`, `[[redirect]]`,
`[[pipeline]]`, `escalation_floor`, `decision_log_path`) is gone. A 0.9 config
fails to load, which denies every Bash call; the reason says so. To migrate:

1. Move the old file aside (`mv ~/.config/shguard/config.toml{,.0.9}`).
2. Run `shguard init`.
3. Re-add your own policy as `[[rule]]` entries (to raise a decision) or
   `[[row]]` entries (to allow a command the catalog does not cover).

Two changes produce no error:

- A 0.9 config of comments only (what 0.9's `init` wrote) loads, and gets the
  new default `ask_outcome = "deny"`. Add `ask_outcome = "ask"` to keep being
  asked.
- `$XDG_CONFIG_HOME` is no longer read. The config is at `SHGUARD_CONFIG` or
  `~/.config/shguard/config.toml`.

Unknown input is Ask now: 0.9 allowed what no rule matched.

## Status

0.10.0 is the first release of the rebuild (see `CHANGELOG.md`). The
previous implementation is preserved at the tag
`legacy-v0.9.5`. `acceptance/` holds command corpora carried over from it;
each row's decision fields describe the old engine, not expectations for the
new one.

## License

MIT OR Apache-2.0. The proof-only kernel dependency `creusot-std`
(LGPL-2.1-or-later) exists only under `cargo creusot` and is not part of a
build.
