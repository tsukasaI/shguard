# shguard

A `PreToolUse` hook for Claude Code that decides Allow / Ask / Block for a
Bash command. The decision logic is a small kernel proved with Creusot.

## The promise

Allow means: the parser read the whole command, every simple command in it is
covered by the closed catalog, no rule hit, and no code-running position is
present. It holds under three assumptions:

- P1: bash reads every string our parser accepts as the same AST.
- P2: each catalog row's grammar matches the real tool's argv parsing.
- P3: the environment is not hostile (PATH, `BASH_FUNC_*`, repo-local hooks).

A config with a `[sandbox]` table adds a second kind of Allow, the relaxed
Allow (class `allow_relaxed`): a command no row covers and no row key heads,
whose words carry no opaque part, no strict head (configured `strict_heads`,
the built-in never-relaxed heads, the first word of every Block rule key) and
no `=` name. It holds under one more assumption:

- P4: the harness sandbox is enabled and the call does not opt out. The hook
  reads `dangerouslyDisableSandbox: true` as an opt-out and then decides with
  the plain engine. A line runs unsandboxed only when every command in it is
  strict, and whatever a sandboxed process can reach is acceptable unprompted.

Block is never relaxed, and a row-covered command keeps its decision.

Every Allow of a relative path word or a `cwd_sensitive` row also rests on
one more assumption, about where the call starts:

- P5: the hook input's `cwd` and `CLAUDE_PROJECT_DIR` are honest and the
  directory is not swapped before the command runs. A call starts at the
  project root only when they name the same directory or `cwd` is a linked
  worktree of the project's repository (`crates/shguard/src/start_dir.rs`:
  the `.git` file and git's back-link `<common>/worktrees/<name>/gitdir`
  must agree; the recorded path is compared as written, so a worktree whose
  recorded path crosses a symlink asks; the repository is read from `.git`
  directly in the project directory, with no walk up); anything else decides
  as if a `cd` had already run. Writing inside the project's own
  `.git/worktrees/` forges one.

Allow is NOT "safe". Never write docs, messages or tests that say it is.
Unknown input is Ask, except a command the relaxed Allow above covers. Legacy
code is at tag `legacy-v0.9.5`.

## Before writing or reviewing any code

Source: https://github.com/tsukasaI/coding-guidelines (installed under
~/.claude by the owner's dotfiles). The guides linked in
~/.claude/rules/coding-guidelines/ load when a file matching their `paths:`
is read. Before reviewing a diff without reading the files, or editing
`[workspace.lints]` in `Cargo.toml` or `.github/workflows/`, read
`principles.md`, `comments.md`, `languages/rust.md` and `patterns/tooling.md`
under ~/.claude/coding-guidelines/ by path. Before editing `[workspace.lints]`,
`clippy.toml` or `deny.toml`, read `languages/rust-tooling.md` there too; it
holds the lint settings and their reasons.

Precedence when guides conflict: language guide > comments.md > principles.
The proof-shape ADR (confirmed Creusot 0.14 spellings) is `spikes/README.md`.

## Layout

- `crates/shguard-kernel/`: verified. Its only dependency is `creusot-std`,
  declared under `[target.'cfg(creusot)'.dependencies]`, so it exists only
  under `cargo creusot`. It is LGPL-2.1-or-later and never enters a shipped
  build. `deny.toml`'s `[graph] targets` prunes it (and every dependency
  whose `cfg` is false on all listed triples, custom cfgs included) from all
  cargo-deny checks, not only licenses;
  keep that list equal to the release triples.
- `crates/shguard-syntax/`: subset lexer/parser to the kernel AST; Kani,
  proptest and differential tests.
- `crates/shguard/`: lib + bin; hook adapter, CLI, config, TOML loader,
  decision log. `main` is the composition root (env read and config loaded once from there).
- `catalog/*.toml`: embedded default catalog and rules.
- `acceptance/`: corpora (`must_not_allow`, `guardfall`, ...). Their
  old-engine fields are not expectations.
- `spikes/`: separate workspace (Creusot experiments); not built by the root.

Recorded exceptions to `~/.claude/coding-guidelines/languages/rust.md`: the
workspace split (the kernel needs zero deps besides `creusot-std` to be
verifiable) and the nightly Creusot toolchain, confined to its own CI job
(production stays on stable).

## Rust style

2024 edition, stable, `unsafe_code = "forbid"`, lints in `[workspace.lints]`
(including `wildcard_enum_match_arm = "deny"`). One `thiserror` type per seam,
no `unwrap`/`expect` outside tests, no `catch_unwind`, no `OnceLock`
singletons, newtypes and enums instead of flag structs.

## Kernel rules (`shguard-kernel`)

- Bytes, not strings. No iterators, closures, `dyn`, async or traits: index
  loops with `#[invariant]`s.
- No `_` arm when matching our own enums.
- Every `pub fn` has a contract; every loop and recursion has a `#[variant]`.
- Lemmas are `lemma_*` and live next to the code they are about.
- Allow can only be built from a `Witness` bound to the input it certifies
  (#1006): the `Witness` (built only by `classify_script`) owns the
  `Script`, and its invariant is `covered_script`.
- A ghost field (`Snapshot<..>`) takes `#[cfg(creusot)]` both on the struct
  field and on the field in the struct literal
  (`#[cfg(creusot)] cat: snapshot!(*cat)`), so normal builds have neither.
- Nothing may reference `creusot-std` unconditionally, because normal builds
  do not have it. Contracts go through `cfg_attr` only
  (`#[cfg_attr(creusot, ensures(..))]`, likewise `requires`, `check`,
  `variant`, `invariant`, `derive(DeepModel)`); logic functions, lemmas,
  `proof_assert!`, `snapshot!` and the prelude import take `#[cfg(creusot)]`
  on the whole item or statement. Spec-only parameters need
  `#[cfg_attr(not(creusot), expect(unused_variables, reason = "..."))]`.
- Constants that an open logic function mentions must be `pub`: Creusot
  refuses to unfold an open function that names a less visible item.
- Data model (`ast`, `catalog`, `rule`): fields are `pub(crate)`; other crates
  build a type that carries an invariant only through its checked constructors
  (returns `Option`, contract `Some(x) ==> fields equal inputs`,
  `None ==> !wf(inputs)`), and the type has a `#[cfg(creusot)] impl Invariant`.
  Enum variants cannot be hidden, so wrap a constrained payload in a sealed
  newtype (`OptName::Long(LongName)`); `#[non_exhaustive]` does not stop
  mutation through `&mut` patterns.
  - A logic item or `Invariant` impl that reads a `pub(crate)` field must be
    `#[logic(open(crate))]`; plain `open` fails with "would call a
    less-visible item". The `wf` predicates over views stay `open`.
  - `derive(DeepModel)` (so Creusot's `PartialEq`) fails on a struct with
    `pub(crate)` fields for the same reason. Such structs derive
    `PartialEq, Eq` only under `cfg_attr(not(creusot), ..)`; logic `==` needs
    neither.
  - Likewise a logic fn over a private type (e.g. a private program enum)
    cannot be `open`, not even when the fn itself is private; give it plain
    `#[logic]`, whose body is still visible inside its own module.
  - `Vec::is_empty` is not `terminates`; write `<[_]>::is_empty(&v)`.
  - A refinement of a loop is easiest against a tail-recursive spec that
    carries the loop state as accumulators (`argv_go(.., i, ended, k,
    slots, seen)`): the invariant is `go(state) == spec(input)`, and each
    iteration unfolds `go` once. Do not write mutually recursive fns:
    Creusot 0.14 rejects them (`spikes/README.md` (c); not retried for logic
    fns). Per-step helpers (`word_l`, `cluster_l`) return a description of
    the step and the one recursive fn acts on it.
  - A loop over script addresses is easiest against "before position"
    predicates (`block_upto(.., i, k, c)` = some valid address before
    `(i, k, c)` satisfies P): the invariant is `flag == X_upto(pos)`, with
    one step lemma per command and one each for crossing a link, an item
    and the ends (`decide.rs`).
  - An empty-body lemma whose goal chains existentials (T4) can fail;
    give it an intermediate lemma whose `ensures` is the per-element
    implication under a `forall`, and call that from the body.
  - `creusot-std` specifies `Option::or`/`is_none`; closures are not
    allowed, so where clippy asks for `.map(|..| ..)` write `if let`.
  - Even inside a `#[cfg(creusot)]` item, `x@` must sit in `pearlite! { .. }`
    because the item is parsed before the cfg is applied.
- Lint policy (#1007): only this crate has
  `#![expect(clippy::indexing_slicing, reason = "bounds proved by Creusot")]`;
  every other lint stays on.
- `verif/` and `.why3find/` are generated and gitignored (#1005): their spans
  depend on the checkout path and leak the home directory. Every gate proves
  from source with `--span-mode relative`; the proof must pass before a
  release.
- Lockfile policy (#1009): the committed `Cargo.lock` is the registry form
  written by stable cargo. `cargo creusot` can rewrite it to a nix-patched
  `creusot-std` (no `source`/`checksum`); that form is a local artifact and
  must never be committed. After a proof run, repair it by running any stable
  cargo command (`cargo metadata --format-version 1 > /dev/null`), then
  confirm with `cargo metadata --locked --format-version 1 > /dev/null`
  and finally `git diff --exit-code Cargo.lock`. The repair re-resolves to
  the highest compatible versions, so `--locked` alone cannot catch drift
  (e.g. a newly published creusot-std 0.14.1).

## Tests and catalog

- Tests pin only command to decision, never messages or rule ids.
- Every catalog row records its upstream source (GNU/BSD docs or source). The
  catalog loader rejects a row without one.
- A PR needs a P2 audit, an adversarial search for a spelling a row Allows that
  the real tool reads as a different or code-running option, when it makes any
  of these changes:
  - It adds or changes a `catalog/*.toml` row. A row counts as changed when any
    field or `[[row.opt]]` entry is added, changed or removed (a new row
    included; removing a field falls back to a loader default and can widen
    Allow).
  - It changes how the loader or kernel reads a row's or rule's fields
    (`order`, `dashdash`, `rest`, option matching, target matching) or which
    heads it accepts (the head lists in `catalog/heads.rs`), under
    `crates/shguard/src/catalog` or `crates/shguard-kernel/src`, because that
    can widen Allow as much as a row edit. The audit covers each row or rule
    whose fields the change reads differently (at least one per changed
    behavior).
  - It changes which commands the `[sandbox]` mode relaxes, wherever the change
    is (among others the strict heads in `config.rs`, `NEVER_RELAXED_HEADS` in
    `catalog/heads.rs`, the opt-out read in `hook.rs`, the relaxed branch in
    `respond.rs`, the relaxed check in the kernel's `relaxed.rs`). The audit
    names the heads and commands that mode now relaxes.
  - It edits a `[[rule]]`: removing or narrowing a target or an `opts` entry
    widens Allow, and a new rule's audit lists the spellings it should catch.
    The audit covers the spellings the edited rule matches, or stops matching.
    Deleting a Block rule or changing its outcome to Ask also drops its key's
    first word from the `[sandbox]` strict heads (`strict_heads` in
    `config.rs`); the audit names the heads and wrapped commands
    (`timeout 5 rm ..`) that mode then relaxes.
- Record the audit in a "P2 audit" section of the PR body (copy it from
  `.github/pull_request_template.md`; `gh pr create --body-file` does not apply
  the template). For each spelling tried, give:
  - the spelling (option clusters, abbreviated long options, `--opt=value` vs
    separate value, `--opt=`, `--no-` forms, attached short values like
    `-ofile`, options after operands, `--`, `+word`, case variants,
    code-running options, ...);
  - the decision a build of shguard returns for it (hook JSON on stdin);
  - the real tool's argv parsing (its source, or running it, when the docs are
    silent).
- Each audited spelling whose decision is not Allow is pinned as a
  command-to-decision test with the decision the audit recorded, so a later
  change cannot widen it silently:
  - `crates/shguard/tests/catalog_*.rs` for spellings of embedded rows, also
    when the change is in the loader or kernel;
  - `crates/shguard/tests/sandbox_mode.rs` for decisions under the `[sandbox]`
    mode;
  - `crates/shguard/tests/loader.rs` for what the loader accepts or rejects, or
    a README recipe.
- CI (`verify.yaml`, "P2 audit section is filled") fails any PR that touches
  `catalog/`, `crates/shguard/src` or `crates/shguard-kernel/src` while the
  section is empty or starts with `N/A`.
  - Where nothing can widen Allow (editing only a `[[hint]]`, a proof-only
    kernel change, a change to `report` or the decision log), one sentence
    saying why, not starting with `N/A`, is the audit.
  - Deleting a row is not such a case when it is the last row of a head (the
    `[sandbox]` mode then relaxes that head unless it is strict), the last child
    of a parent row whose grammar takes operands (the parent then covers the old
    subcommand as an operand), or a `runs_code` row; the audit says which.

## Tooling facts

- lefthook + gitleaks are the mandated pre-commit stack (`lefthook.yaml`;
  `gitleaks git --staged --redact`). The hook passes the owner's shared config
  (`~/.config/gitleaks/gitleaks.toml`) and ignores inline `gitleaks:allow`.
  The repo has no `.gitleaks.toml` because the hook would not read it.
  `pre-push` runs fmt, clippy, test, `cargo deny check`, and the proof run only
  where `cargo-creusot` is on `PATH` (inside `nix develop`); elsewhere the proof
  jobs skip (#1012). On a PR, CI requires only `rust`, whose `--locked` steps
  reject a nix-form lockfile (#1020). `proofs` (the proofs and the ignored
  differential tests) runs on pushes to main, and `release.yaml` publishes a tag
  only if it passed on that commit. A red `proofs` on main is fixed before the
  next tag.
- Kani harnesses (`crates/shguard-syntax/src/lex/kani.rs`) are not in the flake or
  pre-push. Locally: `cargo install --locked kani-verifier --version 0.68.0 &&
  cargo kani setup`, then `cargo kani -p shguard-syntax`. CI runs them in
  `kani.yaml` on pushes to main and daily, not on PRs. They cover inner lexer
  units only; whole-input `lex`/`parse` stay with proptest and the differential
  tests (#1067).
- Agents never bypass the git hooks (`git commit --no-verify`, `LEFTHOOK=0`,
  `LEFTHOOK_EXCLUDE`). Only the owner may, in an emergency recorded in the
  commit message.
- `rustfmt.toml` is intentionally absent: the template's `hex_literal_case` is
  stable only from Rust 1.99, and the toolchain pinned in
  `rust-toolchain.toml` is older, so its rustfmt would warn and ignore the
  option. rustfmt runs at defaults. Do not add the file while the pin is below
  1.99.
- Clippy levels live in `[workspace.lints]`; parameters in `clippy.toml`.
- `lefthook.yaml`, `.gitleaks.toml` and `.claude/skills/**` are protected from
  agents: draft under the scratchpad and the owner applies them.
- Actions in `.github/workflows` are pinned by full commit SHA with a
  `# vX.Y.Z` comment; Dependabot renews them.

## Running proofs

```
nix develop                              # stable rust + Creusot 0.14 (free build)
cd crates/shguard-kernel                 # or spikes/lattice
cargo creusot --span-mode relative       # translate + prove (the gate); writes ignored verif/
cargo creusot --span-mode relative --replay  # fast local re-check against your own verif/
cargo creusot clean                      # after renames (interactive; `echo y |`)
```

There is no `prove` subcommand and no `-p`; run from the crate directory.
`why3find.json` and the generated `verif/` live at the workspace root, which
is where `cargo creusot` looks for and writes them; proofs of the kernel are
run from `crates/shguard-kernel`.
`cargo creusot 'mod::*'` proves one module.

Agents: the default catalog does not cover `cargo creusot`, so shguard with
`ask_outcome = "deny"` refuses it, and its parser refuses a leading
`VAR=value`. There, hand the run to the user as `.claude/rules/proofs.md` says.
Where an agent can run it in the sandbox: set `HOME` and `CARGO_HOME` to
scratchpad directories, put the Creusot `bin` first on `PATH`, run it in the
background, and never pipe it into `head`/`tail` (it hangs).

## Workflow

Work in a worktree (`git worktree add --no-track -b <type>/<slug> <path>
origin/main`; that fails in Claude Code's sandbox, where `EnterWorktree`
creates one on a local branch `worktree-<name>`, pushed with
`git push -u origin HEAD:<type>/<slug>`), never in the shared checkout. One
self-contained change per PR; remote branches are `<type>/<short-slug>`;
commits follow Contextual Commits (English). The `pre-push` hook runs
`cargo fmt --all -- --check`,
`cargo clippy --workspace --all-targets -- -D warnings`,
`cargo test --workspace` and `cargo deny check`; do not run the full set by hand
just before a push. Confirm in the push output that all four passed, and run by
hand any that did not run. Kernel changes also need the proof run before
pushing. Every PR runs `verify.yaml`; confirm `rust` is green before merging
(`proofs` shows as skipped there). After merging anything but a
docs-only change, confirm that `proofs` passed on main, and `kani` too if it
ran.
