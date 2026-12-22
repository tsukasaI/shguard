<!-- What changes and why. Closes #N. -->

## Change

<!-- Files touched and what each change does. -->

## Verification

<!-- Commands run and their results. -->

## P2 audit

<!--
Required when a catalog/*.toml row or rule is added, changed or removed, or
when a PR changes how the loader or kernel reads a row's or rule's fields or
which heads it accepts (crates/shguard/src/catalog, crates/shguard-kernel/src;
see CLAUDE.md, "Tests and catalog"); the audit then covers each row or rule
the change reads differently. Removing a Block rule or turning it into an
Ask also lets the [sandbox] mode relax its head, and so can any change to
how that mode picks strict heads or relaxes (e.g. config.rs, catalog/heads.rs,
hook.rs, respond.rs, the kernel's relaxed.rs). CI fails a PR touching
catalog/, crates/shguard/src or crates/shguard-kernel/src while this
section is empty or starts with N/A; where nothing can widen Allow, one
sentence saying why, not starting with N/A, is enough.
Goal: find a spelling the row Allows that the real tool
reads as a different or code-running option. One line per spelling tried:

  spelling tried -> what the tool does with it -> shguard decision -> evidence (doc/source/run)

The decision is what a build of shguard returns (hook JSON on stdin). Cover
the spellings listed in CLAUDE.md, "Tests and catalog".

Every spelling here whose decision is not Allow is pinned as a
command-to-decision test with the decision the audit recorded
(crates/shguard/tests/catalog_*.rs for spellings of embedded rows, also when
the change is in the loader or kernel; crates/shguard/tests/sandbox_mode.rs for
decisions under the [sandbox] mode; crates/shguard/tests/loader.rs for what the
loader accepts or rejects, or a README recipe).
-->

N/A: no change under catalog/, crates/shguard/src or crates/shguard-kernel/src
