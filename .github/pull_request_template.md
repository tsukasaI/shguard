<!-- What changes and why. Closes #N. -->

## Change

<!-- Files touched and what each change does. -->

## Verification

<!-- Commands run and their results. -->

## P2 audit

<!--
Required when a catalog/*.toml row or rule is added or changed, or when a PR
changes how the loader or kernel reads a row's fields or which heads it
accepts (crates/shguard/src/catalog, crates/shguard-kernel/src; see
CLAUDE.md, "Tests and catalog"); the audit then covers each row or rule the
change reads differently. CI fails a PR touching catalog/,
crates/shguard/src/catalog or crates/shguard-kernel/src while this section
is empty or starts with N/A; where nothing can widen Allow, one sentence
saying why is enough.
Goal: find a spelling the row Allows that the real tool
reads as a different or code-running option. One line per spelling tried:

  spelling tried -> what the tool does with it -> shguard decision -> evidence (doc/source/run)

The decision is what a build of shguard returns (hook JSON on stdin). Cover
the spellings listed in CLAUDE.md, "Tests and catalog".

Every spelling here whose decision is not Allow is pinned as a
command-to-decision test with the decision the audit recorded
(crates/shguard/tests/catalog_*.rs, or crates/shguard/tests/loader.rs for a
README recipe).
-->

N/A: no change under catalog/, crates/shguard/src/catalog or crates/shguard-kernel/src
