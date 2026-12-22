# Running and debugging proofs

The proof run (`cargo creusot --span-mode relative`) takes minutes, and
`nix develop` alone opens a subshell that runs nothing after it.

- Do not hand the user a proof run as a `! ` command: it runs in this
  session's Bash, which backgrounds it at 120 s and later kills it. Give it
  as one line for their own terminal, run from `crates/shguard-kernel`:
  `nix develop ../.. -c cargo creusot --span-mode relative`.
- When CI or a local run fails one goal of a function (`vc_pat_match: ✘
  (24/25)`), the log names only the function, not the failing goal. To
  reproduce a CI failure, append CI's prover time
  (`--why3find-arg=--time --why3find-arg=5`, as `verify.yaml` does): local
  runs keep 1 s per goal (#1018). After the run, read
  `verif/shguard_kernel_rlib/<module>/<fn>/proof.json` at the repo root
  (`../../verif/...` from `crates/shguard-kernel`): it
  shows how each `split_vc` goal split further, which leaf failed, and how
  long the others took. Find that leaf before writing a fix: a fix guessed
  from the function name can leave the same goal failing. When a new enum
  variant multiplies an existing case split, write per-variant match arms
  instead of raising `PROVER_TIME` (#1406).
