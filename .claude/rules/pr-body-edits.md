# PR edits restart verify

`verify.yaml` runs on the `edited` pull_request trigger with
`cancel-in-progress`, so every PR edit (body, title or base) cancels the
in-flight run, `proofs` included, and starts a new one. The P2 audit gate
reads the body, which is why `edited` stays (#1305).

- Write the whole body, P2 audit included, before `gh pr create`
  (`--body-file`), and batch later fixes into one `gh pr edit`.
- After an edit, judge the PR by the newest verify run: find it with
  `gh run list --branch <branch> --workflow verify.yaml --limit 1` (`kani`
  runs on the same events) and wait with `gh run watch <id> --exit-status`
  in the background, since `proofs` outlasts a foreground timeout.
- A push followed at once by an edit can leave the PR `BLOCKED` although
  `gh pr checks` shows every check passed: the cancelled run's `rust` and
  `proofs` still count against the required checks (#1411). The cancelled run
  can be the newest one, which the lookup above returns. Find its id in the
  `CANCELLED` entries of
  `gh pr view <n> --json mergeStateStatus,statusCheckRollup` (the number
  after `/runs/` in `detailsUrl`), then `gh run rerun <id>` and wait for it
  before merging. A re-run reads the PR body as of that run's event: if its
  P2 audit step fails on the old body, make one more `gh pr edit` instead of
  re-running again.
