# PR body edits restart verify

`verify.yaml` runs on the `edited` pull_request trigger with
`cancel-in-progress`, so every PR body edit cancels the running checks and
starts a new run (the P2 audit gate reads the body).

- Write the whole body, P2 audit included, before `gh pr create`
  (`--body-file`), and batch later fixes into one `gh pr edit`.
- After an edit, judge the PR by the newest run: find it with
  `gh run list --branch <branch>` and wait with `gh run watch <id>`.
