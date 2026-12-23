# Results and pull requests

Where a commit's checks show, how to read a log, and how a stranger's pull
request gets to run. Reading results, and approving a pull request, need
nothing installed.

## Checks on commits

- **Commits:** on the **Commits** tab and next to a branch's newest commit,
  a sticker shows each commit's checks and how many are in its state ("2
  passed", "1 failed"): a green check for passed, a red cross for failed (or
  error), a pulsing dot for running, a hollow dot for queued. Hover over it
  for each job and platform; select it for the commit's checks.
- **A commit's page** has a **Checks** card: each run's job, platform,
  state, runner and how long it took, with its **Log**.
- **A log** shows its last 400 lines first, in its basic terminal colours
  and bold; **Show the whole log** shows the rest. A run that's still going
  shows its log when it's done.
- **Timed out:** a run its runner still marks as running long after the
  job's `timeout:` (plus 15 minutes) is shown as **timed out**, like a
  failure: the runner stopped without saying how it ended.
- **Error** means the runner couldn't run the job (an image missing, the
  virtual machine didn't start), not that the job failed.
- **What ran, exactly:** a run's page shows its **job hash**: the hash of
  the commit, its tree, the job's lines, the platform, the image's digest
  and the dependencies it was given. Two runners that ran the same thing
  show the same job hash; a different image gives a different one. Beside
  it: the image, the runner's CPUs, memory and disk, and whether the
  runner's signatures were checked.
- **Outputs:** the files the job left in `$HIVE_CI_OUT`, each with its size
  and hash. When another runner whose results count here (a listed one, or
  a confirmed open runner, counted once per owner) made the very same file,
  it says **reproduced by 2** (or more), here and beside the run on the
  Checks card.

The page shows results only from runners the default branch's `.hive/ci`
lists, and reads each runner's results when a view needs them (every 30
seconds while a run is going). With `open:`, it also shows open runners'
results, as below.

## Pull requests

- **The summary card** has a **Checks** row for the pull request's newest
  commit, with **Details**.
- **A stranger's pull request** (from someone who isn't the owner or a
  maintainer) shows **waiting for approval** until a maintainer approves its
  newest commit. A maintainer approves it with **Approve run** on the pull
  request, after reading the changes: the job file and commands come from
  the pull request, and its jobs run them. A new push needs a new approval.

## Open runners' results

Runners the file doesn't list, which put themselves on the repository's
board ([Open runners](open-runners.md)), show in three states:

- **not confirmed:** grey, never green or red on its own;
- **confirmed:** as any result, green or red;
- **disputed:** amber, results that count disagree; the Checks card shows
  each runner's result and log.

The page reads the board and every runner on it (at most 64), so every
reader sees the same results. **A page left
open** reads a check that isn't confirmed again on its own, every few
minutes for about an hour, so a second open runner's agreement shows
without a reload.

- **A runner's score** (0–100) is the badge beside its result. Select it for
  the runner's page: its card (label, platforms, owner), its score and what
  the score rests on, each agreement and disagreement linked to its commit.
  A page keeps a score for a day (**Compute again** reads it now).
- **Accept this runner** (for the owner and maintainers, beside an open
  runner's result and on its page) shows the line to add under `runners:`
  in `.hive/ci` on the default branch. Commit and push it, and that
  runner's results count on their own.

## From Claude

With `git hive mcp`: the `repo`, `log` and `thread` tools say a commit's or
pull request's checks, open runners' results with what they count for
(confirmed, not confirmed yet, disputed) and their scores; `repo` (the
default branch's newest commit) and `thread` (a pull request's) also say
each run's job hash, image and outputs, with "reproduced by N"; the
`runner` tool shows a runner's card and its score with the evidence; and
the `comment` tool's `approve` approves a pull request's commit.
