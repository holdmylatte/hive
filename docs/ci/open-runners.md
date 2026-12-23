# Open runners

Hive has no servers, so CI runs on machines people offer. Your own runner,
listed under `runners:`, is always trusted. **Open runners** are other
people's: they run your jobs because you asked, and their results count
once enough of them agree. In return, your runner can run theirs: that's
the exchange, counted in minutes.

**Today, few runners have a score yet** (see "The weak start" below), so a
runner of your own is still the surest start: [Getting started](README.md).

## Let open runners in: `open:`

```hive-ci
runners:
  DpQEyeiRokZQWkHkEv9YYYwUKdNyh8XTj7btgoz5rKH7  # my mac mini

open:
  platforms: linux-x86_64
  agree: 2
  score: 25

job test
  platforms: linux-arm64 linux-x86_64
  run: make test
```

| Field | |
|---|---|
| `platforms:` | Optional, at most once. Which platforms strangers may run, separated by spaces; each one a job names. Every platform the jobs name when left out. |
| `agree:` | Optional, at most once. How many strangers must report the same result (passed or failed) before it counts, 1 to 5; 2 when left out. A runner under `runners:` counts on its own, as always. |
| `score:` | Optional, at most once. The lowest trust score, 0 to 100, a stranger needs for its result to count; 25 when left out. |

- At most once, alone on its line; its fields go on the lines under it.
  `open:` with no fields takes every default.
- Without `open:`, no open runner runs your repository: only the runners
  under `runners:` do.
- Only the default branch's `open:` counts, as for `runners:`.
- Open runners follow the same rule as yours for pull requests: a
  stranger's pull request runs only after a maintainer approves it.

## Ask for help: CI wanted

1. Add `open:` to `.hive/ci` on the default branch, as above.
2. Post the repository on **CI wanted**: **Settings → CI wanted** (the owner
   or a maintainer), with the platforms, about how many CPU-minutes a day
   its jobs need, and what a runner's image must have (say "zig 0.15.1 on
   debian": jobs have no network). The post is public and signed by your
   key; it takes a few seconds of proof of work in the page, and your node
   doesn't ask first: the page does.
3. Open runners read the board (Explore → **CI wanted** shows it too), check
   your `.hive/ci`, sign into your repository's board of open runners and
   run its commits. Their results show on your commits.

- A post lasts its 30-day period and the next one. Settings says when your
  post is from the last period: post again to keep asking.
- **Take it back** removes it. Nothing on Freenet is deleted, but the board's
  moderators (the public meadow's owner and the moderators they name) can
  hide a repository's posts or ban a key, which takes every post it signs or
  owns off the board. A ban there is CI wanted's only; a key the public
  meadow bans is left out of CI wanted too, by runners and pages.
- Against a flood of posts, the public meadow's owner can raise the proof
  of work posts need (Explore → CI wanted, in the moderation card; 20 bits
  to 32, each bit doubling it). Posts held with less work leave the board,
  yours too: post again, and the page does the higher work.
- A post asks; it doesn't trust anyone. A stranger's result counts only as
  `open:` says, and a stranger's pull request still waits for a
  maintainer's approval.

## What a stranger's result counts for

A result from a runner your file doesn't list is **not confirmed** (grey)
until one of these:

- a runner your file lists gets the same result (the listed runner's
  result stands);
- `agree:` **independent** open runners get the same result (passed or
  failed), each with a score of at least `score:`. Independent means
  different owners: a runner's owner counts only when its card names them
  and their profile lists it ("Say it's yours" in
  [Running a runner](runner.md)). Runners with no owner count as one voice
  together, and your own and your maintainers' runners aren't strangers;
- you list the runner (**Accept this runner**).

If results that count disagree, the check is **disputed** (amber): the
Checks card shows each runner's result with its log, and neither counts
until they agree. A runner's `error` (it couldn't run the job) counts either
way for nothing. How the page shows each state is in
[Results and pull requests](results.md).

## Trust scores

A runner's score, 0 to 100, says how much public evidence vouches for it.
Nobody publishes it: every page, runner and `git hive mcp` works it out with
the same rules from the same public, signed results, so it's the same for
everyone (up to a day's change in the network's data).

- **The starting point:** runners that public-meadow repositories list
  under `runners:`. Their owners vouch for them by listing them, and the
  meadow's moderators can hide farms of fake repositories. Such a runner
  weighs more when several different owners list it (one owner 0.5, two
  0.8, three or more 1).
- **Agreements:** a runner earns score by getting the same result as those
  runners on the same commit, job and platform. At most 10 agreements count
  per repository owner, so one friendly repository can't pump a runner. One
  step further, agreeing with runners that have such agreements counts at
  half weight; nothing further out counts. Runners that agree only with each
  other, with no listed runner in between, score about 0.
- **Disagreements** pull the score down. A run where the listed runners
  disagree among themselves counts for nobody, so flaky tests don't punish
  honest runners.
- **Age:** a runner seen for a month gets its full score; a new one half.
  Its age comes from the times of the runners it agreed with (listed
  runners, and those one step out), never from its own alone: on a run it
  agreed on, the later of its own time and theirs. A new key that signs an
  old start time is only as old as the runs others vouch for.
- **What's read:** the repositories the runner's card says it served, those
  in the public meadow, the first 8 by a fixed order; then 4 runners one
  step out. At most 120 reads per score, and never a subscription.

So about 20 agreements with listed runners of several owners give a score
around 50 after a month; 60 give about 90.

**The weak start.** While few public repositories list runners, there's
little to agree with, and most open runners score near 0: `score: 25`
then confirms nothing from strangers alone. Until that changes: list a
runner of your own (its results count at once, and open runners agreeing
with it earn score); set `score: 0` to count strangers by `agree:` and
independence alone; or accept the open runners you've come to trust.

## Offer your runner: `serve --open`

A runner can also run the jobs of repositories that don't list it: ones
that have `open:` in `.hive/ci` and ask on **CI wanted**. Their results
show grey ("not confirmed") until a runner they list agrees, or enough
open runners of other people do (`open:`'s `agree` and `score`).

```sh
hive-runner serve --open --image linux-arm64=docker.io/library/debian:stable
```

Name your own repositories too, or none. With `--open`, `serve` also:

- reads the CI wanted board, this period's and the last one's, at most 32
  reads an hour, one about every two minutes (`--once` reads them at once);
- leaves out posts the board's or the public meadow's moderators took out,
  and posts by anyone but the repository's owner or a maintainer;
- takes up to `--open-repos` repositories (default 4) whose posts name a
  platform it serves: the ones you `--open-favor <hive>` first, then by the
  poster's balance of minutes (below), then the newest posts;
  `--open-skip <hive>` never;
- reads each one's default-branch `.hive/ci`: without `open:`, or without a
  platform both name, it runs nothing there;
- signs into the repository's board of open runners before its first
  result (a few seconds of proof of work), so pages find its results;
- runs as for your own repositories, a stranger's pull request only after a
  maintainer's approval, commits another open runner ran first before the
  rest (that's where a second result confirms the first);
- stops at `--open-minutes` vCPU-minutes of open jobs a day (default 600:
  a job's minutes times its CPUs), checked before each job: a job starts
  only if its `timeout:` times the CPUs still fits what's left of the day
  (one that could take more than the whole day's minutes starts only on a
  day nothing ran); the rest of the commit's jobs wait. It skips a job
  whose `timeout:` is longer than `--open-max-timeout` minutes (default
  60).

It stops serving a repository, and leaves its board, when the repository
drops `open:` or takes its post back. `hive-runner serve --no-open` leaves
every board it signed into and says on its card it's not open. What it
signed and the day's minutes are kept in `open.json` in its folder.

Its card says it's open, with your limits. Link it to you
(`hive-runner profile --owner`, then My runners in Home's Runners tab:
"Say it's yours" in [Running a runner](runner.md)) or its runs earn minutes
for nobody: unlinked runners also count as one voice together when
strangers' results are counted.

Before adding `--deps zig` to an open runner, read what it means for your
network in [Running a runner](runner.md).

## Minutes

What your runner does for others, and what others' runners do for you, is
counted in **minutes** (vCPU-minutes: a run's time times its CPUs):

- only **confirmed** runs count; a run nobody confirmed, or a disputed one,
  counts for nobody;
- a run earns its runner's owner (linked both ways) and costs the
  repository's owner; running your own or a repository you maintain earns
  nothing and costs nothing, and an unlinked runner earns nothing;
- a run counts for at most twice the fastest runner that agreed, and never
  more than the job's `timeout:`;
- a runner's CPUs count up to the most another agreeing runner claims, so a
  claim of more CPUs alone earns nothing extra (and one runner's low claim
  doesn't lower the others');
- a run's end counts at most as now, and a result that ends more than a day
  in the future counts for nobody;
- the last 90 days count.

There's no ledger: every open runner works out balances from the public
results it reads (`serve` prints a `balance:` line for each person it
counted), and a balance only decides whose repositories it takes first.
Paying in freenet-coin is a later step.
