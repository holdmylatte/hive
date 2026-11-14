# Reviewing a pull request locally

`git hive pr <id>` fetches a pull request's commits into your clone as a branch
of their own, so you can build and test them before merging. It works for pull
requests from a fork's branch and for those pushed with `refs/for`. It only
reads: no pairing needed, nothing is signed or posted.

`<id>` is the start of the pull request's id, as its page shows it
(`#f882559`; 6 characters at least, the `#` optional). Every pull request's page
has the exact command under **Check out locally**.

**One rule decides who can push what:** `git push <remote> HEAD:refs/for/<branch>`
updates *your own* open pull request into the same branch with the same topic;
anything else opens a new pull request. Nobody can push into someone else's
pull request.

## Before you start

`git hive pr` only makes branches: it never switches your branch or touches your
files. Start from a clean working tree (`git status` shows nothing to commit)
so switching back and forth is painless.

## 1. Fetch and test

```sh
git hive pr f882559                # makes branch pr/f882559; you stay where you are
git switch pr/f882559              # now your files are the pull request's
# build, run tests, try it
git log --oneline origin/main..pr/f882559    # its commits
git diff origin/main...pr/f882559            # its changes
```

It also writes `origin/pr/f882559` (a remote-tracking ref). The remote is the
current branch's remote, else `origin`, else the clone's only `hive://` remote;
name another as the second argument: `git hive pr f882559 upstream`.

## 2. Switch back

```sh
git switch main
```

If testing left changed files, git refuses to switch:

- `git restore .` throws them away;
- `git stash` keeps them (`git stash pop` brings them back later);
- `git clean -fd` also removes new untracked files, such as build output that
  `.gitignore` doesn't cover.

## 3. When the pull request changes

The author pushes again; the page shows a new revision. To get it:

```sh
git switch main          # if you're on pr/f882559 (or see below)
git hive pr f882559      # moves pr/f882559 to the newest revision
```

- Still on `pr/f882559`? The branch isn't moved under you: the command prints
  `git merge --ff-only origin/pr/f882559`; run it to catch up.
- Made commits on `pr/f882559`? It's left alone; `--force` replaces it, and
  your commits there are lost.
- An older revision: `git hive pr f882559 --rev 1`.

## 4. You changed something: who pushes what

**You're the pull request's author** (you opened it with `refs/for`): commit on
the branch and push to the same target, with the same topic if you gave one:

```sh
git commit -am "Address review"
git push origin HEAD:refs/for/main          # or refs/for/main/<topic>
```

It updates the same pull request as a new revision, with a "Pushed again"
comment; reviewers run `git hive pr` again.

**You're the author, from your fork's branch:** push to that branch in your
fork as usual, then choose **Record revision n** on the pull request's page so
reviewers see it as a revision.

**You're a reviewer, not the author,** and want to suggest code: you can't
push into their pull request. Either:

- leave line comments and **Request changes** in the page (usually best), or
- open your own pull request on top of theirs, and mention `#f882559` in it so
  their thread lists it under "Mentioned in":

  ```sh
  git push origin HEAD:refs/for/main/f882559-fixes
  ```

**You're a maintainer and want to fix it up and merge it yourself:**

```sh
git switch pr/f882559
git commit -am "Small fixes"                 # your fixes on top of theirs
git switch main && git pull
git merge pr/f882559
git push
```

Then choose **Mark merged** on the pull request in Hive's page. The **Merge**
button only works when `main` can move straight to the pull request's tip,
which isn't so once you've added commits.

**Never `git push origin pr/f882559`:** for a maintainer that creates a branch
named `pr/f882559` in the repository for everyone. A plain `git push` from
that branch fails on purpose (it has no upstream).

## 5. Clean up

```sh
git switch main
git branch -D pr/f882559
git update-ref -d refs/remotes/origin/pr/f882559
```

Leaving them is harmless.

## Without the helper

A pull request from a branch can be fetched with plain git (the page's **Check
out locally** box shows the line):

```sh
git fetch hive://<owner>/<repository> <branch>:pr-f882559
```

A pull request pushed with `refs/for` has no branch to fetch: its commits are
pushes the repository doesn't list, so only `git hive pr` can get them.
