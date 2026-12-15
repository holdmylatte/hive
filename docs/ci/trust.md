# Trust and secrets

Whose results count, what a pull request can change, and why a job never
gets a secret.

## Whose results count

- **Runners are machines maintainers trust.** A runner has its own key, and
  a repository trusts it by listing that key under `runners:` in its job
  file. Hive has no servers: if nobody runs a runner for a repository,
  nothing runs.
- **Only the default branch's file names runners.** Its `runners:` list
  says whose results count, for every branch and pull request.
- **Results are signed and public.** Each runner posts its results, signed
  with its key, to a contract of its own on Freenet. Anyone can read them,
  logs included. The page shows only results from runners the default
  branch's job file lists (and, with `open:`, open runners' results by
  their own rules: [Open runners](open-runners.md)).

## What a pull request can change

- **A commit's own file says what runs for it.** A pull request can change
  its jobs and their commands, and the runners run its version. It can't
  add a runner: a `runners:` list anywhere but the default branch is
  ignored for trust.
- **A stranger's pull request waits for a maintainer.** A pull request from
  someone who isn't the owner or a maintainer runs only after a maintainer
  approves its commit ([Results and pull requests](results.md)). A new push
  needs a new approval.

## A file with an error trusts nobody

A file with any error runs nothing and trusts nobody, so a typo never skips
a job quietly. If the default branch's file has an error, no runner's
result counts until it's fixed. If a pull request's file has an error,
that pull request runs nothing.

```hive-ci-error
runners:
  DpQEyeiRokZQWkHkEv9YYYwUKdNyh8XTj7btgoz5rKH7  # my mac mini

job test
  platforms: linux-arm64
  rn: make test
```

This file has two errors (`rn:` is no field, so the job has no `run:`), so
nothing runs, and the runner above isn't trusted until it's fixed.

## No secrets

**Never put a secret in `.hive/ci`**: no tokens, passwords or keys, in
`env:` or anywhere else.

- The file is public: anyone can read the repository.
- Results and logs are public: a job that prints a secret publishes it,
  signed, where it can't be deleted.
- A pull request's own file runs: anyone who could get a secret into a job
  could print it.
- A runner never gives a job anything of its own: its key and files stay
  outside the virtual machine, and the job has no network to send anything
  to.

So CI on Hive is for building and testing. Steps that need a secret
(publishing a release, deploying) stay on a maintainer's own machine, run
by hand.
