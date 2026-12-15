# CI on Hive

CI runs your tests on every branch and pull request and shows the results
beside each commit. Hive has no servers: the tests run on a computer of
yours, the **runner**, each job in a throwaway virtual machine with no
network. You need a Mac with Apple silicon (macOS 26 or later) or a Linux
machine, with your Freenet node running on it.

## 1. Install what the machine needs

**On a Mac:** install Apple's `container` from
https://github.com/apple/container/releases, then start it (say yes to the
default kernel):

```sh
container system start
```

**On Linux:** KVM, `firecracker`, e2fsprogs 1.47.1 or later and Podman:
[Running a runner](runner.md) says how.

## 2. Install `hive-runner`

Best as a user made only for the runner ([why](runner.md)):

```sh
curl -fsS --retry 3 http://127.0.0.1:7509/v1/contract/web/Dj6zU2SM7SBGk6SsrHEP4o5NtQqi6tN4yiBUuY68thJn/install.sh | sh -s http://127.0.0.1:7509/v1/contract/web/Dj6zU2SM7SBGk6SsrHEP4o5NtQqi6tN4yiBUuY68thJn --runner
```

If it says to add `~/.local/bin` to your PATH, do it and open a new terminal.

## 3. Check the machine

Name an image with what your tests need (`debian:stable` has no compilers):

```sh
hive-runner setup --image linux-arm64=docker.io/library/debian:stable
```

On Linux, name your machine's own platform (`linux-x86_64=…`). Each line
says `ok`, or `FIX` with the command that fixes it. It ends with `Ready:`.

## 4. Make the runner's key

```sh
hive-runner init
```

It prints the key as lines for the job file.

## 5. Add `.hive/ci`

Commit this as `.hive/ci` on the default branch, with your runner's key,
test command and platform, and push it:

```hive-ci
runners:
  DpQEyeiRokZQWkHkEv9YYYwUKdNyh8XTj7btgoz5rKH7  # my mac mini

job test
  platforms: linux-arm64
  run: make test
```

Open it in the **Code** tab: a **CI job file** card lists the job and the
runner, or says what's wrong.

## 6. Start the runner

```sh
hive-runner serve hive://<owner>/<name> --image linux-arm64=docker.io/library/debian:stable
```

Use your repository's address and step 3's `--image` (on Linux, leave it
out). It runs new commits every minute. Keep it running, in `tmux` or as a
service.

## 7. See the results

On the **Commits** tab, a sticker beside each commit shows its checks: a
pulsing dot while one runs, then a green check or a red cross. Select it
for the log.

## Where next

- [The job file](job-file.md): every field, examples for Zig, Node and Rust, dependencies
- [Running a runner](runner.md): Mac and Linux in detail, a user of its own, `serve`'s options
- [Results and pull requests](results.md): checks, logs, approving a stranger's pull request
- [Trust and secrets](trust.md): whose results count, and why a job never gets a secret
- [Open runners](open-runners.md): other people's runners for your jobs, and yours for theirs
- [Fixing problems](problems.md): a job that didn't run, and every error with its fix
