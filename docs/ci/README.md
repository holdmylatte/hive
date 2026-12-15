# CI on Hive

CI runs your tests on every branch and pull request and shows the results
beside each commit. Hive has no servers: the tests run on a computer of
yours, the **runner**, each job in a throwaway virtual machine with no
network. You need a Mac with Apple silicon (macOS 26 or later) or a Linux
machine, with your Freenet node running on it.

## 1. Install `hive-runner`

On a Mac, first install Apple's `container` from
https://github.com/apple/container/releases. Then, best as a user made only
for the runner ([why](runner.md)):

```sh
curl -fsS --retry 3 http://127.0.0.1:7509/v1/contract/web/Dj6zU2SM7SBGk6SsrHEP4o5NtQqi6tN4yiBUuY68thJn/install.sh | sh -s http://127.0.0.1:7509/v1/contract/web/Dj6zU2SM7SBGk6SsrHEP4o5NtQqi6tN4yiBUuY68thJn --runner
```

If it says to add `~/.local/bin` to your PATH, do it and open a new terminal.

## 2. Prepare the machine

Write a Dockerfile with what your tests need, say `ci/Dockerfile`:

```Dockerfile
FROM docker.io/library/debian:stable
RUN apt-get update && apt-get install -y --no-install-recommends make gcc
```

Then let `setup` do the rest (on Linux, `linux-x86_64=` on an x86-64
machine):

```sh
hive-runner setup --build linux-arm64=ci/Dockerfile --yes
```

It checks the machine and does what it can: on a Mac it starts `container`
and builds the image; on Linux it downloads Firecracker and its kernel and
builds the virtual machine's disk. What needs root (KVM, e2fsprogs, Podman)
it prints as a command for you. It ends with `Ready:`. Have an image
already? Use `--image linux-arm64=<image>` instead of `--build`.

## 3. Make the runner's key

With your Hive key (Hive's **Copy your key**):

```sh
hive-runner init --owner <your Hive key> --label "my laptop"
```

It prints a first `.hive/ci` with the runner's key in it, and the line that
starts the runner.

## 4. Add `.hive/ci`

Commit what `init` printed as `.hive/ci` on the default branch, with your
tests' command as the run line, and push it:

```hive-ci
runners:
  DpQEyeiRokZQWkHkEv9YYYwUKdNyh8XTj7btgoz5rKH7  # my laptop

job test
  platforms: linux-arm64
  run: make test
```

Open it in the **Code** tab: a **CI job file** card lists the job and the
runner, or says what's wrong. **Settings** offers the same first file to
copy while there's none.

## 5. Start the runner

Run the line `init` printed, with your repository's name:

```sh
hive-runner serve hive://<owner>/<name> --sandbox container --image linux-arm64=hive-runner-linux-arm64:<hash>
```

It runs new commits every minute. Keep it running, in `tmux` or as a
service.

## 6. See the results

On the **Commits** tab, a sticker beside each commit shows its checks: a
pulsing dot while one runs, then a green check or a red cross. Select it
for the log.

## Where next

- [The job file](job-file.md): every field, examples for Zig, Node and Rust, dependencies
- [Running a runner](runner.md): Mac and Linux in detail, a user of its own, `serve`'s options
- [Results and pull requests](results.md): checks, logs, approving a stranger's pull request
- [Trust and secrets](trust.md): whose results count, and why a job never gets a secret
- [Open runners](open-runners.md): other people's runners for your jobs, and yours for theirs
- [Merge policy](policy.md): what a change needs before it becomes the branch, path by path
- [Fixing problems](problems.md): a job that didn't run, and every error with its fix
