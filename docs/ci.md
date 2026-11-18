# CI on Hive

CI runs a repository's tests on every branch and pull request and shows the
results next to its commits. This guide covers the whole of it: writing the
job file, running a runner, and reading the results.

## 1. What CI on Hive is

- **Runners are machines maintainers trust.** A runner is a computer running
  `hive-runner`, a program of its own. It has its own key, and a repository
  trusts it by listing that key in its job file. Hive has no servers: if
  nobody runs a runner for a repository, nothing runs.
- **The job file says what to run.** `.hive/ci` in the repository lists the
  jobs (commands to run, on which platforms) and the runners whose results
  count.
- **Every job runs in a throwaway virtual machine** with no network, made
  for that job and deleted after it.
- **Results are signed and public.** Each runner posts its results, signed
  with its key, to a contract of its own on Freenet. Anyone can read them,
  logs included. The page shows only results from runners the default
  branch's job file lists.

Who installs what:

| You | Install |
|---|---|
| Read results, write `.hive/ci`, approve pull requests | nothing |
| Run a runner | `hive-runner` and a virtual machine tool (section 8) |

## 2. A first job file

Commit this as `.hive/ci` on the default branch and push it:

```hive-ci
runners:
  DpQEyeiRokZQWkHkEv9YYYwUKdNyh8XTj7btgoz5rKH7  # my mac mini

job test
  platforms: linux-arm64
  run: make test
```

The key under `runners:` is your runner's: `hive-runner init` prints it
(section 8). This one is an example.

To check the file, open `.hive/ci` in the repository's **Code** tab: a **CI
job file** card above it lists its jobs and trusted runners, or its errors,
each linked to its line. **Settings** shows the same card for the default
branch.

## 3. The format

```hive-ci
# A comment: a line starting with #
runners:
  DpQEyeiRokZQWkHkEv9YYYwUKdNyh8XTj7btgoz5rKH7  # my mac mini
  c08843b7b1c77409c552afe2ec401565653740a93631e94f00f4858965ec0312

job test
  platforms: linux-arm64 linux-x86_64
  timeout: 30
  env: ZIG_GLOBAL_CACHE_DIR=/tmp/zig
  run: zig build
  run: zig build test
```

**Sections** start at the beginning of a line: `runners:`, `open:` and
`job <name>`. The lines that belong to a section are indented, with spaces
or tabs.

### `runners:`

- At most once, alone on its line; the keys go on the lines under it.
- One key a line: 64 hex characters or base58, as Hive shows keys. After it,
  an optional `# label`, which the page shows.
- At most 16 runners, none twice.
- These are runners' own keys, never people's.

### `open:`

Optional. It lets **open runners**, runners your repository doesn't list,
run its jobs: strangers' machines that offer their time to other projects.
A stranger's result counts only once enough of them agree.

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

- At most once, alone on its line; its fields go on the lines under it.
  `open:` with no fields takes every default.
- Without `open:`, no open runner runs your repository: only the runners
  under `runners:` do.
- Only the default branch's `open:` counts, as for `runners:`.
- Open runners follow the same rule as yours for pull requests: a
  stranger's pull request runs only after a maintainer approves it.
- Open runners find your repository when it asks on CI wanted (below);
  section 8.7 is the other side, offering a runner of yours.

| Field | |
|---|---|
| `platforms:` | Optional, at most once. Which platforms strangers may run, separated by spaces; each one a job names. Every platform the jobs name when left out. |
| `agree:` | Optional, at most once. How many strangers must report the same result (passed or failed) before it counts, 1 to 5; 2 when left out. A runner under `runners:` counts on its own, as always. |
| `score:` | Optional, at most once. The lowest trust score, 0 to 100, a stranger needs for its result to count; 25 when left out. |

**Asking for open runners: CI wanted.** Open runners find repositories on
the **CI wanted** board (Explore → **CI wanted**). With `open:` on the
default branch, the owner or a maintainer posts the repository from
**Settings → CI wanted**: its platforms (from `open:`), about how many
CPU-minutes a day its jobs need, and what the runner's image must have
(say "zig 0.15.1 on debian": jobs have no network). The post is public and
signed by your key; it takes a few seconds of proof of work in the page.

- A post lasts its 30-day period and the next one. Settings says when your
  post is from the last period: post again to keep asking.
- **Take it back** removes it. Nothing on Freenet is deleted: the public
  meadow's moderators can also hide a repository's posts, or ban a key,
  which takes every post it signs or owns off the board (a ban here is
  CI wanted's only; a key the public meadow bans is left out here too).
- A post asks; it doesn't trust anyone. A stranger's result still counts
  only as `open:` says, and a stranger's pull request still waits for a
  maintainer's approval.

### `job <name>`

- The name: lowercase letters, digits and `-`, starting with a letter, at
  most 32 characters. A `:` after it is allowed (`job test:`). Each job has
  its own name.
- Its fields, one a line, written `field: value` (no space before the `:`):

| Field | |
|---|---|
| `platforms:` | Once. Where it runs, separated by spaces: one or more of the names below. |
| `run:` | Once or more. A shell command, run in order. |
| `timeout:` | Optional, at most once. Minutes, 1 to 360; 60 when left out. |
| `env:` | Optional, repeatable. `NAME=value`, each name once. |

### Platforms

| Name | What it is | Who runs it today |
|---|---|---|
| `linux-arm64` | Linux on ARM64 | a Mac runner (Apple silicon), or a Linux ARM64 runner |
| `linux-x86_64` | Linux on x86-64 | a Mac runner (under Rosetta), or a Linux x86-64 runner |
| `macos-arm64` | macOS on Apple silicon | no runner yet |
| `windows-x86_64` | Windows on x86-64 | no runner yet |

`macos-arm64` and `windows-x86_64` are valid names, so a file can list them
now, but `hive-runner` runs Linux jobs only: a job listed only on those
platforms doesn't run. A runner runs each job on the platforms it serves and
leaves the others to other runners.

### `run:`

- Each `run:` line is one command for `sh` (a POSIX shell, `/bin/sh` in the
  image), run in its own shell, in order.
- **A `cd` doesn't carry over** to the next line; write `cd docs && make`.
  `env:` values do carry over: they're set for every line.
- Each line is printed in the log as `$ <command>` before it runs. The first
  line that fails (exits non-zero) ends the job, and the job fails.
- The working folder is the repository, checked out at the commit: a fresh
  clone with its history and no remote.

### `timeout:`

Minutes for the whole job. Past it, the virtual machine is stopped and the
run is failed, with the note "timed out after N min".

### `env:`

- `NAME=value`: `NAME` is uppercase letters, digits and `_`, not starting
  with a digit. The value is everything after `=` to the end of the line,
  and it is taken as written: `$HOME` in it stays `$HOME`.
- Never put a secret here (section 7).

Every job also has these set:

| Variable | Value |
|---|---|
| `CI` | `true` |
| `HIVE_CI` | `1` |
| `HIVE_CI_JOB` | the job's name |
| `HIVE_CI_PLATFORM` | the platform, such as `linux-arm64` |
| `HIVE_CI_COMMIT` | the commit's id |
| `HIVE_CI_REF` | the branch's name, when it runs a branch |
| `HIVE_CI_PULL` | the pull request's id, when it runs a pull request |

### Comments

- A line whose first character, after any indent, is `#` is a comment.
- On other lines, `#` after a space or tab starts a comment: after a key
  (its label), a section's name, `platforms:` and `timeout:`.
- **In `run:` and `env:` values, `#` is part of the value**:
  `run: echo "#1"` prints `#1`.
- A `#` right after other text (`linux-arm64#x`) isn't a comment.

### Limits

- The file: 16 KiB. A line: 1024 characters. Tabs are the only control
  character allowed.
- 16 runners, 32 jobs, and per job 64 `run:` and 32 `env:` lines.
- Reading stops at a count limit and after 20 errors.

### What a job runs in

- A new virtual machine for every job, deleted after it: nothing is kept from
  one job to the next.
- **No network.** A job can't download anything: the tools and dependencies
  it needs must be in the runner's image or in the repository (section 4
  shows how for Zig, Node and Rust).
- The image is the runner's choice (`--image`, section 8), such as
  `docker.io/library/debian:stable` or one with your toolchain. Ask the
  runner's owner what it has.
- 2 CPUs and 4 GiB of memory, unless the runner's owner sets others.
- The user: on a Mac runner, the image's own user (root for
  `debian:stable`); on a Linux runner, an unprivileged user `job` with
  `HOME=/tmp`.
- The log is the job's output, standard output and errors together, with a
  header and the result. A log keeps its last 1 MiB.

## 4. Examples

**A Zig project.** The runner's image needs Zig. Dependencies from
`build.zig.zon` need the network, so they must be path dependencies or
already in the image's Zig cache.

```hive-ci
runners:
  DpQEyeiRokZQWkHkEv9YYYwUKdNyh8XTj7btgoz5rKH7  # my mac mini

job test
  platforms: linux-arm64 linux-x86_64
  env: ZIG_GLOBAL_CACHE_DIR=/tmp/zig
  run: zig version
  run: zig build test
```

**A Node project.** `npm install` needs the network: commit `node_modules`,
or use an image that has them. Node's own test runner needs nothing more:

```hive-ci
runners:
  DpQEyeiRokZQWkHkEv9YYYwUKdNyh8XTj7btgoz5rKH7  # my mac mini

job test
  platforms: linux-x86_64
  env: NODE_ENV=test
  run: node --version
  run: node --test
```

**A Rust project.** Run `cargo vendor` once, commit the `vendor` folder and
the lines it prints into `.cargo/config.toml`, then build offline:

```hive-ci
runners:
  DpQEyeiRokZQWkHkEv9YYYwUKdNyh8XTj7btgoz5rKH7  # my mac mini

job test
  platforms: linux-arm64
  timeout: 45
  env: CARGO_NET_OFFLINE=true
  run: cargo build --locked --offline
  run: cargo test --locked --offline
```

**Several jobs, several platforms, and a job for one platform.** Each job
runs on its own platforms; `lint` needs only one.

```hive-ci
runners:
  DpQEyeiRokZQWkHkEv9YYYwUKdNyh8XTj7btgoz5rKH7  # my mac mini
  DxZnswMqKnfX3AttmeZdhwvPaRKgeRmhE5Cdi1BRwDWZ  # linux box

job build
  platforms: linux-arm64 linux-x86_64
  run: make

job test
  platforms: linux-arm64 linux-x86_64
  timeout: 20
  run: make test

job lint
  platforms: linux-x86_64
  run: make lint
  run: cd docs && make check
```

## 5. Trust

- **Only the default branch's file names runners.** Its `runners:` list
  says whose results count, for every branch and pull request.
- **A commit's own file says what runs for it.** A pull request can change
  its jobs and their commands, and the runners run its version. It can't
  add a runner: a `runners:` list anywhere but the default branch is
  ignored for trust.
- **A stranger's pull request waits for a maintainer.** A pull request from
  someone who isn't the owner or a maintainer runs only after a maintainer
  approves its commit (section 9). A new push needs a new approval.
- **A file with any error runs nothing and trusts nobody.** A typo never
  skips a job quietly. If the default branch's file has an error, no
  runner's result counts until it's fixed. If a pull request's file has an
  error, that pull request runs nothing.

```hive-ci-error
runners:
  DpQEyeiRokZQWkHkEv9YYYwUKdNyh8XTj7btgoz5rKH7  # my mac mini

job test
  platforms: linux-arm64
  rn: make test
```

This file has two errors (`rn:` is no field, so the job has no `run:`), so
nothing runs, and the runner above isn't trusted until it's fixed.

## 6. Every error, and its fix

The page's card and `hive-runner` say each error with its line.
`<name>` and the like stand for what your file has.

**The file**

- `the file is over 16 KiB`: make it smaller; long scripts belong in a file
  in the repository (`run: sh ci/test.sh`).
- `the line is over 1024 characters`: split the command over several `run:`
  lines, or move it into a script.
- `a control character (only tabs are allowed)`: the line has an invisible
  character other than a tab, often from pasting. Type the line again.
- `an indented line outside "runners:", "open:" or a job`: an indented
  line before any section. Put it under `runners:`, `open:` or a `job`, or
  remove its indent.
- `unknown section "<text>": expected "runners:", "open:" or "job <name>"`:
  a line at the start of a line that isn't a section, such as `jobs:` or a
  field without its indent. Fix: `job test`, or indent the field.

**`runners:`**

- `"runners:" appears twice`: put every key under one `runners:`.
- `"runners:" stands alone: list the keys on the lines under it`: wrong:
  `runners: DpQEye…`. Fix: `runners:`, then the key indented on the next
  line.
- `expected a key, then an optional "# label"`: a line under `runners:`
  with more than a key, such as `DpQEye… my mac` (no `#`). Fix:
  `DpQEye…  # my mac`.
- `not a key: expected 64 hex characters or a base58 key`: the key is cut
  short or mistyped. Copy it again from `hive-runner key`.
- `this runner is listed twice`: remove one of the lines. A key written once
  in hex and once in base58 is the same key.
- `more than 16 runners`: list 16 at most.

**`open:`**

- `"open:" appears twice`: put every field under one `open:`.
- `"open:" stands alone: put its fields on the lines under it`: wrong:
  `open: agree 2`. Fix: `open:`, then `agree: 2` indented on the next line.
- `unknown field "<field>" in "open:": expected platforms, agree or score`:
  a misspelled field, or a job's field such as `run:` under `open:`. Fix:
  one of the three, or move the line into its job.
- `"<field>:" appears twice in "open:"`: keep one.
- `"agree:" is how many strangers must agree, 1 to 5`: wrong: `agree: 0`
  or `agree: two`. Fix: `agree: 2`.
- `"score:" is the lowest score a stranger needs, 0 to 100`: wrong:
  `score: 101` or `score: high`. Fix: `score: 50`.
- `"open:" names platform "<platform>", which no job runs on`: strangers
  could never run it. Remove it from `open:`'s `platforms:`, or add it to a
  job.

`open:`'s `platforms:` line has the same platform errors as a job's
(`unknown platform`, `listed twice`, `needs at least one platform`).

**Jobs**

- `job names are a-z, 0-9 and "-", starting with a letter, at most 32 characters`:
  wrong: `job Test_1`. Fix: `job test-1`.
- `there is already a job "<name>"`: give each job its own name.
- `more than 32 jobs`: combine jobs, or run several commands in one.
- `job "<name>" has no "platforms:"`: add `platforms: linux-arm64` (or
  others) under it.
- `job "<name>" has no "run:"`: add at least one `run:` line.
- `expected "field: value"`: a job's line without a `:`, such as a command
  without `run:`. Fix: `run: make check`.
- `unknown field "<field>": expected platforms, run, timeout or env`:
  a misspelled field (`rn: make`), or a space before the colon
  (`run : make`). Fix: `run: make`.

**Fields**

- `"platforms:" appears twice in this job`: put every platform on one
  `platforms:` line.
- `"platforms:" needs at least one platform`: name one, such as
  `platforms: linux-arm64`.
- `unknown platform "<platform>": expected linux-x86_64, linux-arm64, macos-arm64 or windows-x86_64`:
  wrong: `platforms: macos-x86_64` or `linux-amd64`. Fix: a name from the
  list (section 3).
- `platform "<platform>" is listed twice`: list it once.
- `"run:" needs a command`: a `run:` with nothing after it. Remove the line
  or add the command.
- `more than 64 "run:" lines in this job`: move commands into a script in
  the repository and run that.
- `"timeout:" appears twice in this job`: keep one.
- `"timeout:" is minutes, 1 to 360`: wrong: `timeout: 30m` or `timeout: 0`.
  Fix: `timeout: 30`.
- `"env:" is NAME=value, NAME in A-Z, 0-9 and "_", not starting with a digit`:
  wrong: `env: cc=zig cc`, `env: CC = zig cc` or `env: 1X=y`. Fix:
  `env: CC=zig cc`.
- `"env:" sets <NAME> twice`: keep one line for each name.
- `more than 32 "env:" lines in this job`: set fewer, or set them in a
  script in the repository.

## 7. Secrets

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

## 8. Setting up a runner

A runner is a Mac with Apple silicon or a Linux machine that keeps running
`hive-runner`.

| Machine | Needs | `hive-runner setup` |
|---|---|---|
| Mac with Apple silicon, macOS 26 or later | Apple's `container` (one installer, then `container system start`) and an image per platform | checks it all; pulls each image for its own platform only |
| Linux, x86-64 or ARM64 | KVM usable by the runner's user, Firecracker, e2fsprogs 1.47.1 or later, and Podman (or Docker) for one step | downloads Firecracker's guest kernel (checked by SHA-256) and builds the virtual machine's disk from an image you name |
| Intel Mac, Windows | can't be a runner: no sandbox there | `install.sh --runner` says so and installs nothing |

### Give the runner a user of its own

Do everything below as a user made only for the runner, with no Hive key
and no SSH keys. Each job runs in a virtual machine; if a job ever broke
out of one (through a bug in the virtual machine software), it would run as
the user who started `hive-runner`, with that user's files: the runner's
key, a Hive device key, SSH keys. A user of its own leaves it only the
runner's key. `hive-runner setup` warns when this user has a Hive key or
SSH keys, or is root, and prints these steps:

- **macOS:** make a standard user (System Settings → Users & Groups, or
  `sudo sysadminctl -addUser hiverunner -fullName "Hive runner" -password -`),
  and log in as it once: Apple's `container` runs per user.
- **Linux:**

  ```sh
  sudo useradd --create-home --shell /bin/sh hive-runner
  sudo usermod -aG kvm hive-runner
  sudo -iu hive-runner
  ```

  Keep that user out of the `docker` group, which is root on the machine:
  Podman builds images without it.

### 1. Install what the machine needs

**On a Mac:** install Apple's `container` with the signed installer from
https://github.com/apple/container/releases, then start it and answer yes
to the default kernel:

```sh
container system start
```

**On Linux:** turn on KVM (virtualization in the firmware; on a cloud
machine, nested virtualization or a bare-metal instance), put the
`firecracker` binary for your machine from
https://github.com/firecracker-microvm/firecracker/releases on PATH as
`firecracker`, and install e2fsprogs 1.47.1 or later and Podman (Debian 13,
Ubuntu 25.04 and Fedora 41 have a new enough e2fsprogs; Ubuntu 24.04's is
too old).

### 2. Install `hive-runner`

On Hive's page, open the git helper's guide (**Clone** → the guide, or
`#/git`) and copy its install line; add `--runner` at its end:

```sh
curl -fsS --retry 3 <tools>/install.sh | sh -s <tools> --runner
```

It installs Hive's git helper and `hive-runner` in `~/.local/bin`. The
runner needs the helper: it clones and fetches through git. If your node
isn't on port 7509, tell git, as this user:
`git config --global hive.node 127.0.0.1:<port>`. `git hive update` keeps
both up to date.

### 3. Check the machine: `hive-runner setup`

`setup` checks everything the runner needs, in order, and prints each line
`ok`, `FIX` (with the command that fixes it) or `warn`. It offers to do the
steps it can itself (it asks first; `--yes` answers yes): pull an image,
download the guest kernel, build a Linux runner's disk. It exits 0 only when
`serve` would run.

On a Mac, name an image for each platform the runner serves:

```sh
hive-runner setup --image linux-arm64=docker.io/library/debian:stable
```

```
hive-runner setup: the container sandbox (Apple's container: a Linux VM per job)
  ok    a Mac with Apple silicon
  ok    macOS 27.0.1
  ok    container CLI version 1.7.1
  ok    its service is running
  ok    its Linux kernel is installed
  ok    linux-arm64: docker.io/library/debian:stable is pulled
  ok    linux-arm64: a VM with no network starts
  ok    a user of its own: no Hive device key or SSH keys here
Ready: hive-runner serve hive://<owner>/<name> --sandbox container --image linux-arm64=docker.io/library/debian:stable
(first: hive-runner init makes the runner's key)
```

Add `--image linux-x86_64=<image>` to serve x86-64 jobs too; they run under
Rosetta (`softwareupdate --install-rosetta --agree-to-license` if it isn't
installed). Use an image with what your jobs need: `debian:stable` has no
compilers.

On Linux, name the image to build the virtual machine's disk from, for the
machine's own platform:

```sh
hive-runner setup --image linux-x86_64=docker.io/library/debian:stable
```

It downloads Firecracker's guest kernel (Linux 6.1, checked by SHA-256) and
builds `rootfs-linux-x86_64.ext4` from the image, both in the runner's
folder (`~/.cache/hive/runner/firecracker`). Run it again after the image
changes: it rebuilds the disk. `serve` finds both by itself; `--kernel` and
`--rootfs` name others. The Linux runner is less tried than the Mac one: no
job has run in Firecracker yet.

### 4. Make the runner's key and list it

```sh
hive-runner init
```

It makes the runner's own key (`~/.config/hive/runner.key`, readable only
by this user) and prints it with the lines for `.hive/ci`:

```
runners:
  DpQEyeiRokZQWkHkEv9YYYwUKdNyh8XTj7btgoz5rKH7  # this runner
```

A maintainer adds them to `.hive/ci` on the default branch and pushes.
`hive-runner key` prints the key again. Keep `runner.key` private: it signs
this runner's results. If the machine is lost, remove its line from
`.hive/ci`.

**Say it's yours** (optional). A runner can carry a card: its own Hive
profile, signed by its key, naming the person who runs it. Give it your Hive
key (Hive's **Copy your key**):

```sh
hive-runner profile --owner <your Hive key> --label "mac mini"
```

(`hive-runner init --owner <key>` does both at once.) Then, in Hive, add the
runner's key under **My runners** on Home or your profile. The runner counts
as yours only when both say so: its card names you, and your profile lists
it. Either side alone is just a claim. `hive-runner profile` prints the card;
`--no-owner` and `--no-label` take those out. Once a runner has a card,
`serve` keeps its platforms and repositories up to date on it.

### 5. Serve

```sh
hive-runner serve hive://<owner>/<name> --image linux-arm64=docker.io/library/debian:stable
```

On Linux, leave out `--image`: the disk `setup` built is used. Name several
repositories to serve them all.

`serve` checks the machine first, as `setup` does, and stops with the fixes
if something's missing. Then, every minute (`--every <seconds>`), for each
repository, it:

- fetches it, and checks that the default branch's `.hive/ci` is valid and
  lists this runner (it says so once if not, and runs nothing there);
- runs every branch's newest commit, and every open pull request's newest
  commit: at once when its author is the owner or a maintainer, otherwise
  once a maintainer has approved that commit;
- runs each job on each of its platforms this runner serves, one job at a
  time, posting `queued`, `running`, then `passed`, `failed` or `error`,
  with the log.

A run that finished isn't run again; a new commit runs again. `error` means
the runner couldn't run the job (an image missing, the virtual machine
didn't start), not that the job failed. `--once` serves one round and stops,
for cron. Other options: `--cpus <n>` (default 2), `--memory <MiB>` (default
4096), `--dir <folder>` for the runner's files.

### 6. Keep it running

`serve` runs until you stop it. Keep it running the way you keep any
program running: in `tmux` or `screen`, as a systemd user service on Linux,
or as a launchd agent on macOS; or run `serve --once` from cron. Your
Freenet node must be running too.

### 7. Offer it to others: `serve --open`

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
  poster's balance of minutes (what their runners earned for others, less
  what others' runners did for them, as far as this runner has read), then
  the newest posts; `--open-skip <hive>` never;
- reads each one's default-branch `.hive/ci`: without `open:`, or without a
  platform both name, it runs nothing there;
- signs into the repository's board of open runners before its first
  result (a few seconds of proof of work), so pages find its results;
- runs as for your own repositories, a stranger's pull request only after a
  maintainer's approval, commits another open runner ran first before the
  rest (that's where a second result confirms the first);
- stops at `--open-minutes` vCPU-minutes of open jobs a day (default 600:
  a job's minutes times its CPUs), and skips a job whose `timeout:` is
  longer than `--open-max-timeout` minutes (default 60).

It stops serving a repository, and leaves its board, when the repository
drops `open:` or takes its post back. `hive-runner serve --no-open` leaves
every board it signed into and says on its card it's not open. What it
signed and the day's minutes are kept in `open.json` in its folder.

Its card (section 4) says it's open, with your limits; link it to you
(`hive-runner profile --owner`, then My runners) or its runs earn minutes
for nobody: unlinked runners also count as one voice together when
strangers' results are counted.

## 9. Reading results

- **Commits:** on the **Commits** tab and next to a branch's newest commit,
  a mark shows each commit's checks: a green check for passed, a red cross
  for failed (or error), a pulsing dot for running, a hollow dot for queued.
  Hover over it for each job and platform; select it for the commit's checks.
- **A commit's page** has a **Checks** card: each run's job, platform,
  state, runner and how long it took, with its **Log**.
- **A log** shows its last 400 lines first; **Show the whole log** shows the
  rest. A run that's still going shows its log when it's done.
- **Pull requests:** the summary card has a **Checks** row for the pull
  request's newest commit, with **Details**.
- **A stranger's pull request** shows **waiting for approval** until a
  maintainer approves its newest commit. A maintainer approves it with
  **Approve run** on the pull request, after reading the changes: the job
  file and commands come from the pull request, and its jobs run them. A
  new push needs a new approval.
- The page shows results only from runners the default branch's `.hive/ci`
  lists, and reads each runner's results when a view needs them (every 30
  seconds while a run is going). With `open:` (section 3), it also shows
  open runners' results, as below.
- **Open runners' results** (runners the file doesn't list, which put
  themselves on the repository's board) are **grey, "not confirmed"**, never
  green or red, until one of these:
  - a runner the file lists gets the same result: the listed runner's
    result stands, and an open runner saying otherwise is **outvoted**;
  - `agree:` (2 unless the file says otherwise) **independent** open runners
    get the same result, each with a **score** of at least `score:` (25
    unless the file says otherwise). Independent means different owners
    (a runner's owner counts only when its card names them and their
    profile lists it); runners with no owner count as one together; the
    repository's owner's and maintainers' own runners never count as
    strangers.
  If the results that count disagree, the check is **disputed** (amber):
  the Checks card shows each runner's result and log, and neither counts
  until they agree. The page reads the board and at most 16 of its runners.
- **A runner's score** (0–100) is the badge beside its result. Select it for
  the runner's page: its card (label, platforms, owner), its score and what
  the score rests on: its runs, its agreements and disagreements with
  runners that public-meadow repositories list (each linked to the commit),
  which public repositories list it, how long it's been seen, and what
  couldn't be read. Every page computes the same score from the same public
  data, so it's the same for everyone; a page keeps one for a day
  (**Compute again** reads it now). Runners your own repositories list show
  in a note of your own, not in the score. Early on, few repositories list
  runners, so most scores are low.
- **Accept this runner** (for the owner and maintainers, beside an open
  runner's result and on its page) shows the line to add under `runners:`
  in `.hive/ci` on the default branch. Commit and push it, and that
  runner's results count on their own.
- **From Claude** (`git hive mcp`): the `repo`, `log` and `thread` tools say
  a commit's or pull request's checks, open runners' results with what they
  count for (confirmed, not confirmed yet, disputed) and their scores; the
  `runner` tool shows a runner's card and its score with the evidence; and
  the `comment` tool's `approve` approves a pull request's commit.
- **A page left open** reads a check that isn't confirmed again on its own,
  every few minutes for about an hour, so a second open runner's agreement
  shows without a reload.

## 10. Troubleshooting: my job didn't run

Go down the list:

1. **Does the file have errors?** Open `.hive/ci` in the Code tab, on the
   default branch and on the branch or pull request in question. A file
   with any error runs nothing (section 6).
2. **Is it on the default branch?** Runners are trusted only from the
   default branch's file. A `runners:` list on another branch, or only in a
   pull request, trusts nobody.
3. **Is the runner listed?** Its key, from `hive-runner key`, must be under
   `runners:` in the default branch's file. The runner says so when it
   isn't.
4. **Is the pull request waiting for approval?** A pull request from
   someone who isn't a maintainer runs only after a maintainer's **Approve
   run** on its newest commit, again after every push.
5. **Is the runner running?** Its owner checks that `hive-runner serve` and
   the Freenet node are running, and reads what `serve` prints.
6. **Does a runner serve the platform?** Check the platform's name (section
   3). `macos-arm64` and `windows-x86_64` have no runner yet; a Mac runner
   serves only the platforms it has an `--image` for; a Linux runner serves
   its own.
7. **Did it already run?** A finished run isn't run again for the same
   commit. Push a new commit to run it again.
8. **It ran, but failed?** Open its log: the last command printed before
   the failure is the one that failed. A job has no network, so a command
   that downloads something fails.
