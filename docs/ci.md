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
  for that job and deleted after it. Its working folder is the repository
  at the commit, on a disk of its own size (4 GiB unless the runner says
  otherwise); the job writes there, in its `HOME` and in `/tmp`, and the
  rest of the machine is read-only. Nothing the repository names runs on
  the runner's machine: its `.gitattributes` filters aren't run, so a file
  kept in Git LFS is its pointer file.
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
- Open runners find your repository when it asks on CI wanted (section
  11); section 8.7 is the other side, offering a runner of yours.

| Field | |
|---|---|
| `platforms:` | Optional, at most once. Which platforms strangers may run, separated by spaces; each one a job names. Every platform the jobs name when left out. |
| `agree:` | Optional, at most once. How many strangers must report the same result (passed or failed) before it counts, 1 to 5; 2 when left out. A runner under `runners:` counts on its own, as always. |
| `score:` | Optional, at most once. The lowest trust score, 0 to 100, a stranger needs for its result to count; 25 when left out. |

Open runners find a repository when it asks on **CI wanted**; how that
works, what a stranger's result counts for and how trust scores are worked
out is section 11.

### Dependencies: `deps:`

A job runs with no network, so a command that downloads its dependencies
fails. With `deps:`, the runner fetches them first, in a virtual machine of
their own, and gives them to the job, which still runs with no network.

```hive-ci
job test
  platforms: linux-arm64
  deps: zig
  run: zig build test
```

- At most once in a job: the kinds of dependencies, separated by spaces.
  Today that's `zig`; others (cargo, npm, pip, go) come later.
- **zig:** the runner reads every `.hash` in the commit's `build.zig.zon`
  files, takes the packages it already has, and fetches the rest with
  `zig build --fetch=all`, which checks each one against its `.hash`. A
  dependency without a `.hash`, or one that doesn't match it, fails the job
  before it starts, with Zig's words in the log. The job finds the packages
  in its checkout's `zig-pkg/`, where Zig looks first, so a plain
  `zig build` works.
- **Nothing of the job runs while fetching:** the fetching machine gets only
  the `build.zig.zon` files, never the job's commands, `env:` or the rest
  of the repository, and `zig build --fetch` doesn't run `build.zig`.
- **Fetched once:** the runner keeps what it fetched (after checking each
  package again on a machine with no network) and gives it to the next
  job that needs it. The log's first lines say how many packages came from
  the runner and how many were fetched.
- **The runner must fetch that kind:** its owner turns it on (`hive-runner
  serve --deps zig`, section 8). A runner that doesn't fetch a job's kind
  doesn't run that job, and says so once.

## 4. Examples

**A Zig project.** The runner's image needs Zig. `deps: zig` fetches what
`build.zig.zon` names before the job (section 3, "Dependencies"); without
it, dependencies must be path dependencies or committed in `zig-pkg/`
(Zig 0.17 keeps fetched packages there, not in its global cache).

```hive-ci
runners:
  DpQEyeiRokZQWkHkEv9YYYwUKdNyh8XTj7btgoz5rKH7  # my mac mini

job test
  platforms: linux-arm64 linux-x86_64
  deps: zig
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
- `unknown field "<field>": expected platforms, run, timeout, env or deps`:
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
- `"deps:" appears twice in this job`: put every kind on one `deps:` line.
- `"deps:" needs at least one kind, such as zig`: name one, or remove the
  line.
- `unknown dependency kind "<kind>": expected zig`: wrong: `deps: cargo`
  (not yet) or `deps: Zig`. Fix: `deps: zig`.
- `"<kind>" is listed twice in "deps:"`: list it once.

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

As the runner's user, with your Freenet node running, paste:

```sh
curl -fsS --retry 3 http://127.0.0.1:7509/v1/contract/web/Dj6zU2SM7SBGk6SsrHEP4o5NtQqi6tN4yiBUuY68thJn/install.sh | sh -s http://127.0.0.1:7509/v1/contract/web/Dj6zU2SM7SBGk6SsrHEP4o5NtQqi6tN4yiBUuY68thJn --runner
```

It installs Hive's git helper and `hive-runner` in `~/.local/bin`. The
runner needs the helper: it clones and fetches through git. `git hive
update` keeps both up to date.

If the installer says to add `~/.local/bin` to your PATH, do it and open a
new terminal:

```sh
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc     # macOS
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.profile   # Linux
```

Check that both are there:

```sh
hive-runner --help
git hive version
```

**A node on another port:** change `7509` in both addresses in the command,
and tell git, as this user: `git config --global hive.node 127.0.0.1:<port>`.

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
runner's key under **My runners**, in Home's Runners tab. The runner counts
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
4096), `--disk <MiB>` (default 4096: the job's disk, the checkout and all it
writes; writing past it fails the job), `--dir <folder>` for the runner's
files. A job starts only while the disk the runner's folder is on has its
`--disk` and 2 GiB more free; until then it waits, and `serve` says so.

**Dependencies (`--deps zig`).** Off unless you turn it on: `serve --deps
zig` fetches what a job's `deps: zig` names (section 3), on Apple's
`container` only for now (`--sandbox firecracker` refuses it). Use an image
with Zig in it, and CA certificates for https downloads (`debian:stable`
has none: add the `ca-certificates` package). For each job that needs packages it doesn't have, the
runner starts one more virtual machine, from the same image, **with the
network** (container's default network), for at most 10 minutes and 2 GiB,
running only `zig build --fetch=all` on the job's `build.zig.zon` files;
then another, with no network, checks each new package against its hash
before it's kept. Packages are kept in `<runner folder>/deps/zig/`, shared
by every repository it serves, up to 4 GiB; one unused for 30 days goes.

What to know before turning it on:

- **A `build.zig.zon` can name any address**, so the fetching machine may
  be asked to download from anywhere its network reaches, including your
  own network and, through the virtual machine's gateway, services on this
  machine that listen on every address. It gets only what Zig asks for
  (plain downloads, git included) and its answers end up in a public log
  only as Zig's error messages, but don't turn it on for an open runner on
  a network with services you wouldn't want touched.
- Jobs themselves still never have the network.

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

Its card (section 4) says it's open, with your limits; link it to you
(`hive-runner profile --owner`, then My runners in Home's Runners tab) or its runs earn minutes
for nobody: unlinked runners also count as one voice together when
strangers' results are counted.

## 9. Reading results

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
- **Timed out:** a run its runner still marks as running long after the job's
  `timeout:` (plus 15 minutes) is shown as **timed out**, like a failure: the
  runner stopped without saying how it ended.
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
  themselves on the repository's board) show in three states: **not
  confirmed** (grey: never green or red on its own), **confirmed** (as any
  result: green or red), and **disputed** (amber: results that count
  disagree; the Checks card shows each runner's result and log). What
  confirms one is in section 11. The page reads the board and at most 16 of
  its runners.
- **A runner's score** (0–100) is the badge beside its result. Select it for
  the runner's page: its card (label, platforms, owner), its score and what
  the score rests on (section 11), each agreement and disagreement linked to
  its commit. A page keeps a score for a day (**Compute again** reads it
  now).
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
   the Freenet node are running, and reads what `serve` prints: a job also
   waits, `queued`, while the runner's disk is short of room or an open
   runner's minutes for the day are used.
6. **Does a runner serve the platform?** Check the platform's name (section
   3). `macos-arm64` and `windows-x86_64` have no runner yet; a Mac runner
   serves only the platforms it has an `--image` for; a Linux runner serves
   its own.
7. **Did it already run?** A finished run isn't run again for the same
   commit. Push a new commit to run it again.
8. **Does the runner fetch the job's `deps:`?** A runner runs a job with
   `deps: zig` only when its owner serves with `--deps zig`; it says so once
   when it doesn't.
9. **It ran, but failed?** Open its log: the last command printed before
   the failure is the one that failed. A job has no network, so a command
   that downloads something fails: use `deps:` where it fits (section 3).

## 11. Open runners and the exchange

Hive has no servers, so CI runs on machines people offer. Your own runner,
listed under `runners:`, is always trusted. **Open runners** are other
people's: they run your jobs because you asked, and their results count
once enough of them agree. In return, your runner can run theirs: that's the
exchange, counted in minutes.

### Asking for help: CI wanted

1. Add `open:` to `.hive/ci` on the default branch (section 3): which
   platforms strangers may run, how many must agree (`agree:`, 2) and the
   lowest trust score they need (`score:`, 25).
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

### What a stranger's result counts for

A result from a runner your file doesn't list is **not confirmed** (grey)
until one of these:

- a runner your file lists gets the same result (the listed runner's
  result stands);
- `agree:` **independent** open runners get the same result (passed or
  failed), each with a score of at least `score:`. Independent means
  different owners: a runner's owner counts only when its card names them
  and their profile lists it (section 8.4). Runners with no owner count as
  one voice together, and your own and your maintainers' runners aren't
  strangers;
- you list the runner (**Accept this runner**).

If results that count disagree, the check is **disputed** (amber): the
Checks card shows each runner's result with its log, and neither counts
until they agree. A runner's `error` (it couldn't run the job) counts either
way for nothing.

### Trust scores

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

### Offering your runner, and minutes

`hive-runner serve --open` (section 8.7) runs other people's repositories
from CI wanted within your limits. What it does for others, and what
others' runners do for you, is counted in **minutes** (vCPU-minutes: a
run's time times its CPUs):

- only **confirmed** runs count; a run nobody confirmed, or a disputed one,
  counts for nobody;
- a run earns its runner's owner (linked both ways: section 8.4) and costs
  the repository's owner; running your own or a repository you maintain
  earns nothing and costs nothing, and an unlinked runner earns nothing;
- a run counts for at most twice the fastest runner that agreed, and never
  more than the job's `timeout:`;
- the last 90 days count.

There's no ledger: every open runner works out balances from the public
results it reads (`serve` prints a `balance:` line for each person it
counted), and a balance only decides whose repositories it takes first.
Paying in freenet-coin is a later step.
