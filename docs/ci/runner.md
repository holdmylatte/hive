# Running a runner

A runner is a Mac with Apple silicon or a Linux machine that keeps running
`hive-runner`. It runs each job in a throwaway virtual machine, signs the
results with its own key, and posts them. [Getting started](README.md) is
the short version of this page.

| Machine | Needs | `hive-runner setup` |
|---|---|---|
| Mac with Apple silicon, macOS 26 or later | Apple's `container` (one installer, then `container system start`) and an image per platform | checks it all; pulls each image for its own platform only |
| Linux, x86-64 or ARM64 | KVM usable by the runner's user, Firecracker, e2fsprogs 1.47.1 or later, and Podman (or Docker) for one step | downloads Firecracker's guest kernel (checked by SHA-256) and builds the virtual machine's disk from an image you name |
| Intel Mac, Windows | can't be a runner: no sandbox there | `install.sh --runner` says so and installs nothing |

## A user of its own

Do everything below as a user made only for the runner, with no Hive key
and no SSH keys. If a job ever broke out of its virtual machine (through a
bug in the virtual machine software), it would run as the user who started
`hive-runner`, with that user's files: the runner's key, a Hive device key,
SSH keys. A user of its own leaves it only the runner's key.
`hive-runner setup` warns when this user has a Hive key or SSH keys, or is
root, and prints these steps:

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

## 1. Install what the machine needs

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

## 2. Install `hive-runner`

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

## 3. Check the machine: `hive-runner setup`

`setup` checks everything the runner needs, in order, and prints each line
`ok`, `FIX` (with the command that fixes it) or `warn`. It offers to do the
steps it can itself (it asks first; `--yes` answers yes): pull an image,
download the guest kernel, build a Linux runner's disk. It exits 0 only when
`serve` would run.

**On a Mac,** name an image for each platform the runner serves:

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

**On Linux,** name the image to build the virtual machine's disk from, for
the machine's own platform:

```sh
hive-runner setup --image linux-x86_64=docker.io/library/debian:stable
```

It downloads Firecracker's guest kernel (Linux 6.1, checked by SHA-256) and
builds `rootfs-linux-x86_64.ext4` from the image, both in the runner's
folder (`~/.cache/hive/runner/firecracker`). Run it again after the image
changes: it rebuilds the disk. `serve` finds both by itself; `--kernel` and
`--rootfs` name others. The Linux runner is less tried than the Mac one: no
job has run in Firecracker yet.

## 4. Make the runner's key and list it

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

### Say it's yours (optional)

A runner can carry a card: its own Hive profile, signed by its key, naming
the person who runs it. Give it your Hive key (Hive's **Copy your key**):

```sh
hive-runner profile --owner <your Hive key> --label "mac mini"
```

(`hive-runner init --owner <key>` does both at once.) Then, in Hive, add the
runner's key under **My runners**, in Home's Runners tab. The runner counts
as yours only when both say so: its card names you, and your profile lists
it. Either side alone is just a claim. `hive-runner profile` prints the card;
`--no-owner` and `--no-label` take those out. Once a runner has a card,
`serve` keeps its platforms and repositories up to date on it. Open runners
need this to earn minutes ([Open runners](open-runners.md)).

## 5. Serve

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
didn't start), not that the job failed.

| Option | |
|---|---|
| `--once` | Serve one round and stop, for cron. |
| `--every <seconds>` | How often to look for new commits; every minute when left out. |
| `--cpus <n>` | CPUs for each job's virtual machine; 2 when left out. |
| `--memory <MiB>` | Its memory; 4096 when left out. |
| `--disk <MiB>` | The job's disk: the checkout and all it writes; 4096 when left out. Writing past it fails the job. |
| `--dir <folder>` | The runner's files. |
| `--deps zig` | Fetch what a job's `deps: zig` names. Below. |
| `--open` | Run other people's repositories too: [Open runners](open-runners.md). |

A job starts only while the disk the runner's folder is on has its `--disk`
and 2 GiB more free; until then it waits, and `serve` says so.

## Dependencies: `--deps zig`

Off unless you turn it on: `serve --deps zig` fetches what a job's
`deps: zig` names ([The job file](job-file.md)), on Apple's `container`
only for now (`--sandbox firecracker` refuses it). Use an image with Zig in
it, and CA certificates for https downloads (`debian:stable` has none: add
the `ca-certificates` package).

For each job that needs packages it doesn't have, the runner starts one
more virtual machine, from the same image, **with the network**
(container's default network), for at most 10 minutes and 2 GiB, running
only `zig build --fetch=all` on the job's `build.zig.zon` files; then
another, with no network, checks each new package against its hash before
it's kept. Packages are kept in `<runner folder>/deps/zig/`, shared by every
repository it serves, up to 4 GiB; one unused for 30 days goes.

What to know before turning it on:

- **A `build.zig.zon` can name any address**, so the fetching machine may
  be asked to download from anywhere its network reaches, including your
  own network and, through the virtual machine's gateway, services on this
  machine that listen on every address. It gets only what Zig asks for
  (plain downloads, git included) and its answers end up in a public log
  only as Zig's error messages, but don't turn it on for an open runner on
  a network with services you wouldn't want touched.
- Jobs themselves still never have the network.

## 6. Keep it running

`serve` runs until you stop it. Keep it running the way you keep any
program running: in `tmux` or `screen`, as a systemd user service on Linux,
or as a launchd agent on macOS; or run `serve --once` from cron. Your
Freenet node must be running too.
