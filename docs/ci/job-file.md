# The job file

`.hive/ci` in the repository says what to run, on which platforms, and
whose results count. Writing it needs nothing installed: only a runner's
machine does. [Getting started](README.md) has a first one.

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

**Check it:** open `.hive/ci` in the repository's **Code** tab. A **CI job
file** card above it lists its jobs and trusted runners, or its errors,
each linked to its line. **Settings** shows the same card for the default
branch. A file with any error runs nothing: [Fixing problems](problems.md)
has every error and its fix.

**Size:** the file is at most 16 KiB, a line at most 1024 characters. Long
scripts belong in a file in the repository (`run: sh ci/test.sh`).

## `runners:`

- At most once, alone on its line; the keys go on the lines under it.
- One key a line: 64 hex characters or base58, as Hive shows keys. After it,
  an optional `# label`, which the page shows.
- At most 16 runners, none twice.
- These are runners' own keys (`hive-runner key` prints one), never people's.
- Only the default branch's list counts, for every branch and pull request
  ([Trust and secrets](trust.md)).

## Jobs

`job <name>` starts a job. A name is a-z, 0-9 and `-`, starts with a
letter, and is at most 32 characters; a `:` after it is allowed. At most 32
jobs.

| Field | |
|---|---|
| `platforms:` | Required, once. The platforms to run on, separated by spaces: `linux-x86_64`, `linux-arm64`, `macos-arm64`, `windows-x86_64`. Only the two Linux ones have runners yet. |
| `run:` | Required, once or more, at most 64. A command. |
| `timeout:` | Optional, once. Minutes, 1 to 360; 60 when left out. |
| `env:` | Optional, at most 32. `NAME=value`: NAME in A-Z, 0-9 and `_`, not starting with a digit. |
| `deps:` | Optional, once. Dependencies the runner fetches first: `zig`. Below. |

A `run:` or `env:` line keeps all of the rest of the line as its value,
`#` included.

## How a job runs

- **In a throwaway virtual machine** with no network, made for the job and
  deleted after it. Each job runs on each of its platforms.
- **Its working folder** is the repository at the commit, on a disk of its
  own (4 GiB unless the runner says otherwise). The job writes there, in
  its `HOME` and in `/tmp`; the rest of the machine is read-only.
- **The `run:` lines run in order**, each in its own `sh -c`, each printed
  in the log before it runs. The first that fails ends the job with its
  exit status. A `cd` doesn't carry over to the next line; `env:` does.
- **It can tell it's CI:** `CI=true`, `HIVE_CI=1`, `HIVE_CI_JOB`,
  `HIVE_CI_PLATFORM` and `HIVE_CI_COMMIT` are set, and `HIVE_CI_REF` and
  `HIVE_CI_PULL` when the run is for a branch or a pull request.
- **Its outputs:** files the job leaves in the folder `$HIVE_CI_OUT`
  (next to the checkout, on the job's disk) are listed with the run: each
  one's name, size and BLAKE3 hash, signed by the runner. Only regular
  files at the top of the folder, at most 64, named with letters, digits,
  `.`, `_` and `-` (not starting with `.` or `-`). The files themselves
  aren't uploaded, only their hashes, so anyone who builds the same file
  can show it's the same: `run: zig build -Doptimize=ReleaseSafe && cp
  zig-out/bin/app "$HIVE_CI_OUT/"`.
- **Nothing the repository names runs on the runner's machine:** its
  `.gitattributes` filters aren't run, so a file kept in Git LFS is its
  pointer file.
- **No network**, so a command that downloads something fails. For Zig,
  `deps:` fetches what the job needs. Otherwise, commit the dependencies or
  use an image that has them (examples below).

## Dependencies: `deps:`

With `deps:`, the runner fetches a job's dependencies first, in a virtual
machine of their own, and gives them to the job, which still runs with no
network.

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
  serve --deps zig`, in [Running a runner](runner.md)). A runner that
  doesn't fetch a job's kind doesn't run that job, and says so once.

## `open:`

Optional: lets other people's runners, which your file doesn't list, run
your jobs. Its fields and what a stranger's result counts for are in
[Open runners](open-runners.md).

## Examples

**A Zig project.** The runner's image needs Zig. `deps: zig` fetches what
`build.zig.zon` names before the job; without it, dependencies must be
path dependencies or committed in `zig-pkg/` (Zig 0.17 keeps fetched
packages there, not in its global cache).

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
